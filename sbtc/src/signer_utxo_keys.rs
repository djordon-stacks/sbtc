//! Epoch keys and the signers' UTXO they lock.
//!
//! Each signer derives a hardened Stacks key from its seed for each key
//! epoch, the Bitcoin height of a PoX cycle midpoint. The signers' UTXO is
//! a P2TR output with a `multi_a` leaf over the public `/0/0` children of
//! the keys in the Stacks registry, so sweeps lock to the registry's keys
//! until the next rotation.

use std::collections::BTreeSet;
use std::fmt;

use bitcoin::NetworkKind;
use bitcoin::Script;
use bitcoin::ScriptBuf;
use bitcoin::XOnlyPublicKey;
use bitcoin::bip32::ChildNumber;
use bitcoin::bip32::Xpriv;
use bitcoin::hashes::Hash as _;
use bitcoin::hashes::HashEngine as _;
use bitcoin::hashes::sha256;
use secp256k1::Message;
use secp256k1::PublicKey;
use secp256k1::SECP256K1;
use secp256k1::SecretKey;
use secp256k1::ecdsa;

use crate::MAX_SIGNERS;
use crate::SignerKeySet;
use crate::derive_signing_public_key;
use crate::error::Error;

/// The domain separator for hashing a signing script to an internal key.
const INTERNAL_KEY_DOMAIN: &[u8] = b"sbtc/signer-utxo/internal-key/v3";
/// Domain separator for epoch keys.
const EPOCH_KEY_DOMAIN: &[u8] = b"sbtc/stacks/cycle-key/v1";
/// Domain separator for a signer proving possession of its epoch key.
const EPOCH_KEY_PROOF_DOMAIN: &[u8] = b"sbtc/stacks/cycle-key-proof/v1";
/// The most transactions in a sweep package, matching Bitcoin Core's
/// default unconfirmed ancestor limit.
pub const SIGNER_UTXO_PACKAGE_POSITIONS: usize = 25;
/// Keep a hashed word within BIP32's 31-bit child index range.
const CHILD_INDEX_MASK: u32 = (1 << 31) - 1;

/// A key epoch, named by the Bitcoin height of a PoX cycle midpoint.
///
/// Height alone names the epoch, so a reorg at the midpoint does not
/// give a competing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyEpoch(u64);

impl KeyEpoch {
    /// Return the latest cycle midpoint at or before `tip_height`.
    /// Returns `None` before the first midpoint or for an invalid cycle length.
    pub fn at_tip(first_height: u64, cycle_length: u64, tip_height: u64) -> Option<Self> {
        if cycle_length == 0 || tip_height < first_height {
            return None;
        }
        let cycle = (tip_height - first_height) / cycle_length;
        let cycle_start = first_height.checked_add(cycle.checked_mul(cycle_length)?)?;
        let midpoint = cycle_start.checked_add(cycle_length / 2)?;
        if midpoint <= tip_height {
            Some(Self(midpoint))
        } else if cycle > 0 {
            Some(Self(midpoint.checked_sub(cycle_length)?))
        } else {
            None
        }
    }

    /// Name an epoch by height. Callers check it against the PoX schedule.
    pub fn from_height(height: u64) -> Self {
        Self(height)
    }

    /// The Bitcoin height of this epoch's PoX midpoint.
    pub fn height(self) -> u64 {
        self.0
    }
}

/// A signer's epoch key, sent in a network message that its network key
/// signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochKeyAnnouncement {
    /// The epoch the key is for.
    pub epoch: KeyEpoch,
    /// The epoch key. The signers' UTXO uses its public `/0/0` child.
    pub epoch_key: PublicKey,
    /// A signature by the epoch key over the epoch, the sender's network
    /// key and the epoch key.
    pub proof_of_possession: ecdsa::Signature,
}

impl EpochKeyAnnouncement {
    /// Announce `epoch_key` for `epoch`, proving possession of it.
    pub fn new(network_key: &SecretKey, epoch_key: &SecretKey, epoch: KeyEpoch) -> Self {
        let epoch_key_public = epoch_key.public_key(SECP256K1);
        let identity = network_key.public_key(SECP256K1);
        let message = epoch_key_proof_message(&identity, &epoch_key_public, epoch);
        Self {
            epoch,
            epoch_key: epoch_key_public,
            proof_of_possession: SECP256K1.sign_ecdsa(&message, epoch_key),
        }
    }

    /// Verify the proof of possession for the network key that sent it.
    pub fn verify(&self, identity: &PublicKey) -> Result<(), Error> {
        let message = epoch_key_proof_message(identity, &self.epoch_key, self.epoch);
        SECP256K1
            .verify_ecdsa(&message, &self.proof_of_possession, &self.epoch_key)
            .map_err(|_| Error::InvalidProofOfPossession(self.epoch_key))
    }
}

fn epoch_key_proof_message(
    identity: &PublicKey,
    epoch_key: &PublicKey,
    epoch: KeyEpoch,
) -> Message {
    let mut engine = sha256::Hash::engine();
    engine.input(EPOCH_KEY_PROOF_DOMAIN);
    engine.input(&epoch.height().to_le_bytes());
    engine.input(&identity.serialize());
    engine.input(&epoch_key.serialize());
    Message::from_digest(sha256::Hash::from_engine(engine).to_byte_array())
}

/// The secret seed that a signer derives its epoch keys from.
///
/// The seed and any extended key derived from it never leave the signer.
/// It must be independent of the signer's network key: the network key's
/// public key is published, so it gives no protection against an attacker
/// who can compute discrete logs.
#[derive(Clone, PartialEq, Eq)]
pub struct SignerKeySeed([u8; 32]);

impl fmt::Debug for SignerKeySeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignerKeySeed(..)")
    }
}

impl From<[u8; 32]> for SignerKeySeed {
    fn from(value: [u8; 32]) -> Self {
        Self(value)
    }
}

impl SignerKeySeed {
    /// Derive the epoch key for `epoch`.
    ///
    /// The path is four hardened BIP32 indexes from
    /// `sha256(domain || height_le)`, so another epoch's key or this
    /// signer's network key says nothing about this epoch's key.
    pub fn epoch_key(&self, epoch: KeyEpoch) -> Result<SecretKey, Error> {
        let mut engine = sha256::Hash::engine();
        engine.input(EPOCH_KEY_DOMAIN);
        engine.input(&epoch.height().to_le_bytes());
        let hash = sha256::Hash::from_engine(engine).to_byte_array();

        #[rustfmt::skip]
        let [
            a0, a1, a2, a3,
            b0, b1, b2, b3,
            c0, c1, c2, c3,
            d0, d1, d2, d3, ..,
        ] = hash;

        let hardened = |index: u32| ChildNumber::from_hardened_idx(index).map_err(Error::Bip32);
        let path = [
            hardened(u32::from_be_bytes([a0, a1, a2, a3]) & CHILD_INDEX_MASK)?,
            hardened(u32::from_be_bytes([b0, b1, b2, b3]) & CHILD_INDEX_MASK)?,
            hardened(u32::from_be_bytes([c0, c1, c2, c3]) & CHILD_INDEX_MASK)?,
            hardened(u32::from_be_bytes([d0, d1, d2, d3]) & CHILD_INDEX_MASK)?,
        ];
        let master = Xpriv::new_master(NetworkKind::Main, &self.0).map_err(Error::Bip32)?;
        let child = master.derive_priv(SECP256K1, &path).map_err(Error::Bip32)?;
        Ok(child.private_key)
    }
}

/// Return the unspendable Taproot internal key of the signers' UTXO
/// locked by `signing_script`.
///
/// The key is the first valid x coordinate among
/// `sha256(domain || signing_script || counter)` for counter 0, 1, 2 and
/// so on, as a 4-byte little-endian integer. Nobody knows the discrete
/// log of a point found by hashing, and the points of different scripts
/// have no known relation to each other. So breaking one output's
/// internal key says nothing about another's, unlike a fixed NUMS key,
/// whose discrete log, once computed, would give the key-path secret of
/// every output whose script is known.
pub fn signer_utxo_internal_key(signing_script: &Script) -> XOnlyPublicKey {
    let mut counter: u32 = 0;
    loop {
        let mut engine = sha256::Hash::engine();
        engine.input(INTERNAL_KEY_DOMAIN);
        engine.input(signing_script.as_bytes());
        engine.input(&counter.to_le_bytes());
        let hash = sha256::Hash::from_engine(engine).to_byte_array();
        if let Ok(internal_key) = XOnlyPublicKey::from_slice(&hash) {
            return internal_key;
        }
        counter = counter.wrapping_add(1);
    }
}

/// The keys locking a signers' UTXO, and how many must sign.
///
/// The UTXO is a P2TR output with one `multi_a` leaf over the x-only
/// signer UTXO keys, spent through the script path with BIP340 signatures.
/// Its internal key is [`signer_utxo_internal_key`] of that leaf's script,
/// so each UTXO has its own. The keys appear on chain only when the UTXO
/// is spent.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BitcoinSignerKeySet(SignerKeySet);

impl BitcoinSignerKeySet {
    /// Create a key set, rejecting duplicate keys and invalid thresholds.
    pub fn new<I>(public_keys: I, signatures_required: u16) -> Result<Self, Error>
    where
        I: IntoIterator<Item = XOnlyPublicKey>,
    {
        let public_keys: Vec<XOnlyPublicKey> = public_keys.into_iter().collect();
        let signer_count = public_keys.len();
        let unique: BTreeSet<XOnlyPublicKey> = public_keys.into_iter().collect();
        if unique.len() != signer_count {
            return Err(Error::DuplicateSignerUtxoKey);
        }
        if signer_count > MAX_SIGNERS {
            return Err(Error::TooManySignerKeys {
                signer_count,
                max_signers: MAX_SIGNERS,
            });
        }
        if signatures_required == 0 || usize::from(signatures_required) > signer_count {
            return Err(Error::InvalidSignerUtxoThreshold {
                signatures_required,
                signer_count,
            });
        }

        let key_set = SignerKeySet::new_unchecked(unique, signatures_required);
        let internal_key = signer_utxo_internal_key(&key_set.signing_script());
        Ok(Self(key_set.with_internal_key(internal_key)))
    }

    /// Derive the key set from the Stacks keys in the registry, using
    /// their public `/0/0` children, as v2 signer outputs and deposit
    /// addresses do.
    pub fn derive_from_registry<I>(public_keys: I, signatures_required: u16) -> Result<Self, Error>
    where
        I: IntoIterator<Item = PublicKey>,
    {
        Self::new(
            public_keys.into_iter().map(derive_signing_public_key),
            signatures_required,
        )
    }

    /// The keys in script order.
    pub fn public_keys(&self) -> &BTreeSet<XOnlyPublicKey> {
        self.0.public_keys()
    }

    /// The number of signatures needed to spend.
    pub fn signatures_required(&self) -> u16 {
        self.0.signatures_required()
    }

    /// The `multi_a` key set of the UTXO's script leaf.
    pub fn key_set(&self) -> &SignerKeySet {
        &self.0
    }

    /// The `multi_a` script of the UTXO's only leaf.
    pub fn signing_script(&self) -> ScriptBuf {
        self.0.signing_script()
    }

    /// The P2TR scriptPubKey of a signers' UTXO locked by this key set.
    pub fn script_pubkey(&self) -> ScriptBuf {
        self.0.script_pubkey()
    }

    /// Parse a script built by [`BitcoinSignerKeySet::signing_script`].
    pub fn parse(signing_script: &Script) -> Result<Self, Error> {
        let key_set =
            SignerKeySet::parse(signing_script).map_err(|_| Error::InvalidSignerUtxoScript)?;
        Self::new(
            key_set.public_keys().iter().copied(),
            key_set.signatures_required(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::derive_signing_secret_key;

    #[test]
    fn epoch_keys_depend_on_seed_and_epoch() {
        let seed = SignerKeySeed::from([1; 32]);
        let other = SignerKeySeed::from([2; 32]);
        let first = KeyEpoch::from_height(1_050);
        let second = KeyEpoch::from_height(3_150);
        let key = seed.epoch_key(first).unwrap();
        assert_eq!(key, seed.epoch_key(first).unwrap());
        assert_ne!(key, seed.epoch_key(second).unwrap());
        assert_ne!(key, other.epoch_key(first).unwrap());
    }

    #[test]
    fn proof_binds_key_identity_and_epoch() {
        let other = SecretKey::from_slice(&[3; 32]).unwrap();
        let seed = SignerKeySeed::from([1; 32]);
        let key = seed.epoch_key(KeyEpoch::from_height(1_050)).unwrap();
        let announcement = EpochKeyAnnouncement::new(&other, &key, KeyEpoch::from_height(1_050));
        assert!(announcement.verify(&other.public_key(SECP256K1)).is_ok());
        let mut changed = announcement;
        changed.epoch = KeyEpoch::from_height(3_150);
        assert!(changed.verify(&other.public_key(SECP256K1)).is_err());
        assert!(announcement.verify(&key.public_key(SECP256K1)).is_err());
        changed = announcement;
        changed.epoch_key = other.public_key(SECP256K1);
        assert!(changed.verify(&other.public_key(SECP256K1)).is_err());
    }

    #[test]
    fn public_bitcoin_child_matches_private_child() {
        let key = SignerKeySeed::from([1; 32])
            .epoch_key(KeyEpoch::from_height(1_050))
            .unwrap();
        let public = derive_signing_public_key(key.public_key(SECP256K1));
        let private = derive_signing_secret_key(key);
        assert_eq!(private.x_only_public_key(SECP256K1).0, public);
    }

    #[test]
    fn key_epochs_follow_pox_midpoints() {
        assert_eq!(KeyEpoch::at_tip(100, 2_100, 1_149), None);
        assert_eq!(
            KeyEpoch::at_tip(100, 2_100, 1_150).map(KeyEpoch::height),
            Some(1_150)
        );
        assert_eq!(
            KeyEpoch::at_tip(100, 2_100, 3_249).map(KeyEpoch::height),
            Some(1_150)
        );
        assert_eq!(
            KeyEpoch::at_tip(100, 2_100, 3_250).map(KeyEpoch::height),
            Some(3_250)
        );
        assert_eq!(KeyEpoch::at_tip(100, 0, 5_000), None);
    }
}
