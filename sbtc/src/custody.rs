//! Hidden-key custody.
//!
//! The signers' UTXO is a P2TR output with a `multi_a` script leaf over
//! custody keys, which stay off chain until the UTXO is spent. Each signer
//! derives its custody keys from a secret seed by BIP32 derivation and
//! uses each key for exactly one UTXO.
//!
//! This module holds the key set, the key derivation and the key
//! announcements that signers exchange before building a new signers'
//! UTXO. It does not decide which keys go in a UTXO; the signer does.

use std::collections::BTreeSet;

use bitcoin::NetworkKind;
use bitcoin::OutPoint;
use bitcoin::Script;
use bitcoin::ScriptBuf;
use bitcoin::XOnlyPublicKey;
use bitcoin::bip32::ChainCode;
use bitcoin::bip32::ChildNumber;
use bitcoin::bip32::Fingerprint;
use bitcoin::bip32::Xpriv;
use bitcoin::bip32::Xpub;
use bitcoin::hashes::Hash as _;
use bitcoin::hashes::HashEngine;
use bitcoin::hashes::sha256;
use secp256k1::Message;
use secp256k1::Parity;
use secp256k1::PublicKey;
use secp256k1::SECP256K1;
use secp256k1::SecretKey;
use secp256k1::ecdsa;

use crate::MAX_SIGNERS;
use crate::SignerKeySet;
use crate::error::Error;

/// The domain separator for proofs of possession.
const PROOF_OF_POSSESSION_DOMAIN: &[u8] = b"sbtc/custody/proof-of-possession/v3";
/// The domain separator for the announcing signer's signature.
const ANNOUNCEMENT_DOMAIN: &[u8] = b"sbtc/custody/announcement/v3";
/// The domain separator for hashing a signing script to an internal key.
const INTERNAL_KEY_DOMAIN: &[u8] = b"sbtc/custody/internal-key/v3";
/// The most transactions in a sweep package, and so the number of key
/// positions in a package. This is Bitcoin Core's default limit on a
/// transaction's unconfirmed ancestors.
pub const CUSTODY_PACKAGE_POSITIONS: usize = 25;
/// The number of hardened levels before the position in a custody path.
const PACKAGE_PATH_LEVELS: usize = 4;
/// Keep a hashed word within BIP32's 31-bit child index range.
const CHILD_INDEX_MASK: u32 = (1 << 31) - 1;

/// The secret seed that a signer derives its custody keys from.
///
/// The seed and any extended key derived from it never leave the signer.
/// It must be independent of the signer's network key: the network key's
/// public key is published, so it gives no protection against an attacker
/// who can compute discrete logs.
#[derive(Clone, PartialEq, Eq)]
pub struct CustodySeed([u8; 32]);

impl std::fmt::Debug for CustodySeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CustodySeed(..)")
    }
}

impl From<[u8; 32]> for CustodySeed {
    fn from(value: [u8; 32]) -> Self {
        Self(value)
    }
}

impl CustodySeed {
    /// Derive this signer's extended key for the package that spends
    /// `outpoint`, built at chain tip `height`.
    ///
    /// Its path is `m/w0'/w1'/w2'/w3'`, where `w0` to `w3` are the first
    /// four 32-bit big-endian words of `sha256(outpoint || height)`, each
    /// with its top bit cleared. These levels are hardened, so nothing
    /// about one package's keys says anything about another's.
    pub fn package_key(&self, outpoint: OutPoint, height: u64) -> Result<Xpriv, Error> {
        let path = CustodyKeyPath { outpoint, height, position: 0 };
        // The network only picks the version bytes of a serialized
        // extended key, and we never serialize these keys.
        let master = Xpriv::new_master(NetworkKind::Main, &self.0).map_err(Error::Bip32)?;
        master
            .derive_priv(SECP256K1, &path.package_child_numbers()?)
            .map_err(Error::Bip32)
    }

    /// Derive this signer's custody private key at `path`.
    ///
    /// The key is the unhardened child `position` of the package's
    /// extended key, see [`CustodySeed::package_key`], so the package's
    /// extended public key gives every position's public key.
    ///
    /// The key is negated if needed so that its public key has an even y
    /// coordinate. Scripts name only the x coordinate, and
    /// [`custody_public_key`] gives back the full key.
    pub fn derive(&self, path: &CustodyKeyPath) -> Result<SecretKey, Error> {
        let key = self
            .package_key(path.outpoint, path.height)?
            .derive_priv(SECP256K1, &[path.position_child_number()?])
            .map_err(Error::Bip32)?
            .private_key;
        match key.x_only_public_key(SECP256K1) {
            (_, Parity::Odd) => Ok(key.negate()),
            (_, Parity::Even) => Ok(key),
        }
    }

    /// Derive this signer's custody public key at `path`. See
    /// [`CustodySeed::derive`].
    pub fn derive_public_key(&self, path: &CustodyKeyPath) -> Result<PublicKey, Error> {
        Ok(self.derive(path)?.public_key(SECP256K1))
    }
}

/// Where a custody key is used: the signers' UTXO that a sweep package
/// spends, the Bitcoin chain tip height the package is built at, and the
/// transaction's position in the package.
///
/// The height gives a package rebuilt after a reorg new keys, even if
/// signing the old one revealed some keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CustodyKeyPath {
    /// The signers' UTXO that the package spends.
    pub outpoint: OutPoint,
    /// The Bitcoin chain tip height that the package is built at, which
    /// is also its transactions' lock time.
    pub height: u64,
    /// The position of the transaction in its package, counted from
    /// zero.
    pub position: u16,
}

impl std::fmt::Display for CustodyKeyPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "position {} of the package spending {} at height {}",
            self.position, self.outpoint, self.height
        )
    }
}

impl CustodyKeyPath {
    /// The hardened BIP32 child numbers of this path's package key.
    fn package_child_numbers(&self) -> Result<[ChildNumber; PACKAGE_PATH_LEVELS], Error> {
        let mut engine = sha256::Hash::engine();
        let data = bitcoin::consensus::serialize(&self.outpoint);
        HashEngine::input(&mut engine, &data);
        HashEngine::input(&mut engine, &self.height.to_le_bytes());

        let hash = sha256::Hash::from_engine(engine).to_byte_array();

        #[rustfmt::skip]
        let [
            a0, a1, a2, a3,
            b0, b1, b2, b3,
            c0, c1, c2, c3,
            d0, d1, d2, d3, ..,
        ] = hash;

        let hardened = |index: u32| ChildNumber::from_hardened_idx(index).map_err(Error::Bip32);
        Ok([
            hardened(u32::from_be_bytes([a0, a1, a2, a3]) & CHILD_INDEX_MASK)?,
            hardened(u32::from_be_bytes([b0, b1, b2, b3]) & CHILD_INDEX_MASK)?,
            hardened(u32::from_be_bytes([c0, c1, c2, c3]) & CHILD_INDEX_MASK)?,
            hardened(u32::from_be_bytes([d0, d1, d2, d3]) & CHILD_INDEX_MASK)?,
        ])
    }

    /// The unhardened BIP32 child number of this path's position.
    fn position_child_number(&self) -> Result<ChildNumber, Error> {
        ChildNumber::from_normal_idx(u32::from(self.position)).map_err(Error::Bip32)
    }

    /// The path of the transaction at `position` in the same package.
    pub fn at_position(&self, position: u16) -> Self {
        Self { position, ..*self }
    }
}

/// Return the public key of a custody key from its x coordinate.
///
/// Signers derive custody keys with an even y coordinate, see
/// [`CustodySeed::derive`].
pub fn custody_public_key(public_key: XOnlyPublicKey) -> PublicKey {
    public_key.public_key(Parity::Even)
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
pub fn custody_internal_key(signing_script: &Script) -> XOnlyPublicKey {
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
/// custody keys, spent through the script path with BIP340 signatures.
/// Its internal key is [`custody_internal_key`] of that leaf's script,
/// so each UTXO has its own. The keys appear on chain only when the UTXO
/// is spent.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CustodyKeySet(SignerKeySet);

impl CustodyKeySet {
    /// Create a key set, rejecting duplicate keys and invalid thresholds.
    pub fn new<I>(public_keys: I, signatures_required: u16) -> Result<Self, Error>
    where
        I: IntoIterator<Item = XOnlyPublicKey>,
    {
        let public_keys: Vec<XOnlyPublicKey> = public_keys.into_iter().collect();
        let signer_count = public_keys.len();
        let unique: BTreeSet<XOnlyPublicKey> = public_keys.into_iter().collect();
        if unique.len() != signer_count {
            return Err(Error::DuplicateCustodyKey);
        }
        if signer_count > MAX_SIGNERS {
            return Err(Error::TooManySignerKeys {
                signer_count,
                max_signers: MAX_SIGNERS,
            });
        }
        if signatures_required == 0 || usize::from(signatures_required) > signer_count {
            return Err(Error::InvalidCustodyThreshold {
                signatures_required,
                signer_count,
            });
        }

        let key_set = SignerKeySet::new_unchecked(unique, signatures_required);
        let internal_key = custody_internal_key(&key_set.signing_script());
        Ok(Self(key_set.with_internal_key(internal_key)))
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

    /// Parse a script built by [`CustodyKeySet::signing_script`].
    pub fn parse(signing_script: &Script) -> Result<Self, Error> {
        let key_set =
            SignerKeySet::parse(signing_script).map_err(|_| Error::InvalidCustodyScript)?;
        Self::new(
            key_set.public_keys().iter().copied(),
            key_set.signatures_required(),
        )
    }
}

/// A signer's announcement of the custody keys it will use in a sweep
/// package that spends the signers' UTXO at `outpoint`, built at chain
/// tip `height`.
///
/// The announcement carries the signer's extended public key for the
/// package, which gives its key for each of the
/// [`CUSTODY_PACKAGE_POSITIONS`] positions. It is bound to the outpoint
/// and the height, so an old one never matches a later package. The
/// announcing signer signs it with its network key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CustodyKeyAnnouncement {
    /// The signers' UTXO that the package spends.
    pub outpoint: OutPoint,
    /// The Bitcoin chain tip height that the package is built at.
    pub height: u64,
    /// The announcing signer's network public key.
    pub signer: PublicKey,
    /// The public key of the signer's extended key for the package.
    pub package_key: PublicKey,
    /// The chain code of the signer's extended key for the package.
    pub chain_code: ChainCode,
    /// A signature by `package_key` over the signer, the outpoint, the
    /// height and the extended public key.
    pub proof_of_possession: ecdsa::Signature,
    /// A signature by `signer` over every other field.
    pub signature: ecdsa::Signature,
}

impl CustodyKeyAnnouncement {
    /// Create and sign an announcement from the signer's extended key for
    /// the package.
    pub fn new(network_key: &SecretKey, outpoint: OutPoint, height: u64, package: &Xpriv) -> Self {
        let signer = network_key.public_key(SECP256K1);
        let package_key = package.private_key.public_key(SECP256K1);
        let chain_code = package.chain_code;
        let message =
            proof_of_possession_message(&signer, &outpoint, height, &package_key, &chain_code);
        let proof_of_possession = SECP256K1.sign_ecdsa(&message, &package.private_key);
        let message = announcement_message(
            &signer,
            &outpoint,
            height,
            &package_key,
            &chain_code,
            &proof_of_possession,
        );
        let signature = SECP256K1.sign_ecdsa(&message, network_key);
        Self {
            outpoint,
            height,
            signer,
            package_key,
            chain_code,
            proof_of_possession,
            signature,
        }
    }

    /// Create and sign this signer's announcement for a package that
    /// spends `outpoint` at chain tip `height`, with keys derived from
    /// `seed`.
    pub fn from_seed(
        network_key: &SecretKey,
        seed: &CustodySeed,
        outpoint: OutPoint,
        height: u64,
    ) -> Result<Self, Error> {
        let package = seed.package_key(outpoint, height)?;
        Ok(Self::new(network_key, outpoint, height, &package))
    }

    /// The key path of the transaction at `position` in the package.
    pub fn path(&self, position: u16) -> CustodyKeyPath {
        CustodyKeyPath {
            outpoint: self.outpoint,
            height: self.height,
            position,
        }
    }

    /// The signer's custody key for the signers' UTXO that the
    /// transaction at `position` creates.
    pub fn custody_key(&self, position: u16) -> Result<XOnlyPublicKey, Error> {
        let xpub = Xpub {
            network: NetworkKind::Main,
            depth: PACKAGE_PATH_LEVELS as u8,
            parent_fingerprint: Fingerprint::default(),
            child_number: ChildNumber::from_normal_idx(0).map_err(Error::Bip32)?,
            public_key: self.package_key,
            chain_code: self.chain_code,
        };
        let child = xpub
            .ckd_pub(SECP256K1, self.path(position).position_child_number()?)
            .map_err(Error::Bip32)?;
        Ok(child.public_key.x_only_public_key().0)
    }

    /// Check the proof of possession and the signer's signature.
    pub fn verify(&self) -> Result<(), Error> {
        let message = proof_of_possession_message(
            &self.signer,
            &self.outpoint,
            self.height,
            &self.package_key,
            &self.chain_code,
        );
        SECP256K1
            .verify_ecdsa(&message, &self.proof_of_possession, &self.package_key)
            .map_err(|_| Error::InvalidProofOfPossession(self.package_key))?;

        let message = announcement_message(
            &self.signer,
            &self.outpoint,
            self.height,
            &self.package_key,
            &self.chain_code,
            &self.proof_of_possession,
        );
        SECP256K1
            .verify_ecdsa(&message, &self.signature, &self.signer)
            .map_err(|_| Error::InvalidAnnouncementSignature(self.signer))
    }
}

fn outpoint_bytes(outpoint: &OutPoint) -> [u8; 36] {
    let mut bytes = [0u8; 36];
    bytes[..32].copy_from_slice(&outpoint.txid.to_byte_array());
    bytes[32..].copy_from_slice(&outpoint.vout.to_le_bytes());
    bytes
}

fn proof_of_possession_message(
    signer: &PublicKey,
    outpoint: &OutPoint,
    height: u64,
    package_key: &PublicKey,
    chain_code: &ChainCode,
) -> Message {
    let mut engine = sha256::Hash::engine();
    engine.input(PROOF_OF_POSSESSION_DOMAIN);
    engine.input(&signer.serialize());
    engine.input(&outpoint_bytes(outpoint));
    engine.input(&height.to_le_bytes());
    engine.input(&package_key.serialize());
    engine.input(chain_code.as_bytes());
    Message::from_digest(sha256::Hash::from_engine(engine).to_byte_array())
}

fn announcement_message(
    signer: &PublicKey,
    outpoint: &OutPoint,
    height: u64,
    package_key: &PublicKey,
    chain_code: &ChainCode,
    proof_of_possession: &ecdsa::Signature,
) -> Message {
    let mut engine = sha256::Hash::engine();
    engine.input(ANNOUNCEMENT_DOMAIN);
    engine.input(&signer.serialize());
    engine.input(&outpoint_bytes(outpoint));
    engine.input(&height.to_le_bytes());
    engine.input(&package_key.serialize());
    engine.input(chain_code.as_bytes());
    engine.input(&proof_of_possession.serialize_compact());
    Message::from_digest(sha256::Hash::from_engine(engine).to_byte_array())
}

#[cfg(test)]
mod tests {
    use bitcoin::Txid;

    use super::*;

    fn seed(byte: u8) -> CustodySeed {
        CustodySeed::from([byte; 32])
    }

    fn outpoint() -> OutPoint {
        OutPoint::new(Txid::from_byte_array([7; 32]), 1)
    }

    /// A key path for the first position of a package that spends the
    /// output with the given index of a fixed transaction.
    fn path(index: u32) -> CustodyKeyPath {
        CustodyKeyPath {
            outpoint: OutPoint::new(Txid::from_byte_array([3; 32]), index),
            height: 100,
            position: 0,
        }
    }

    fn x_only_key(seed_byte: u8, index: u32) -> XOnlyPublicKey {
        seed(seed_byte)
            .derive_public_key(&path(index))
            .unwrap()
            .x_only_public_key()
            .0
    }

    /// Derivation gives distinct keys per outpoint, height and position,
    /// and the same key for the same path.
    #[test]
    fn derivation_is_deterministic_and_separated() {
        let seed = seed(1);
        let key = |path: CustodyKeyPath| seed.derive_public_key(&path).unwrap();
        let base = path(0);
        let a = key(base);

        let others = [
            key(path(1)),
            key(CustodyKeyPath { height: 101, ..base }),
            key(base.at_position(1)),
            key(CustodyKeyPath {
                outpoint: OutPoint::new(Txid::from_byte_array([4; 32]), 0),
                ..base
            }),
        ];
        for other in others {
            assert_ne!(a, other);
        }
        assert_eq!(a, key(base));
    }

    /// The path is four hardened 31-bit words of the hash of the outpoint
    /// and height, then the unhardened position.
    #[test]
    fn custody_path_comes_from_the_outpoint_height_and_position() {
        let path = path(5).at_position(7);
        let numbers = path.package_child_numbers().unwrap();
        let mut preimage = bitcoin::consensus::serialize(&path.outpoint);
        preimage.extend_from_slice(&path.height.to_le_bytes());
        let hash = sha256::Hash::hash(&preimage).to_byte_array();

        for level in 0..PACKAGE_PATH_LEVELS {
            let word = u32::from_be_bytes(hash[4 * level..4 * level + 4].try_into().unwrap());
            assert_eq!(
                numbers[level],
                ChildNumber::from_hardened_idx(word & CHILD_INDEX_MASK).unwrap()
            );
        }
        assert_eq!(
            path.position_child_number().unwrap(),
            ChildNumber::from_normal_idx(7).unwrap()
        );
    }

    #[test]
    fn key_set_script_round_trips() {
        let keys = (0..5).map(|i| x_only_key(2, i));
        let key_set = CustodyKeySet::new(keys, 4).unwrap();
        let script = key_set.signing_script();

        assert_eq!(CustodyKeySet::parse(&script).unwrap(), key_set);
        assert!(key_set.script_pubkey().is_p2tr());
    }

    /// Each key set has its own internal key, hashed from its script, and
    /// its control block reveals it. None is the fixed v2 NUMS key.
    #[test]
    fn key_sets_have_their_own_internal_keys() {
        let first = CustodyKeySet::new((0..5).map(|i| x_only_key(2, i)), 4).unwrap();
        let second = CustodyKeySet::new((5..10).map(|i| x_only_key(2, i)), 4).unwrap();
        let fewer = CustodyKeySet::new((0..5).map(|i| x_only_key(2, i)), 3).unwrap();

        let internal_keys =
            [&first, &second, &fewer].map(|key_set| key_set.key_set().control_block().internal_key);
        for (key_set, internal_key) in [&first, &second, &fewer].iter().zip(internal_keys) {
            assert_eq!(
                internal_key,
                custody_internal_key(&key_set.signing_script())
            );
            assert_ne!(internal_key, *crate::V2_UNSPENDABLE_TAPROOT_KEY);
        }
        assert_ne!(internal_keys[0], internal_keys[1]);
        assert_ne!(internal_keys[0], internal_keys[2]);

        let v2 = SignerKeySet::new(first.public_keys().iter().copied(), 4).unwrap();
        assert_ne!(v2.script_pubkey(), first.script_pubkey());
    }

    #[test]
    fn key_set_rejects_duplicates_and_bad_thresholds() {
        let key = x_only_key(3, 0);
        let other = x_only_key(3, 1);

        assert!(matches!(
            CustodyKeySet::new([key, key], 1),
            Err(Error::DuplicateCustodyKey)
        ));
        assert!(CustodyKeySet::new([key, other], 0).is_err());
        assert!(CustodyKeySet::new([key, other], 3).is_err());
    }

    /// Custody keys have an even y coordinate, so the full key comes back
    /// from the x-only key in a script.
    #[test]
    fn custody_keys_have_even_y() {
        for index in 0..32 {
            let public_key = seed(4).derive_public_key(&path(index)).unwrap();
            let (x_only, parity) = public_key.x_only_public_key();
            assert_eq!(parity, Parity::Even);
            assert_eq!(custody_public_key(x_only), public_key);
        }
    }

    #[test]
    fn announcement_verifies_and_binds_its_fields() {
        let network_key = SecretKey::from_slice(&[11; 32]).unwrap();
        let announcement =
            CustodyKeyAnnouncement::from_seed(&network_key, &seed(6), outpoint(), 100).unwrap();
        announcement.verify().unwrap();

        let mut moved = announcement.clone();
        moved.outpoint.vout += 1;
        assert!(moved.verify().is_err());

        let mut later = announcement.clone();
        later.height += 1;
        assert!(later.verify().is_err());

        let other = seed(7).package_key(outpoint(), 100).unwrap();
        let mut swapped_chain_code = announcement.clone();
        swapped_chain_code.chain_code = other.chain_code;
        assert!(swapped_chain_code.verify().is_err());

        let mut swapped_key = announcement;
        swapped_key.package_key = other.private_key.public_key(SECP256K1);
        assert!(matches!(
            swapped_key.verify(),
            Err(Error::InvalidProofOfPossession(_))
        ));
    }

    /// The announcement's extended public key gives the same keys that
    /// the signer derives privately, at every position.
    #[test]
    fn announced_keys_match_derived_keys() {
        let network_key = SecretKey::from_slice(&[11; 32]).unwrap();
        let seed = seed(8);
        let announcement =
            CustodyKeyAnnouncement::from_seed(&network_key, &seed, outpoint(), 100).unwrap();
        for position in 0..CUSTODY_PACKAGE_POSITIONS as u16 {
            let derived = seed
                .derive_public_key(&announcement.path(position))
                .unwrap();
            let announced = announcement.custody_key(position).unwrap();
            assert_eq!(custody_public_key(announced), derived);
        }
    }
}
