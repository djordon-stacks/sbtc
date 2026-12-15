//! Hidden-key custody in the signer.
//!
//! Each signer announces, for the signers' UTXO that the next sweep
//! package spends and the current chain tip height, the custody keys it
//! will use at every position in the package. The coordinator puts the
//! signed announcements in its sweep proposal, and every signer builds
//! each transaction's new signers' UTXO from the keys at its position. A
//! signer only tracks its own keys: it signs a package only if every new
//! key set holds its key for that position, and relies on the
//! announcements' signatures and bindings for everyone else's.
//!
//! See `sbtc::custody` for the scripts and the announcement format.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use bitcoin::OutPoint;
use bitcoin::Transaction;
use bitcoin::Txid;
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash as _;
use sbtc::custody::CUSTODY_PACKAGE_POSITIONS;
use sbtc::custody::CustodyKeyAnnouncement;
use sbtc::custody::CustodyKeyPath;
use sbtc::custody::CustodyKeySet;
use sbtc::custody::CustodySeed;
use sbtc::custody::custody_public_key;
use sbtc::settlement::KeyRotation;
use sbtc::settlement::parse_op_return;
use secp256k1::SECP256K1;

use crate::bitcoin::BitcoinInteract as _;
use crate::bitcoin::utxo::SettlementContext;
use crate::context::Context;
use crate::error::Error;
use crate::keys::PrivateKey;
use crate::keys::PublicKey;
use crate::message::CustodySignatureResponse;
use crate::storage::DbRead as _;
use crate::storage::DbWrite as _;
use crate::storage::model;

/// Return this signer's custody seed.
pub fn custody_seed<C: Context>(ctx: &C) -> Result<CustodySeed, Error> {
    ctx.config()
        .signer
        .hidden_key_custody
        .as_ref()
        .map(|config| config.custody_seed.clone())
        .ok_or(Error::HiddenKeyCustodyNotConfigured)
}

/// Return the private key of one of this signer's custody keys.
fn secret_key<C: Context>(ctx: &C, key: &model::CustodyKey) -> Result<secp256k1::SecretKey, Error> {
    let secret_key = custody_seed(ctx)?.derive(&key.path)?;
    if PublicKey::from(secret_key.public_key(SECP256K1)) != key.public_key {
        return Err(Error::CustodyKeyMismatch);
    }
    Ok(secret_key)
}

/// Create this signer's announcement for a sweep package that spends the
/// signers' UTXO at `outpoint`, built at chain tip `height`.
///
/// Every key is derived from the custody seed and its path, so the
/// announcement needs no state: announcing again for the same outpoint
/// and height gives the same keys, and no two paths share a key, whatever
/// the database holds.
pub fn own_announcement<C: Context>(
    ctx: &C,
    network_key: &PrivateKey,
    outpoint: OutPoint,
    height: u64,
) -> Result<CustodyKeyAnnouncement, Error> {
    let seed = custody_seed(ctx)?;
    let network_secret = secp256k1::SecretKey::from(*network_key);
    Ok(CustodyKeyAnnouncement::from_seed(
        &network_secret,
        &seed,
        outpoint,
        height,
    )?)
}

/// Check one announcement from a peer before recording it.
pub fn check_announcement(
    announcement: &CustodyKeyAnnouncement,
    sender: &PublicKey,
    signer_set: &BTreeSet<PublicKey>,
) -> Result<(), Error> {
    let signer = PublicKey::from(announcement.signer);
    if &signer != sender || !signer_set.contains(&signer) {
        return Err(Error::CustodyAnnouncementSigner(signer));
    }
    announcement.verify()?;
    Ok(())
}

/// How many keys a key set must have beyond its threshold, so that the
/// signers' UTXO it locks can be spent with that many signers unavailable.
pub const CUSTODY_KEY_MARGIN: usize = 2;

/// The fewest keys a key set may have: [`CUSTODY_KEY_MARGIN`] more than
/// the threshold, or every member when the signer set is smaller.
pub fn min_custody_keys(signer_count: usize, signatures_required: u16) -> usize {
    signer_count.min(usize::from(signatures_required) + CUSTODY_KEY_MARGIN)
}

/// Build the key sets of every package position from announcements.
///
/// Every announcement must be signed by a member of `signer_set`, carry
/// valid proofs of possession and be bound to `outpoint` and `height`,
/// and each member may announce once. Members without an announcement are
/// left out, but the threshold stays `signatures_required`, so each set
/// needs [`CUSTODY_KEY_MARGIN`] keys more than that, or every member when
/// the set is smaller. The result has the key set of the signers' UTXO that
/// each package position creates.
pub fn resolve_announcements(
    announcements: &[CustodyKeyAnnouncement],
    outpoint: &OutPoint,
    height: u64,
    signer_set: &BTreeSet<PublicKey>,
    signatures_required: u16,
) -> Result<Vec<CustodyKeySet>, Error> {
    let mut by_signer = BTreeMap::new();
    for announcement in announcements {
        let signer = PublicKey::from(announcement.signer);
        if !signer_set.contains(&signer) {
            return Err(Error::CustodyAnnouncementSigner(signer));
        }
        if &announcement.outpoint != outpoint || announcement.height != height {
            return Err(Error::CustodyAnnouncementOutpoint(announcement.outpoint));
        }
        announcement.verify()?;
        if by_signer.insert(signer, announcement).is_some() {
            return Err(Error::CustodyAnnouncementSigner(signer));
        }
    }

    let required = min_custody_keys(signer_set.len(), signatures_required);
    if by_signer.len() < required {
        return Err(Error::TooFewCustodyAnnouncements {
            announced: by_signer.len(),
            required,
        });
    }

    (0..CUSTODY_PACKAGE_POSITIONS as u16)
        .map(|position| {
            let keys = by_signer
                .values()
                .map(|announcement| announcement.custody_key(position))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(CustodyKeySet::new(keys, signatures_required)?)
        })
        .collect()
}

/// Check that `key_set`, resolved for the transaction at `path`, includes
/// this signer's own key for that path and no other key of ours, and
/// record the key so that this signer finds it in scripts.
///
/// An attacker who can compute discrete logs can forge every signer's
/// announcement from its published network key. Since every signer that
/// signs has its own key in the set, such an attacker holds at most
/// `n - signatures_required` of the `n` keys, fewer than the threshold.
pub async fn check_own_key<C: Context>(
    ctx: &C,
    key_set: &CustodyKeySet,
    path: CustodyKeyPath,
) -> Result<(), Error> {
    let public_key = custody_seed(ctx)?.derive_public_key(&path)?;
    if !key_set
        .public_keys()
        .contains(&public_key.x_only_public_key().0)
    {
        return Err(Error::OwnCustodyKeyMissing(path));
    }
    let own = model::CustodyKey {
        path,
        public_key: public_key.into(),
    };
    let db = ctx.get_storage_mut();
    db.write_custody_key(&own).await?;

    for public_key in key_set.public_keys() {
        let public_key = custody_public_key(*public_key).into();
        let Some(key) = db.get_custody_key(&public_key).await? else {
            continue;
        };
        if key.public_key != own.public_key {
            return Err(Error::CustodyKeyMismatch);
        }
    }
    Ok(())
}

/// Return the confirmed sweep with `txid`.
///
/// Bitcoin Core finds a confirmed transaction without `-txindex` only
/// given its block, so we look the sweep up in the blocks that our
/// database has it in.
async fn get_sweep<C: Context>(ctx: &C, txid: &Txid) -> Result<Option<Transaction>, Error> {
    let client = ctx.get_bitcoin_client();
    let block_hashes = ctx
        .get_storage()
        .get_bitcoin_blocks_with_transaction(&(*txid).into())
        .await?;
    for block_hash in block_hashes {
        if let Some(tx) = client.get_tx(txid, &block_hash.into()).await? {
            return Ok(Some(tx));
        }
    }
    Ok(None)
}

/// Return the key path of the hidden-key sweep with `txid`.
///
/// A hidden-key sweep's lock time is the chain tip height its package was
/// built at, and its `OP_RETURN` holds its position in the package. The
/// package's anchor is that many first inputs back.
async fn sweep_key_path<C: Context>(ctx: &C, txid: &Txid) -> Result<Option<CustodyKeyPath>, Error> {
    let Some(tx) = get_sweep(ctx, txid).await? else {
        return Ok(None);
    };
    let LockTime::Blocks(height) = tx.lock_time else {
        return Ok(None);
    };
    let Some((package, _)) = tx
        .output
        .get(1)
        .and_then(|output| parse_op_return(&output.script_pubkey))
    else {
        return Ok(None);
    };
    let Some(mut anchor) = tx.input.first().map(|input| input.previous_output) else {
        return Ok(None);
    };
    for _ in 0..package.position() {
        let Some(parent) = get_sweep(ctx, &anchor.txid).await? else {
            return Ok(None);
        };
        let Some(input) = parent.input.first() else {
            return Ok(None);
        };
        anchor = input.previous_output;
    }
    Ok(Some(CustodyKeyPath {
        outpoint: anchor,
        height: height.to_consensus_u32().into(),
        position: package.position().into(),
    }))
}

/// Record this signer's key in `key_set`, the key set that locks the
/// signers' UTXO at `utxo`, if the database has none of its keys, as
/// after restoring an old backup.
///
/// The key's path can be read back from the sweep that created `utxo`,
/// so the key can be derived again. Without its row, this signer could
/// not find its key when it signs.
pub async fn recover_input_key<C: Context>(
    ctx: &C,
    utxo: &OutPoint,
    key_set: &CustodyKeySet,
) -> Result<(), Error> {
    let db = ctx.get_storage_mut();
    for public_key in key_set.public_keys() {
        let public_key = custody_public_key(*public_key).into();
        if db.get_custody_key(&public_key).await?.is_some() {
            return Ok(());
        }
    }

    let Some(path) = sweep_key_path(ctx, &utxo.txid).await? else {
        return Ok(());
    };
    let public_key = custody_seed(ctx)?.derive_public_key(&path)?;
    if !key_set
        .public_keys()
        .contains(&public_key.x_only_public_key().0)
    {
        return Ok(());
    }

    tracing::info!(%utxo, %path, "recovered this signer's key for the signers' UTXO");
    let key = model::CustodyKey {
        path,
        public_key: public_key.into(),
    };
    db.write_custody_key(&key).await
}

/// Return the signer set and threshold that lock the next signers' UTXO.
///
/// These are the configured ones. They differ from the registry's during a
/// rotation, when the sweep that locks the BTC to the new set also commits
/// to the rotation.
pub fn custody_signer_set<C: Context>(ctx: &C) -> (BTreeSet<PublicKey>, u16) {
    let config = &ctx.config().signer;
    (
        config.bootstrap_signing_set.clone(),
        config.bootstrap_signatures_required,
    )
}

/// Return the rotation that a sweep built on `chain_tip` commits to: the
/// configured signer set and threshold, when the registry holds others.
///
/// The registry key identifies the rotation by the chain tip, as v2
/// rotations do.
pub fn key_rotation<C: Context>(
    ctx: &C,
    chain_tip: &model::BitcoinBlockHash,
) -> Option<KeyRotation> {
    let (signer_set, signatures_required) = custody_signer_set(ctx);
    let registry = ctx.state().registry_signer_set_info()?;
    if registry.matches(&signer_set, signatures_required) {
        return None;
    }
    Some(KeyRotation {
        new_keys: signer_set.into_iter().map(Into::into).collect(),
        signatures_required,
        aggregate_key: model::RegistryKey::V2(*chain_tip).to_bytes(),
    })
}

/// Return the settlement context of a sweep package built on `chain_tip`
/// at `height`, from the key sets of its positions. Its count is 0 until
/// the package is built.
pub fn settlement_context<C: Context>(
    ctx: &C,
    chain_tip: &model::BitcoinBlockHash,
    height: u64,
    positions: Vec<CustodyKeySet>,
    announcements: Vec<CustodyKeyAnnouncement>,
) -> Result<SettlementContext, Error> {
    let mut actions = ctx
        .config()
        .signer
        .hidden_key_custody
        .as_ref()
        .map(|config| config.admin_actions.to_admin_actions())
        .transpose()?
        .unwrap_or_default();
    actions.rotate_keys = key_rotation(ctx, chain_tip);
    Ok(SettlementContext {
        actions,
        height,
        positions,
        position: 0,
        count: 0,
        announcements,
    })
}

/// Sign a v3 sighash with this signer's key in the identified key set.
pub async fn sign_custody_sighash<C: Context>(
    ctx: &C,
    key_set_id: &model::KeySetId,
    sighash: model::SigHash,
) -> Result<CustodySignatureResponse, Error> {
    let db = ctx.get_storage();
    let key_set = db
        .get_custody_key_set(key_set_id)
        .await?
        .ok_or(Error::MissingCustodyKeySet)?;

    let mut own = None;
    for public_key in key_set.public_keys() {
        let public_key = custody_public_key(*public_key).into();
        if let Some(key) = db.get_custody_key(&public_key).await? {
            own = Some(key);
            break;
        }
    }
    let key = own.ok_or(Error::CustodyKeyMismatch)?;
    let secret_key = secret_key(ctx, &key)?;

    let keypair = secp256k1::Keypair::from_secret_key(SECP256K1, &secret_key);
    let message = secp256k1::Message::from_digest(sighash.to_byte_array());
    Ok(CustodySignatureResponse {
        sighash,
        public_key: key.public_key,
        signature: SECP256K1.sign_schnorr(&message, &keypair),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use bitcoin::Amount;
    use bitcoin::ScriptBuf;
    use bitcoin::TxIn;
    use bitcoin::TxOut;
    use bitcoin::script::PushBytesBuf;
    use bitcoin::transaction::Version;

    use crate::config::HiddenKeyCustodyConfig;
    use crate::context::SignerState;
    use crate::stacks::api::SignerSetInfo;
    use crate::storage::memory::SharedStore;
    use crate::testing::context::BuildContext as _;
    use crate::testing::context::ConfigureMockedClients as _;
    use crate::testing::context::ConfigureSettings as _;
    use crate::testing::context::ConfigureStorage as _;
    use crate::testing::context::TestContext;
    use crate::testing::context::WrappedMockBitcoinInteract;
    use crate::testing::context::WrappedMockEmilyInteract;
    use crate::testing::context::WrappedMockStacksInteract;

    /// The chain tip height the tests' packages are built at.
    const HEIGHT: u64 = 100;

    type MockedContext = TestContext<
        SharedStore,
        WrappedMockBitcoinInteract,
        WrappedMockStacksInteract,
        WrappedMockEmilyInteract,
    >;

    fn network_key(byte: u8) -> secp256k1::SecretKey {
        secp256k1::SecretKey::from_slice(&[byte; 32]).unwrap()
    }

    fn seed(byte: u8) -> CustodySeed {
        CustodySeed::from([byte; 32])
    }

    /// The announcement of the signer whose network key and custody seed
    /// are both made of `byte`.
    fn announcement(byte: u8, outpoint: OutPoint) -> CustodyKeyAnnouncement {
        CustodyKeyAnnouncement::from_seed(&network_key(byte), &seed(byte), outpoint, HEIGHT)
            .unwrap()
    }

    fn signer_set(bytes: &[u8]) -> BTreeSet<PublicKey> {
        bytes
            .iter()
            .map(|byte| network_key(*byte).public_key(SECP256K1).into())
            .collect()
    }

    fn outpoint(vout: u32) -> OutPoint {
        OutPoint::new(Txid::from_byte_array([9; 32]), vout)
    }

    fn path(anchor: OutPoint, position: u16) -> CustodyKeyPath {
        CustodyKeyPath {
            outpoint: anchor,
            height: HEIGHT,
            position,
        }
    }

    /// A context whose custody seed is the one `announcement(byte, ..)`
    /// uses.
    fn context(byte: u8) -> MockedContext {
        TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.hidden_key_custody = Some(HiddenKeyCustodyConfig {
                    custody_seed: seed(byte),
                    activation_height: 0u64.into(),
                    settlement_deployer: None,
                    admin_actions: Default::default(),
                });
            })
            .build()
    }

    #[test]
    fn resolves_announcements_into_key_sets_per_position() {
        let announcements: Vec<_> = [1, 2, 3, 4]
            .map(|byte| announcement(byte, outpoint(0)))
            .into();
        let positions = resolve_announcements(
            &announcements,
            &outpoint(0),
            HEIGHT,
            &signer_set(&[1, 2, 3, 4, 5]),
            2,
        )
        .unwrap();

        assert_eq!(positions.len(), CUSTODY_PACKAGE_POSITIONS);
        for key_set in &positions {
            assert_eq!(key_set.public_keys().len(), 4);
            assert_eq!(key_set.signatures_required(), 2);
        }
        assert_ne!(positions[0], positions[1]);
    }

    /// An announcement bound to another outpoint or height, as a replayed
    /// old one would be, is rejected.
    #[test]
    fn rejects_announcements_for_other_outpoints_and_heights() {
        let set = signer_set(&[1, 2]);
        let announcements = vec![announcement(1, outpoint(0)), announcement(2, outpoint(1))];
        let result = resolve_announcements(&announcements, &outpoint(0), HEIGHT, &set, 2);
        assert!(matches!(result, Err(Error::CustodyAnnouncementOutpoint(_))));

        let announcements = vec![announcement(1, outpoint(0)), announcement(2, outpoint(0))];
        let result = resolve_announcements(&announcements, &outpoint(0), HEIGHT + 1, &set, 2);
        assert!(matches!(result, Err(Error::CustodyAnnouncementOutpoint(_))));
    }

    #[test]
    fn rejects_outsiders_duplicates_and_too_few_keys() {
        let set = signer_set(&[1, 2]);
        let outsider = vec![announcement(1, outpoint(0)), announcement(5, outpoint(0))];
        let result = resolve_announcements(&outsider, &outpoint(0), HEIGHT, &set, 2);
        assert!(matches!(result, Err(Error::CustodyAnnouncementSigner(_))));

        let duplicate = vec![announcement(1, outpoint(0)), announcement(1, outpoint(0))];
        let result = resolve_announcements(&duplicate, &outpoint(0), HEIGHT, &set, 1);
        assert!(matches!(result, Err(Error::CustodyAnnouncementSigner(_))));

        let too_few = vec![announcement(1, outpoint(0))];
        let result = resolve_announcements(&too_few, &outpoint(0), HEIGHT, &set, 2);
        assert!(matches!(
            result,
            Err(Error::TooFewCustodyAnnouncements { .. })
        ));
    }

    /// A key set needs `CUSTODY_KEY_MARGIN` keys beyond its threshold, so
    /// three of five signers announcing is not enough for a threshold of 2,
    /// though it meets the threshold.
    #[test]
    fn rejects_key_sets_without_the_margin() {
        let set = signer_set(&[1, 2, 3, 4, 5]);
        let announcements: Vec<_> = [1, 2, 3].map(|byte| announcement(byte, outpoint(0))).into();
        let result = resolve_announcements(&announcements, &outpoint(0), HEIGHT, &set, 2);
        assert!(matches!(
            result,
            Err(Error::TooFewCustodyAnnouncements { announced: 3, required: 4 })
        ));

        let result = resolve_announcements(&announcements, &outpoint(0), HEIGHT, &set, 1);
        assert!(result.is_ok());
    }

    /// A signer that sends different peers different announcements gets
    /// nothing from it: whichever one the coordinator includes is checked
    /// the same way, and both hold its own keys.
    #[test]
    fn equivocation_only_picks_between_the_signers_own_keys() {
        let first =
            CustodyKeyAnnouncement::from_seed(&network_key(7), &seed(7), outpoint(0), HEIGHT)
                .unwrap();
        let second =
            CustodyKeyAnnouncement::from_seed(&network_key(7), &seed(8), outpoint(0), HEIGHT)
                .unwrap();
        let others = [1, 2].map(|byte| announcement(byte, outpoint(0)));
        let set = signer_set(&[1, 2, 7]);

        for chosen in [first, second] {
            let mut announcements = others.to_vec();
            announcements.push(chosen.clone());
            let positions =
                resolve_announcements(&announcements, &outpoint(0), HEIGHT, &set, 2).unwrap();
            for (key_set, position) in positions.iter().zip(0..) {
                let custody_key = chosen.custody_key(position).unwrap();
                assert!(key_set.public_keys().contains(&custody_key));
            }
        }
    }

    /// A signer's announcement for another outpoint or height replaces
    /// only its own, and announcements from outside the signer set are
    /// dropped.
    #[test]
    fn announcement_state_keeps_one_per_member() {
        let state = SignerState::default();
        let set = signer_set(&[1, 2, 3]);
        for byte in [1, 2, 3] {
            state.record_custody_announcement(announcement(byte, outpoint(0)), &set);
        }
        assert_eq!(state.custody_announcements(&outpoint(0), HEIGHT).len(), 3);
        assert!(
            state
                .custody_announcements(&outpoint(0), HEIGHT + 1)
                .is_empty()
        );

        // Signer 3 moves on to another outpoint, as when it sees a block
        // that we have not seen yet.
        state.record_custody_announcement(announcement(3, outpoint(1)), &set);
        assert_eq!(state.custody_announcements(&outpoint(0), HEIGHT).len(), 2);
        assert_eq!(state.custody_announcements(&outpoint(1), HEIGHT).len(), 1);

        // Outsiders are not recorded, and members who leave are pruned.
        state.record_custody_announcement(announcement(4, outpoint(0)), &set);
        assert_eq!(state.custody_announcements(&outpoint(0), HEIGHT).len(), 2);
        let smaller = signer_set(&[1, 3]);
        state.record_custody_announcement(announcement(1, outpoint(0)), &smaller);
        assert_eq!(state.custody_announcements(&outpoint(0), HEIGHT).len(), 1);
    }

    /// Our own announcement matches what `announcement` builds, so the
    /// other tests' announcements stand in for real ones, and it depends
    /// only on the seed, the outpoint and the height.
    #[test]
    fn own_announcement_is_derived_from_the_path() {
        let ctx = context(1);
        let own = own_announcement(&ctx, &network_key(1).into(), outpoint(0), HEIGHT).unwrap();
        assert_eq!(own, announcement(1, outpoint(0)));

        let later =
            own_announcement(&ctx, &network_key(1).into(), outpoint(0), HEIGHT + 1).unwrap();
        let other = own_announcement(&ctx, &network_key(1).into(), outpoint(1), HEIGHT).unwrap();
        for announcement in [later, other] {
            assert_ne!(announcement.package_key, own.package_key);
            assert_ne!(announcement.chain_code, own.chain_code);
        }
    }

    /// A signer refuses a key set that leaves it out, even when every
    /// announcement in it is valid. Here the coordinator, or an attacker
    /// who forged announcements, replaced signer 1's announcement with
    /// one for an attacker's keys.
    #[tokio::test]
    async fn refuses_key_sets_without_our_key() {
        let ctx = context(1);
        let set = signer_set(&[1, 2, 3]);
        let anchor = outpoint(0);

        let honest: Vec<_> = [1, 2, 3].map(|byte| announcement(byte, anchor)).into();
        let positions = resolve_announcements(&honest, &anchor, HEIGHT, &set, 2).unwrap();
        for position in [0, 3] {
            let key_set = &positions[usize::from(position)];
            check_own_key(&ctx, key_set, path(anchor, position))
                .await
                .unwrap();
        }
        // Our key at one position does not stand in for another.
        let result = check_own_key(&ctx, &positions[1], path(anchor, 2)).await;
        assert!(matches!(result, Err(Error::OwnCustodyKeyMissing(_))));

        let forged =
            CustodyKeyAnnouncement::from_seed(&network_key(1), &seed(9), anchor, HEIGHT).unwrap();
        let mut replaced: Vec<_> = [2, 3].map(|byte| announcement(byte, anchor)).into();
        replaced.push(forged);
        let positions = resolve_announcements(&replaced, &anchor, HEIGHT, &set, 2).unwrap();
        let result = check_own_key(&ctx, &positions[0], path(anchor, 0)).await;
        assert!(matches!(result, Err(Error::OwnCustodyKeyMissing(_))));
    }

    /// A sweep at `position` of a package of two, with its signers' UTXO
    /// and its settlement `OP_RETURN`.
    fn sweep(previous_output: OutPoint, lock_time: u32, position: u8) -> Transaction {
        let mut data = b"X2".to_vec();
        data.extend([3, position, 2]);
        data.extend([0; 32]);
        let op_return = ScriptBuf::new_op_return(PushBytesBuf::try_from(data).unwrap());
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_height(lock_time).unwrap(),
            input: vec![TxIn {
                previous_output,
                ..Default::default()
            }],
            output: vec![
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: ScriptBuf::new(),
                },
                TxOut {
                    value: Amount::ZERO,
                    script_pubkey: op_return,
                },
            ],
        }
    }

    /// A signer whose database lost its key rows finds its key in the
    /// current signers' UTXO again from the sweep that created it: the
    /// lock time gives the height, and the position in its `OP_RETURN`
    /// says how many sweeps back the anchor is.
    #[tokio::test]
    async fn recovers_the_input_key_from_the_creating_package() {
        let ctx = context(1);

        // A two-transaction package built at HEIGHT.
        let height = u32::try_from(HEIGHT).unwrap();
        let anchor = outpoint(7);
        let first = sweep(anchor, height, 0);
        let second = sweep(OutPoint::new(first.compute_txid(), 0), height, 1);
        let utxo = OutPoint::new(second.compute_txid(), 0);

        // The key set is position 1's for this anchor.
        let announcements: Vec<_> = [1, 2, 3].map(|byte| announcement(byte, anchor)).into();
        let positions =
            resolve_announcements(&announcements, &anchor, HEIGHT, &signer_set(&[1, 2, 3]), 2)
                .unwrap();
        let key_set = positions[1].clone();

        // Both sweeps are confirmed in a block that our database knows.
        let block_hash = model::BitcoinBlockHash::from([5; 32]);
        for tx in [&first, &second] {
            let tx_ref = model::BitcoinTxRef {
                txid: tx.compute_txid().into(),
                block_hash,
            };
            ctx.get_storage_mut()
                .write_bitcoin_transaction(&tx_ref)
                .await
                .unwrap();
        }

        let transactions: BTreeMap<_, _> = [first, second]
            .into_iter()
            .map(|tx| (tx.compute_txid(), tx))
            .collect();
        ctx.with_bitcoin_client(|client| {
            client
                .expect_get_tx()
                .times(2)
                .returning(move |txid, hash| {
                    assert_eq!(*hash, block_hash.into());
                    let response = transactions.get(txid).cloned();
                    Box::pin(async move { Ok(response) })
                });
        })
        .await;

        let own = PublicKey::from(custody_public_key(announcements[0].custody_key(1).unwrap()));
        assert!(
            ctx.get_storage()
                .get_custody_key(&own)
                .await
                .unwrap()
                .is_none()
        );

        recover_input_key(&ctx, &utxo, &key_set).await.unwrap();
        let recovered = ctx
            .get_storage()
            .get_custody_key(&own)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recovered.path, path(anchor, 1));

        // With the row in place there is nothing to recover, and the
        // Bitcoin client is not asked again.
        recover_input_key(&ctx, &utxo, &key_set).await.unwrap();
    }

    /// Sweeps commit to the configured signer set while the registry holds
    /// another, and to no rotation once it holds the configured one.
    #[test]
    fn sweeps_commit_to_a_rotation_until_the_registry_has_it() {
        let ctx = context(1);
        let (configured, threshold) = custody_signer_set(&ctx);
        let chain_tip = model::BitcoinBlockHash::from([7; 32]);

        ctx.state().update_registry_signer_set_info(SignerSetInfo {
            aggregate_key: model::RegistryKey::V2([6; 32].into()),
            signer_set: signer_set(&[1, 2, 3]),
            signatures_required: 2,
        });
        let rotation = key_rotation(&ctx, &chain_tip).unwrap();
        let expected: Vec<secp256k1::PublicKey> =
            configured.iter().copied().map(Into::into).collect();
        assert_eq!(rotation.new_keys, expected);
        assert_eq!(rotation.signatures_required, threshold);
        assert_eq!(
            rotation.aggregate_key,
            model::RegistryKey::V2(chain_tip).to_bytes()
        );

        let context = settlement_context(&ctx, &chain_tip, HEIGHT, Vec::new(), Vec::new()).unwrap();
        assert_eq!(context.actions.rotate_keys, Some(rotation));

        ctx.state().update_registry_signer_set_info(SignerSetInfo {
            aggregate_key: model::RegistryKey::V2([6; 32].into()),
            signer_set: configured,
            signatures_required: threshold,
        });
        assert_eq!(key_rotation(&ctx, &chain_tip), None);
    }
}
