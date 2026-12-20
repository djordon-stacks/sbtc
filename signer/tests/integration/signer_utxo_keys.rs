//! Storage tests for v3 signers' UTXO key sets.

use sbtc::signer_utxo_keys::BitcoinSignerKeySet;
use sbtc::signer_utxo_keys::KeyEpoch;
use sbtc::signer_utxo_keys::SignerKeySeed;
use secp256k1::SECP256K1;
use signer::storage::DbRead as _;
use signer::storage::DbWrite as _;
use signer::storage::model::KeySetId;
use signer::testing;

/// A signer UTXO key set is stored as a signer key set, so the block observer
/// recognizes its P2TR output and `get_signer_utxo` can rebuild it.
#[tokio::test]
async fn signer_utxo_key_sets_round_trip() {
    let db = testing::storage::new_test_database().await;
    let keys = (1..=3_u8).map(|byte| {
        SignerKeySeed::from([byte; 32])
            .epoch_key(KeyEpoch::from_height(100))
            .unwrap()
            .public_key(SECP256K1)
    });
    let key_set = BitcoinSignerKeySet::derive_from_registry(keys, 2).unwrap();
    let id = KeySetId::from_signer_utxo_key_set(&key_set);

    db.write_signer_utxo_key_set(&key_set).await.unwrap();
    // Writing it again is fine.
    db.write_signer_utxo_key_set(&key_set).await.unwrap();

    assert_eq!(
        db.get_signer_utxo_key_set(&id).await.unwrap(),
        Some(key_set.clone())
    );
    let script_pubkey = key_set.script_pubkey();
    let scripts = db.get_signers_script_pubkeys().await.unwrap();
    assert!(
        scripts
            .iter()
            .any(|script| script.as_slice() == script_pubkey.as_bytes())
    );

    testing::storage::drop_db(db).await;
}
