//! Storage tests for hidden-key custody.

use bitcoin::OutPoint;
use bitcoin::Txid;
use bitcoin::hashes::Hash as _;
use sbtc::custody::CustodyKeyPath;
use sbtc::custody::CustodyKeySet;
use sbtc::custody::CustodySeed;
use signer::storage::DbRead as _;
use signer::storage::DbWrite as _;
use signer::storage::model::CustodyKey;
use signer::storage::model::KeySetId;
use signer::storage::model::SweepSettlement;
use signer::testing;

fn outpoint(byte: u8, vout: u32) -> OutPoint {
    OutPoint::new(Txid::from_byte_array([byte; 32]), vout)
}

fn custody_key(anchor: OutPoint) -> CustodyKey {
    let seed = CustodySeed::from([7; 32]);
    let path = CustodyKeyPath {
        outpoint: anchor,
        height: 100,
        position: 3,
    };
    CustodyKey {
        path,
        public_key: seed.derive_public_key(&path).unwrap().into(),
    }
}

/// Keys are found by public key, and a second write of the same key
/// leaves the first in place.
#[tokio::test]
async fn custody_keys_round_trip() {
    let db = testing::storage::new_test_database().await;

    let custody = custody_key(outpoint(1, 0));
    let other = custody_key(outpoint(2, 0));
    for key in [&custody, &other] {
        db.write_custody_key(key).await.unwrap();
    }

    for key in [&custody, &other] {
        let stored = db.get_custody_key(&key.public_key).await.unwrap();
        assert_eq!(stored.as_ref(), Some(key));
    }
    let unknown = custody_key(outpoint(3, 0));
    assert_eq!(db.get_custody_key(&unknown.public_key).await.unwrap(), None);

    db.write_custody_key(&custody).await.unwrap();
    let stored = db.get_custody_key(&custody.public_key).await.unwrap();
    assert_eq!(stored.as_ref(), Some(&custody));

    testing::storage::drop_db(db).await;
}

/// A custody key set is stored as a signer key set, so the block observer
/// recognizes its P2TR output and `get_signer_utxo` can rebuild it.
#[tokio::test]
async fn custody_key_sets_round_trip() {
    let db = testing::storage::new_test_database().await;
    let seed = CustodySeed::from([9; 32]);
    let key_set = CustodyKeySet::new(
        (0..3).map(|position| {
            let path = CustodyKeyPath {
                outpoint: outpoint(8, 0),
                height: 100,
                position,
            };
            seed.derive_public_key(&path).unwrap().x_only_public_key().0
        }),
        2,
    )
    .unwrap();
    let id = KeySetId::from_custody_key_set(&key_set);

    db.write_custody_key_set(&key_set).await.unwrap();
    // Writing it again is fine.
    db.write_custody_key_set(&key_set).await.unwrap();

    assert_eq!(
        db.get_custody_key_set(&id).await.unwrap(),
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

#[tokio::test]
async fn sweep_settlements_are_found_by_the_outpoint_they_spend() {
    let db = testing::storage::new_test_database().await;
    let prevout = outpoint(4, 0);
    let first = SweepSettlement {
        txid: Txid::from_byte_array([5; 32]).into(),
        prevout,
        settlement: vec![1, 2, 3],
    };
    let bumped = SweepSettlement {
        txid: Txid::from_byte_array([6; 32]).into(),
        prevout,
        settlement: vec![4, 5, 6],
    };
    let other = SweepSettlement {
        txid: Txid::from_byte_array([7; 32]).into(),
        prevout: outpoint(4, 1),
        settlement: vec![7],
    };
    for settlement in [&first, &bumped, &other] {
        db.write_sweep_settlement(settlement).await.unwrap();
    }

    let mut found = db.get_sweep_settlements_spending(&prevout).await.unwrap();
    found.sort_by_key(|settlement| settlement.txid);
    assert_eq!(found, vec![first, bumped]);

    testing::storage::drop_db(db).await;
}
