//! Postgres queries for hidden-key custody.

use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use sbtc::custody::CustodyKeyPath;
use sbtc::custody::CustodyKeySet;

use super::read::PgRead;
use super::write::PgWrite;
use crate::error::Error;
use crate::keys::PublicKey;
use crate::storage::model;

/// A row of `custody_keys`.
#[derive(sqlx::FromRow)]
struct PgCustodyKey {
    /// The custody key.
    public_key: PublicKey,
    /// The txid of the signers' UTXO that the key's package spends.
    anchor_txid: model::BitcoinTxId,
    /// The output index of the signers' UTXO that the key's package
    /// spends.
    #[sqlx(try_from = "i32")]
    anchor_output_index: u32,
    /// The Bitcoin chain tip height that the package is built at.
    #[sqlx(try_from = "i64")]
    height: u64,
    /// The position in the package of the transaction that the key
    /// locks.
    #[sqlx(try_from = "i32")]
    package_position: u16,
}

impl From<PgCustodyKey> for model::CustodyKey {
    fn from(row: PgCustodyKey) -> Self {
        Self {
            path: CustodyKeyPath {
                outpoint: OutPoint::new(row.anchor_txid.into(), row.anchor_output_index),
                height: row.height,
                position: row.package_position,
            },
            public_key: row.public_key,
        }
    }
}

/// A row of `sweep_settlements`.
#[derive(sqlx::FromRow)]
struct PgSweepSettlement {
    /// The sweep's txid.
    txid: model::BitcoinTxId,
    /// The txid of the signers' UTXO that the sweep spends.
    prevout_txid: model::BitcoinTxId,
    /// The output index of the signers' UTXO that the sweep spends.
    #[sqlx(try_from = "i32")]
    prevout_output_index: u32,
    /// The Clarity consensus serialization of the sweep's settlement
    /// data.
    settlement: Vec<u8>,
}

impl From<PgSweepSettlement> for model::SweepSettlement {
    fn from(row: PgSweepSettlement) -> Self {
        Self {
            txid: row.txid,
            prevout: OutPoint::new(row.prevout_txid.into(), row.prevout_output_index),
            settlement: row.settlement,
        }
    }
}

impl PgRead {
    pub(super) async fn get_custody_key<'e, E>(
        executor: &'e mut E,
        public_key: &PublicKey,
    ) -> Result<Option<model::CustodyKey>, Error>
    where
        &'e mut E: sqlx::PgExecutor<'e>,
    {
        sqlx::query_as::<_, PgCustodyKey>(
            r#"
            SELECT
                public_key
              , anchor_txid
              , anchor_output_index
              , height
              , package_position
            FROM sbtc_signer.custody_keys
            WHERE public_key = $1
            "#,
        )
        .bind(public_key)
        .fetch_optional(executor)
        .await
        .map(|row| row.map(Into::into))
        .map_err(Error::SqlxQuery)
    }

    pub(super) async fn get_custody_key_set<'e, E>(
        executor: &'e mut E,
        key_set_id: &model::KeySetId,
    ) -> Result<Option<CustodyKeySet>, Error>
    where
        &'e mut E: sqlx::PgExecutor<'e>,
    {
        let script = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT signing_script FROM sbtc_signer.custody_key_sets WHERE key_set_id = $1",
        )
        .bind(key_set_id)
        .fetch_optional(executor)
        .await
        .map_err(Error::SqlxQuery)?;

        script
            .map(|script| CustodyKeySet::parse(&ScriptBuf::from_bytes(script)))
            .transpose()
            .map_err(Error::from)
    }

    pub(super) async fn get_sweep_settlements_spending<'e, E>(
        executor: &'e mut E,
        prevout: &bitcoin::OutPoint,
    ) -> Result<Vec<model::SweepSettlement>, Error>
    where
        &'e mut E: sqlx::PgExecutor<'e>,
    {
        sqlx::query_as::<_, PgSweepSettlement>(
            r#"
            SELECT
                txid
              , prevout_txid
              , prevout_output_index
              , settlement
            FROM sbtc_signer.sweep_settlements
            WHERE prevout_txid = $1
              AND prevout_output_index = $2
            "#,
        )
        .bind(model::BitcoinTxId::from(prevout.txid))
        .bind(i32::try_from(prevout.vout).map_err(|_| Error::TypeConversion)?)
        .fetch_all(executor)
        .await
        .map_err(Error::SqlxQuery)
        .map(|rows| rows.into_iter().map(Into::into).collect())
    }
}

impl PgWrite {
    pub(super) async fn write_custody_key_set<'e, E>(
        executor: &'e mut E,
        key_set: &CustodyKeySet,
    ) -> Result<(), Error>
    where
        &'e mut E: sqlx::PgExecutor<'e>,
    {
        let key_set_id = model::KeySetId::from_custody_key_set(key_set);
        let script_pubkey = model::ScriptPubKey::from(key_set.script_pubkey());
        // Both rows go in one statement so that a v3 key set is never
        // recognized without its signing script.
        sqlx::query(
            r#"
            WITH key_set AS (
                INSERT INTO sbtc_signer.signer_key_sets (
                    key_set_id
                  , script_version
                  , script_pubkey
                  , signer_public_keys
                  , signatures_required
                )
                VALUES ($1, 'v3', $2, '{}', $3)
                ON CONFLICT (key_set_id) DO NOTHING
            )
            INSERT INTO sbtc_signer.custody_key_sets (key_set_id, signing_script)
            VALUES ($1, $4)
            ON CONFLICT (key_set_id) DO NOTHING
            "#,
        )
        .bind(key_set_id)
        .bind(script_pubkey)
        .bind(i32::from(key_set.signatures_required()))
        .bind(key_set.signing_script().into_bytes())
        .execute(executor)
        .await
        .map_err(Error::SqlxQuery)?;
        Ok(())
    }

    pub(super) async fn write_custody_key<'e, E>(
        executor: &'e mut E,
        key: &model::CustodyKey,
    ) -> Result<(), Error>
    where
        &'e mut E: sqlx::PgExecutor<'e>,
    {
        let anchor_txid = model::BitcoinTxId::from(key.path.outpoint.txid);
        let anchor_vout =
            i32::try_from(key.path.outpoint.vout).map_err(|_| Error::TypeConversion)?;
        let height = i64::try_from(key.path.height).map_err(|_| Error::TypeConversion)?;
        sqlx::query(
            r#"
            INSERT INTO sbtc_signer.custody_keys (
                public_key
              , anchor_txid
              , anchor_output_index
              , height
              , package_position
            )
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (public_key) DO NOTHING
            "#,
        )
        .bind(key.public_key)
        .bind(anchor_txid)
        .bind(anchor_vout)
        .bind(height)
        .bind(i32::from(key.path.position))
        .execute(executor)
        .await
        .map_err(Error::SqlxQuery)?;
        Ok(())
    }

    pub(super) async fn write_sweep_settlement<'e, E>(
        executor: &'e mut E,
        settlement: &model::SweepSettlement,
    ) -> Result<(), Error>
    where
        &'e mut E: sqlx::PgExecutor<'e>,
    {
        let vout = i32::try_from(settlement.prevout.vout).map_err(|_| Error::TypeConversion)?;
        sqlx::query(
            r#"
            INSERT INTO sbtc_signer.sweep_settlements (
                txid
              , prevout_txid
              , prevout_output_index
              , settlement
            )
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (txid) DO NOTHING
            "#,
        )
        .bind(settlement.txid)
        .bind(model::BitcoinTxId::from(settlement.prevout.txid))
        .bind(vout)
        .bind(&settlement.settlement)
        .execute(executor)
        .await
        .map_err(Error::SqlxQuery)?;
        Ok(())
    }
}
