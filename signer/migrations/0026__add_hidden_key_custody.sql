-- Hidden-key custody stores three things: the signing script of each v3
-- signers' UTXO, this signer's own custody keys, and the settlement data
-- that each validated sweep commits to.

-- A v3 key set is a P2TR multi_a script over custody keys. Its row in
-- signer_key_sets lets the block observer recognize its UTXO, and its
-- signing script lives in custody_key_sets because signer_public_keys
-- holds keys derived from signer identity keys, and custody keys are not.
ALTER TYPE sbtc_signer.script_version ADD VALUE IF NOT EXISTS 'v3';

CREATE TABLE sbtc_signer.custody_key_sets (
    key_set_id     BYTEA PRIMARY KEY,
    signing_script BYTEA NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- This signer's own custody keys. Each key is derived from the custody
-- seed and its path: the signers' UTXO that a sweep package spends, the
-- chain tip height the package is built at, and the transaction's
-- position in the package. So these rows are not needed to recover a key.
-- They let the signer find its key in a script.
CREATE TABLE sbtc_signer.custody_keys (
    public_key          BYTEA PRIMARY KEY,
    anchor_txid         BYTEA NOT NULL,
    anchor_output_index INTEGER NOT NULL,
    height              BIGINT NOT NULL,
    package_position    INTEGER NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (anchor_txid, anchor_output_index, height, package_position)
);

-- The settlement data of each sweep this signer validated, in its Clarity
-- consensus serialization, keyed by the sweep's txid. The prevout columns
-- hold the signers' UTXO that the sweep spends, so that settlement can
-- follow the chain of sweeps.
CREATE TABLE sbtc_signer.sweep_settlements (
    txid                 BYTEA PRIMARY KEY,
    prevout_txid         BYTEA NOT NULL,
    prevout_output_index INTEGER NOT NULL,
    settlement           BYTEA NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX sweep_settlements_prevout
    ON sbtc_signer.sweep_settlements (prevout_txid, prevout_output_index);
