-- Return whether a confirmed sweep is a settlement sweep, which
-- sbtc-settlement settles rather than sbtc-deposit and sbtc-withdrawal.
--
-- The OP_RETURN output of a settlement sweep pushes two magic bytes and
-- then the version byte 3. The push is an OP_PUSHDATA1 (0x4c), which has a
-- separate length byte, when the data is longer than 75 bytes. This matches
-- OpReturnVersion::commits_to_settlement in the signer.
CREATE FUNCTION sbtc_signer.is_settlement_sweep(sweep_txid BYTEA)
RETURNS BOOLEAN
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM sbtc_signer.bitcoin_tx_outputs AS bto
        WHERE bto.txid = sweep_txid
          AND bto.output_type = 'signers_op_return'
          AND substring(
                bto.script_pubkey
                FROM CASE
                    WHEN substring(bto.script_pubkey FROM 2 FOR 1) = '\x4c'::BYTEA THEN 6
                    ELSE 5
                END
                FOR 1
              ) = '\x03'::BYTEA
    );
$$ LANGUAGE sql STABLE;
