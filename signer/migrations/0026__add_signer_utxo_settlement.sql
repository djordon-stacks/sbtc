-- Signer UTXO rotation stores the signing script of each v3 signers' UTXO.

-- A v3 row in signer_key_sets holds the x-only keys and threshold of
-- its multi_a leaf. The signing script is reconstructed from these fields.
ALTER TYPE sbtc_signer.script_version ADD VALUE IF NOT EXISTS 'v3';
