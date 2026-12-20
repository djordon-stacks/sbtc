//! This signer's epoch keys, and signing with them.

use bitcoin::hashes::Hash as _;
use sbtc::derive_signing_public_key;
use sbtc::derive_signing_secret_key;
use sbtc::signer_utxo_keys::KeyEpoch;
use sbtc::signer_utxo_keys::SignerKeySeed;
use secp256k1::Keypair;
use secp256k1::Message;
use secp256k1::SECP256K1;
use secp256k1::SecretKey;

use crate::context::Context;
use crate::error::Error;
use crate::keys::PrivateKey;
use crate::keys::PublicKey;
use crate::message::BitcoinSignatureResponse;
use crate::stacks::api::PoxResponse;
use crate::stacks::api::StacksInteract as _;
use crate::storage::DbRead as _;
use crate::storage::model;
use crate::storage::model::BitcoinBlockHeight;

/// Return this signer's epoch key seed.
pub fn signer_key_seed<C: Context>(ctx: &C) -> Result<SignerKeySeed, Error> {
    ctx.config()
        .signer
        .signer_key_rotation
        .as_ref()
        .map(|config| config.signer_key_seed.clone())
        .ok_or(Error::SignerKeyRotationNotConfigured)
}

/// Return this signer's latest epoch key that `is_member` accepts, with
/// its epoch, searching back from the epoch at `chain_tip` to the epoch
/// at `activation`.
///
/// The registry does not record which epoch a key is from, and a signer
/// that missed a rotation keeps an older key, so this searches.
pub fn find_epoch_key<F>(
    pox: &PoxResponse,
    seed: &SignerKeySeed,
    chain_tip: BitcoinBlockHeight,
    activation: BitcoinBlockHeight,
    is_member: F,
) -> Result<Option<(KeyEpoch, SecretKey)>, Error>
where
    F: Fn(&PublicKey) -> bool,
{
    let first_epoch = pox
        .key_epoch_at_tip(activation)
        .map_or(*activation, KeyEpoch::height);
    let mut cursor = chain_tip;
    while let Some(epoch) = pox.key_epoch_at_tip(cursor) {
        if epoch.height() < first_epoch {
            break;
        }
        let key = seed.epoch_key(epoch)?;
        if is_member(&PublicKey::from(key.public_key(SECP256K1))) {
            return Ok(Some((epoch, key)));
        }
        let Some(previous) = epoch.height().checked_sub(1) else {
            break;
        };
        cursor = previous.into();
    }
    Ok(None)
}

/// Return this signer's Stacks private key that `is_member` accepts:
/// `network_key`, which the registry holds before the signer's first
/// rotation, or one of its epoch keys.
pub async fn registry_private_key<C, F>(
    ctx: &C,
    network_key: PrivateKey,
    chain_tip: BitcoinBlockHeight,
    is_member: F,
) -> Result<PrivateKey, Error>
where
    C: Context,
    F: Fn(&PublicKey) -> bool,
{
    let config = &ctx.config().signer;
    if is_member(&PublicKey::from_private_key(&network_key)) {
        return Ok(network_key);
    }
    let rotation = config
        .signer_key_rotation
        .as_ref()
        .ok_or(Error::SignerUtxoKeyMismatch)?;
    let pox = ctx.get_stacks_client().get_pox_info().await?;
    let found = find_epoch_key(
        &pox,
        &rotation.signer_key_seed,
        chain_tip,
        rotation.activation_height,
        is_member,
    )?;
    let (_, key) = found.ok_or(Error::SignerUtxoKeyMismatch)?;
    Ok(PrivateKey::from(key))
}

/// Sign `sighash` with this signer's key in the signer UTXO key set
/// `key_set_id`, the public `/0/0` child of one of its registry keys.
pub async fn sign_signer_utxo_sighash<C: Context>(
    ctx: &C,
    key_set_id: &model::KeySetId,
    sighash: model::SigHash,
) -> Result<BitcoinSignatureResponse, Error> {
    let key_set = ctx
        .get_storage()
        .get_signer_utxo_key_set(key_set_id)
        .await?
        .ok_or(Error::MissingSignerUtxoKeySet)?;
    let chain_tip = ctx.state().bitcoin_chain_tip().ok_or(Error::NoChainTip)?;
    let is_member = |key: &PublicKey| {
        let bitcoin_key = derive_signing_public_key((*key).into());
        key_set.public_keys().contains(&bitcoin_key)
    };
    let stacks_key = registry_private_key(
        ctx,
        ctx.config().signer.private_key,
        chain_tip.block_height,
        is_member,
    )
    .await?;
    let signing_key = derive_signing_secret_key(stacks_key.into());
    let keypair = Keypair::from_secret_key(SECP256K1, &signing_key);
    let message = Message::from_digest(sighash.to_byte_array());
    Ok(BitcoinSignatureResponse {
        sighash,
        signature: SECP256K1.sign_schnorr(&message, &keypair),
        public_key: Some(signing_key.public_key(SECP256K1).into()),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// The search finds a key from an earlier epoch.
    #[test]
    fn finds_a_key_from_an_earlier_epoch() {
        let pox: PoxResponse = serde_json::from_value(serde_json::json!({
            "first_burnchain_block_height": 0,
            "reward_cycle_length": 2100,
            "current_burnchain_block_height": 3200,
            "epochs": [],
        }))
        .unwrap();
        let seed = SignerKeySeed::from([1; 32]);
        let previous = KeyEpoch::from_height(1050);
        let key = seed.epoch_key(previous).unwrap();
        let signer_set = BTreeSet::from([PublicKey::from(key.public_key(SECP256K1))]);
        let is_member = |key: &PublicKey| signer_set.contains(key);

        let found = find_epoch_key(&pox, &seed, 3200_u64.into(), 1050_u64.into(), is_member);
        assert_eq!(found.unwrap(), Some((previous, key)));

        // Epochs before the activation height are not searched.
        let found = find_epoch_key(&pox, &seed, 3200_u64.into(), 3150_u64.into(), is_member);
        assert_eq!(found.unwrap(), None);
    }
}
