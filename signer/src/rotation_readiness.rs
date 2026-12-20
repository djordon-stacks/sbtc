//! # Rotation readiness event loop
//!
//! This loop is used to handle the signer's readiness protocol during a
//! key rotation. Each signer broadcasts readiness for its configured
//! signer set and threshold while the registry does not match them.
//!
//! Once rotations go through `sbtc-settlement`, readiness also carries the
//! sender's epoch key for the epoch at its chain tip, and the registry
//! should hold every configured signer's epoch key for that epoch. A
//! signer sends readiness when that epoch is new or its configuration
//! disagrees with the registry, and keeps only epoch keys for the epoch
//! at its own chain tip. A rotation needs every configured signer's epoch
//! key and readiness.
//!
//! The information stored here is used when validating a proposed key
//! rotation contract call.

use futures::StreamExt as _;
use sbtc::signer_utxo_keys::EpochKeyAnnouncement;
use secp256k1::SecretKey;

use crate::ROTATION_READINESS_WINDOW;
use crate::context::Context;
use crate::context::P2PEvent;
use crate::context::RotationReadinessEvent;
use crate::context::SignerCommand;
use crate::context::SignerEvent;
use crate::context::SignerSignal;
use crate::ecdsa::SignEcdsa as _;
use crate::ecdsa::Signed;
use crate::error::Error;
use crate::message::Payload;
use crate::message::RotationReadiness;
use crate::message::SignerMessage;
use crate::network::MessageTransfer;
use crate::stacks::api::StacksInteract as _;
use crate::stacks::settlement::settlement_rotates_keys;
use crate::storage::DbRead as _;
use crate::storage::model::BitcoinBlockRef;

/// Count us and peers whose latest readiness message for our key set is at
/// a stored Bitcoin block within the readiness window ending at
/// `chain_tip`.
pub async fn num_ready_signers<C>(ctx: &C, chain_tip: &BitcoinBlockRef) -> Result<usize, Error>
where
    C: Context,
{
    let Some(key_set_id) = ctx.state().configured_key_set_id() else {
        return Ok(0);
    };
    num_ready_signers_for(ctx, chain_tip, key_set_id).await
}

/// Count readiness for a chosen key set, including this signer when it has
/// collected and verified that set.
pub async fn num_ready_signers_for<C>(
    ctx: &C,
    chain_tip: &BitcoinBlockRef,
    key_set_id: sbtc::KeySetId,
) -> Result<usize, Error>
where
    C: Context,
{
    let state = ctx.state();
    let db = ctx.get_storage();
    let oldest_height = chain_tip
        .block_height
        .saturating_sub(ROTATION_READINESS_WINDOW - 1);
    let mut num_ready = 1;
    for (block_hash, num_signers) in state.rotation_readiness_tips_for(key_set_id) {
        let block = db.get_bitcoin_block(&block_hash).await?;
        if block.is_some_and(|block| block.block_height >= oldest_height) {
            num_ready += num_signers;
        }
    }
    Ok(num_ready)
}

/// Broadcasts and records rotation readiness.
#[derive(Debug)]
pub struct RotationReadinessEventLoop<C, N> {
    /// The signer context.
    pub context: C,
    /// Interface to the signer network.
    pub network: N,
}

/// Select signals for the readiness loop.
fn run_loop_message_filter(signal: &SignerSignal) -> bool {
    match signal {
        SignerSignal::Event(SignerEvent::P2P(P2PEvent::MessageReceived(msg))) => {
            matches!(msg.payload, Payload::RotationReadiness(_))
        }
        SignerSignal::Command(SignerCommand::Shutdown)
        | SignerSignal::Event(SignerEvent::BitcoinBlockObserved(_)) => true,
        _ => false,
    }
}

impl<C, N> RotationReadinessEventLoop<C, N>
where
    C: Context,
    N: MessageTransfer,
{
    /// Run the rotation readiness event loop.
    #[tracing::instrument(skip_all, name = "rotation-readiness")]
    pub async fn run(mut self) -> Result<(), Error> {
        let mut signal_stream = self.context.as_signal_stream(run_loop_message_filter);
        // We are subscribed now, so signals sent after this one reach us.
        self.context
            .signal(RotationReadinessEvent::EventLoopStarted.into())?;

        while let Some(signal) = signal_stream.next().await {
            match signal {
                SignerSignal::Command(SignerCommand::Shutdown) => break,
                SignerSignal::Event(SignerEvent::BitcoinBlockObserved(chain_tip)) => {
                    if let Err(error) = self.send_rotation_readiness(&chain_tip).await {
                        tracing::warn!(%error, "could not send our rotation readiness");
                    }
                }
                SignerSignal::Event(SignerEvent::P2P(P2PEvent::MessageReceived(msg))) => {
                    if let Err(error) = self.record_rotation_readiness(&msg).await {
                        tracing::warn!(%error, "could not record rotation readiness");
                    }
                }
                _ => {}
            }
        }

        tracing::info!("rotation readiness event loop has been stopped");
        Ok(())
    }

    /// Broadcast readiness while a rotation is due.
    #[tracing::instrument(skip_all, fields(
        bitcoin_tip_hash = %chain_tip.block_hash,
        bitcoin_tip_height = %chain_tip.block_height,
    ))]
    async fn send_rotation_readiness(&mut self, chain_tip: &BitcoinBlockRef) -> Result<(), Error> {
        let config = &self.context.config().signer;
        let state = self.context.state();
        if !config.is_dkg_disabled(chain_tip.block_height) {
            return Ok(());
        }
        let Some(key_set_id) = state.configured_key_set_id() else {
            return Ok(());
        };
        let epoch_key = if settlement_rotates_keys(&self.context, chain_tip.block_height).await? {
            let Some(announcement) = self.due_epoch_key(chain_tip).await? else {
                return Ok(());
            };
            Some(announcement)
        } else {
            let registry_matches = state.registry_signer_set_info().is_some_and(|info| {
                info.matches(
                    &config.bootstrap_signing_set,
                    config.bootstrap_signatures_required,
                )
            });
            if registry_matches {
                return Ok(());
            }
            None
        };

        tracing::info!(%key_set_id, "sending our rotation readiness");
        let readiness = RotationReadiness {
            key_set_id,
            chain_tip_height: chain_tip.block_height,
            epoch_key,
        };
        let msg = Payload::from(readiness)
            .to_message(chain_tip.block_hash)
            .sign_ecdsa(&config.private_key);

        self.network.broadcast(msg).await
    }

    /// Return our epoch key for the epoch at `chain_tip` if a rotation
    /// through `sbtc-settlement` is due, recording it.
    ///
    /// A rotation is due when the registry's size or threshold differs
    /// from our configuration, or it lacks an epoch key that a configured
    /// signer announced for this epoch. Our own key is one of them, so a
    /// new epoch or joining the set starts a rotation, and a key from a
    /// signer that joined makes the others send theirs.
    async fn due_epoch_key(
        &self,
        chain_tip: &BitcoinBlockRef,
    ) -> Result<Option<EpochKeyAnnouncement>, Error> {
        let config = &self.context.config().signer;
        let state = self.context.state();
        let Some(rotation) = config.signer_key_rotation.as_ref() else {
            return Ok(None);
        };
        let Some(registry) = state.registry_signer_set_info() else {
            return Ok(None);
        };
        let pox = self.context.get_stacks_client().get_pox_info().await?;
        let Some(epoch) = pox.key_epoch_at_tip(chain_tip.block_height) else {
            return Ok(None);
        };
        let signer_set = &config.bootstrap_signing_set;
        let announcement = EpochKeyAnnouncement::new(
            &SecretKey::from(config.private_key),
            &rotation.signer_key_seed.epoch_key(epoch)?,
            epoch,
        );
        state.record_epoch_key_announcement(config.public_key(), announcement, signer_set);

        let same_shape = registry.signer_set.len() == signer_set.len()
            && registry.signatures_required == config.bootstrap_signatures_required;
        let announced = state.announced_epoch_keys(epoch, signer_set);
        let is_due = !same_shape || !announced.is_subset(&registry.signer_set);
        Ok(is_due.then_some(announcement))
    }

    /// Record a peer's readiness message.
    ///
    /// We discard a message whose epoch key is from a signer outside our
    /// configured set or for another epoch than the one at our chain tip.
    #[tracing::instrument(skip_all, fields(
        sender = %msg.signer_public_key,
        bitcoin_tip_hash = %msg.bitcoin_chain_tip,
    ))]
    async fn record_rotation_readiness(&self, msg: &Signed<SignerMessage>) -> Result<(), Error> {
        let Payload::RotationReadiness(readiness) = &msg.payload else {
            return Ok(());
        };
        let config = &self.context.config().signer;
        let state = self.context.state();
        if let Some(announcement) = &readiness.epoch_key {
            let signer_set = &config.bootstrap_signing_set;
            if !signer_set.contains(&msg.signer_public_key) {
                return Ok(());
            }
            let Some(chain_tip) = state.bitcoin_chain_tip() else {
                return Ok(());
            };
            if !config.is_signer_key_rotation_active(chain_tip.block_height) {
                return Ok(());
            }
            let pox = self.context.get_stacks_client().get_pox_info().await?;
            if pox.key_epoch_at_tip(chain_tip.block_height) != Some(announcement.epoch) {
                tracing::debug!(epoch = %announcement.epoch.height(), "discarding readiness for another epoch");
                return Ok(());
            }
            announcement.verify(&msg.signer_public_key.into())?;
            state.record_epoch_key_announcement(msg.signer_public_key, *announcement, signer_set);
        }

        let chain_tip = BitcoinBlockRef {
            block_hash: msg.bitcoin_chain_tip,
            block_height: readiness.chain_tip_height,
        };
        tracing::info!(key_set_id = %readiness.key_set_id, "received rotation readiness");
        state.record_rotation_readiness(msg.signer_public_key, chain_tip, readiness.key_set_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::collections::HashMap;
    use std::time::Duration;

    use fake::Fake as _;
    use fake::Faker;

    use sbtc::signer_utxo_keys::KeyEpoch;
    use sbtc::signer_utxo_keys::SignerKeySeed;

    use super::*;
    use crate::bitcoin::MockBitcoinInteract;
    use crate::config::SignerKeyRotationConfig;
    use crate::emily_client::MockEmilyInteract;
    use crate::keys::PrivateKey;
    use crate::keys::PublicKey;
    use crate::network::InMemoryNetwork;
    use crate::stacks::api::MockStacksInteract;
    use crate::stacks::api::PoxResponse;
    use crate::stacks::api::SignerSetInfo;
    use crate::storage::DbWrite as _;
    use crate::storage::memory::SharedStore;
    use crate::storage::model::BitcoinBlock;
    use crate::storage::model::BitcoinBlockHash;
    use crate::testing;
    use crate::testing::context::*;

    /// Cases for readiness broadcasts.
    #[derive(Debug, Clone, Copy)]
    enum ReadinessCase {
        /// A member sees a different registry threshold after DKG ends.
        RegistryDiffers,
        /// A member sees the configured set in the registry.
        RegistryMatches,
        /// DKG remains enabled.
        DkgEnabled,
    }

    /// Broadcast only after DKG ends and before rotation.
    #[test_case::test_case(ReadinessCase::RegistryDiffers, true; "registry differs")]
    #[test_case::test_case(ReadinessCase::RegistryMatches, false; "registry matches")]
    #[test_case::test_case(ReadinessCase::DkgEnabled, false; "dkg enabled")]
    #[tokio::test]
    async fn rotation_readiness_is_sent_only_while_a_rotation_is_due(
        case: ReadinessCase,
        should_send: bool,
    ) {
        let mut rng = testing::get_rng();
        let private_key = PrivateKey::new(&mut rng);
        let public_key = PublicKey::from_private_key(&private_key);

        let signer_set: BTreeSet<PublicKey> =
            std::iter::repeat_with(|| Faker.fake_with_rng(&mut rng))
                .take(2)
                .chain([public_key])
                .collect();
        let dkg_disable_height = match case {
            ReadinessCase::DkgEnabled => u64::MAX,
            _ => 0,
        };

        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.private_key = private_key;
                settings.signer.v2_signing_block_height = Some(0_u64.into());
                settings.signer.dkg_disable_block_height = Some(dkg_disable_height.into());
                settings.signer.bootstrap_signing_set = signer_set.clone();
                settings.signer.bootstrap_signatures_required = 2;
            })
            .build();
        let registry_threshold = match case {
            ReadinessCase::RegistryMatches => 2,
            _ => 3,
        };
        context
            .state()
            .update_registry_signer_set_info(SignerSetInfo {
                aggregate_key: Faker.fake_with_rng(&mut rng),
                signer_set: signer_set.clone(),
                signatures_required: registry_threshold,
            });

        let network = InMemoryNetwork::new();
        let mut peer = network.connect();
        let mut event_loop = RotationReadinessEventLoop {
            context,
            network: network.connect(),
        };

        let chain_tip: BitcoinBlockRef = Faker.fake_with_rng(&mut rng);
        event_loop
            .send_rotation_readiness(&chain_tip)
            .await
            .unwrap();

        let received = tokio::time::timeout(Duration::from_millis(200), peer.receive()).await;
        if should_send {
            let msg = received.expect("the peer got nothing").unwrap();
            let expected = RotationReadiness {
                key_set_id: event_loop.context.state().configured_key_set_id().unwrap(),
                chain_tip_height: chain_tip.block_height,
                epoch_key: None,
            };
            assert_eq!(msg.signer_public_key, public_key);
            assert_eq!(msg.bitcoin_chain_tip, chain_tip.block_hash);
            assert_eq!(msg.inner.payload, Payload::RotationReadiness(expected));
        } else {
            assert!(received.is_err(), "the peer got a message");
        }
    }

    /// The running event loop records a peer's readiness message.
    #[tokio::test]
    async fn received_rotation_readiness_is_recorded() {
        let mut rng = testing::get_rng();
        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .build();
        let state = context.state().clone();

        let network = InMemoryNetwork::new();
        let event_loop = RotationReadinessEventLoop {
            context: context.clone(),
            network: network.connect(),
        };
        let mut signals = context.get_signal_receiver();
        let handle = tokio::spawn(event_loop.run());
        let started = SignerSignal::from(RotationReadinessEvent::EventLoopStarted);
        let wait_for_start = async { while signals.recv().await.unwrap() != started {} };
        tokio::time::timeout(Duration::from_secs(5), wait_for_start)
            .await
            .unwrap();

        let message_tip: BitcoinBlockRef = Faker.fake_with_rng(&mut rng);
        let readiness = RotationReadiness {
            key_set_id: state.configured_key_set_id().unwrap(),
            chain_tip_height: message_tip.block_height,
            epoch_key: None,
        };
        let peer_key = PrivateKey::new(&mut rng);
        let msg = Payload::from(readiness)
            .to_message(message_tip.block_hash)
            .sign_ecdsa(&peer_key);

        context
            .signal(SignerEvent::P2P(P2PEvent::MessageReceived(Box::new(msg))).into())
            .unwrap();
        context
            .signal(SignerSignal::Command(SignerCommand::Shutdown))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap()
            .unwrap()
            .unwrap();

        let expected = HashMap::from([(message_tip.block_hash, 1)]);
        assert_eq!(state.rotation_readiness_tips(), expected);
    }

    /// Build a context for signer `private_key` with key rotation
    /// configured, whose chain tip is in the epoch at height 3150.
    async fn epoch_context(
        private_key: PrivateKey,
        signer_set: BTreeSet<PublicKey>,
    ) -> TestContext<
        SharedStore,
        WrappedMock<MockBitcoinInteract>,
        WrappedMock<MockStacksInteract>,
        WrappedMock<MockEmilyInteract>,
    > {
        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.private_key = private_key;
                settings.signer.bootstrap_signing_set = signer_set;
                settings.signer.bootstrap_signatures_required = 1;
                settings.signer.signer_key_rotation = Some(SignerKeyRotationConfig {
                    signer_key_seed: [1; 32].into(),
                    activation_height: 0_u64.into(),
                    settlement_deployer: None,
                });
            })
            .build();
        context
            .with_stacks_client(|client| {
                client.expect_get_pox_info().returning(|| {
                    let pox: PoxResponse = serde_json::from_value(serde_json::json!({
                        "first_burnchain_block_height": 0,
                        "reward_cycle_length": 2100,
                        "current_burnchain_block_height": 3200,
                        "epochs": [],
                    }))
                    .unwrap();
                    Box::pin(async { Ok(pox) })
                });
            })
            .await;
        context.state().set_bitcoin_chain_tip(BitcoinBlockRef {
            block_hash: Faker.fake(),
            block_height: 3200_u64.into(),
        });
        context
    }

    /// We keep a peer's epoch key only for the epoch at our chain tip, and
    /// discard the whole message otherwise.
    #[test_case::test_case(3150, true; "the epoch at our chain tip")]
    #[test_case::test_case(1050, false; "an earlier epoch")]
    #[tokio::test]
    async fn readiness_for_another_epoch_is_discarded(epoch_height: u64, is_kept: bool) {
        let mut rng = testing::get_rng();
        let peer_key = PrivateKey::new(&mut rng);
        let peer = PublicKey::from_private_key(&peer_key);
        let private_key = PrivateKey::new(&mut rng);
        let signer_set = BTreeSet::from([PublicKey::from_private_key(&private_key), peer]);
        let context = epoch_context(private_key, signer_set.clone()).await;
        let event_loop = RotationReadinessEventLoop {
            context: context.clone(),
            network: InMemoryNetwork::new().connect(),
        };

        let epoch = KeyEpoch::from_height(epoch_height);
        let epoch_key = SignerKeySeed::from([2; 32]).epoch_key(epoch).unwrap();
        let announcement = EpochKeyAnnouncement::new(&peer_key.into(), &epoch_key, epoch);
        let readiness = RotationReadiness {
            key_set_id: context.state().configured_key_set_id().unwrap(),
            chain_tip_height: 3200_u64.into(),
            epoch_key: Some(announcement),
        };
        let msg = Payload::from(readiness)
            .to_message(Faker.fake())
            .sign_ecdsa(&peer_key);
        event_loop.record_rotation_readiness(&msg).await.unwrap();

        let state = context.state();
        let announced = state.announced_epoch_keys(epoch, &signer_set);
        assert_eq!(announced.contains(&announcement.epoch_key.into()), is_kept);
        assert_eq!(state.rotation_readiness_tips().len(), usize::from(is_kept));
    }

    /// Cases for whether a rotation through sbtc-settlement is due.
    #[derive(Debug, Clone, Copy)]
    enum Registry {
        /// The registry holds our network key, as before the first
        /// rotation.
        NetworkKey,
        /// The registry holds our epoch key for the epoch at our tip.
        EpochKey,
        /// The registry holds our epoch key with another threshold.
        OtherThreshold,
    }

    /// We send our epoch key while the registry does not hold the epoch
    /// keys of our configured signer set and threshold.
    #[test_case::test_case(Registry::NetworkKey, true; "new epoch")]
    #[test_case::test_case(Registry::EpochKey, false; "registry matches")]
    #[test_case::test_case(Registry::OtherThreshold, true; "configuration differs")]
    #[tokio::test]
    async fn epoch_key_is_sent_while_the_registry_differs(registry: Registry, is_due: bool) {
        let mut rng = testing::get_rng();
        let private_key = PrivateKey::new(&mut rng);
        let public_key = PublicKey::from_private_key(&private_key);
        let context = epoch_context(private_key, BTreeSet::from([public_key])).await;
        let epoch = KeyEpoch::from_height(3150);
        let epoch_key = SignerKeySeed::from([1; 32]).epoch_key(epoch).unwrap();
        let epoch_key = PublicKey::from(epoch_key.public_key(secp256k1::SECP256K1));
        let (signer_set, signatures_required) = match registry {
            Registry::NetworkKey => (BTreeSet::from([public_key]), 1),
            Registry::EpochKey => (BTreeSet::from([epoch_key]), 1),
            Registry::OtherThreshold => (BTreeSet::from([epoch_key]), 2),
        };
        context
            .state()
            .update_registry_signer_set_info(SignerSetInfo {
                aggregate_key: Faker.fake_with_rng(&mut rng),
                signer_set,
                signatures_required,
            });
        let event_loop = RotationReadinessEventLoop {
            context: context.clone(),
            network: InMemoryNetwork::new().connect(),
        };

        let chain_tip = context.state().bitcoin_chain_tip().unwrap();
        let announcement = event_loop.due_epoch_key(&chain_tip).await.unwrap();
        assert_eq!(announcement.is_some(), is_due);
        if let Some(announcement) = announcement {
            assert_eq!(PublicKey::from(announcement.epoch_key), epoch_key);
            announcement.verify(&public_key.into()).unwrap();
        }
    }

    /// Readiness cases for the counting test.
    #[derive(Debug, Clone, Copy)]
    enum Vote {
        /// For our key set, at the chain tip this many blocks back.
        BlocksBack(u64),
        /// For our key set, at a stored block off the canonical chain.
        ForkBlock,
        /// For our key set, at a stored block above the chain tip.
        AboveChainTip,
        /// For our key set, at a block that we have not stored.
        UnknownBlock,
        /// For another key set.
        OtherKeySet,
    }

    /// Count matching messages at stored blocks within the window.
    #[test_case::test_case(Vote::BlocksBack(0), 1; "at the chain tip")]
    #[test_case::test_case(Vote::BlocksBack(ROTATION_READINESS_WINDOW - 1), 1; "oldest in the window")]
    #[test_case::test_case(Vote::BlocksBack(ROTATION_READINESS_WINDOW), 0; "before the window")]
    #[test_case::test_case(Vote::ForkBlock, 1; "at a fork block")]
    #[test_case::test_case(Vote::AboveChainTip, 1; "above the chain tip")]
    #[test_case::test_case(Vote::UnknownBlock, 0; "at an unknown block")]
    #[test_case::test_case(Vote::OtherKeySet, 0; "for another key set")]
    #[tokio::test]
    async fn num_ready_signers_counts_recent_messages_for_our_key_set(
        vote: Vote,
        num_ready_peers: usize,
    ) {
        let mut rng = testing::get_rng();
        let context = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .build();
        let state = context.state();
        let db = context.get_storage_mut();

        let mut blocks: Vec<BitcoinBlock> = Vec::new();
        let mut parent_hash: BitcoinBlockHash = Faker.fake_with_rng(&mut rng);
        for height in 100..=101 + ROTATION_READINESS_WINDOW {
            let block = BitcoinBlock {
                block_hash: Faker.fake_with_rng(&mut rng),
                block_height: height.into(),
                parent_hash,
            };
            db.write_bitcoin_block(&block).await.unwrap();
            parent_hash = block.block_hash;
            blocks.push(block);
        }
        // Check at the block below our newest, as a validator might.
        let newest = blocks.pop().unwrap();
        let chain_tip = BitcoinBlockRef::from(blocks.last().unwrap());

        let key_set_id = state.configured_key_set_id().unwrap();
        let (message_tip, message_key_set_id) = match vote {
            Vote::BlocksBack(blocks_back) => {
                let block = &blocks[blocks.len() - 1 - blocks_back as usize];
                (BitcoinBlockRef::from(block), key_set_id)
            }
            Vote::ForkBlock => {
                let fork = BitcoinBlock {
                    block_hash: Faker.fake_with_rng(&mut rng),
                    block_height: chain_tip.block_height,
                    parent_hash: blocks[blocks.len() - 2].block_hash,
                };
                db.write_bitcoin_block(&fork).await.unwrap();
                (BitcoinBlockRef::from(&fork), key_set_id)
            }
            Vote::AboveChainTip => (BitcoinBlockRef::from(&newest), key_set_id),
            Vote::UnknownBlock => (Faker.fake_with_rng(&mut rng), key_set_id),
            Vote::OtherKeySet => {
                let other: [u8; 32] = Faker.fake_with_rng(&mut rng);
                (chain_tip, other.into())
            }
        };

        // Two peers send the same message, so they share one lookup.
        for _ in 0..2 {
            let member: PublicKey = Faker.fake_with_rng(&mut rng);
            state.record_rotation_readiness(member, message_tip, message_key_set_id);
        }

        // Include our own readiness.
        let num_ready = num_ready_signers(&context, &chain_tip).await.unwrap();
        assert_eq!(num_ready, 1 + 2 * num_ready_peers);
    }
}
