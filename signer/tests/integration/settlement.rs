//! Tests for moving the protocol to the settlement contracts.

use std::collections::BTreeSet;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bitcoin::Amount;
use bitcoin::Block;
use bitcoin::BlockHash;
use bitcoin::CompactTarget;
use bitcoin::MerkleBlock;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use bitcoin::Transaction;
use bitcoin::TxIn;
use bitcoin::TxMerkleNode;
use bitcoin::TxOut;
use bitcoin::Txid;
use bitcoin::absolute::LockTime;
use bitcoin::block::Header;
use bitcoin::block::Version;
use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash as _;
use bitcoin::opcodes::all::OP_RETURN;
use bitcoin::script::PushBytesBuf;
use bitcoin::transaction;
use blockstack_lib::chainstate::stacks::StacksTransaction;
use blockstack_lib::chainstate::stacks::TransactionPayload;
use blockstack_lib::clarity::vm::Value as ClarityValue;
use blockstack_lib::clarity::vm::types::PrincipalData;
use blockstack_lib::types::chainstate::StacksAddress;
use fake::Fake as _;
use fake::Faker;
use sbtc::deposits::CreateDepositRequest;
use sbtc::deposits::DepositScriptInputsV2;
use sbtc::deposits::ReclaimScriptInputs;
use sbtc::deposits::to_v2_script_pubkey;
use sbtc::settlement::SettleArgs;
use sbtc::settlement::SettledDeposit;
use sbtc::settlement::SettlementData;
use sbtc::settlement::SettlementProof;
use signer::bitcoin::MockBitcoinInteract;
use signer::bitcoin::rpc::BitcoinTxInfo;
use signer::bitcoin::rpc::BitcoinTxVin;
use signer::bitcoin::rpc::BitcoinTxVinPrevout;
use signer::bitcoin::rpc::OutputScriptPubKey;
use signer::config::SettlementConfig;
use signer::context::Context as _;
use signer::context::RequestDeciderEvent;
use signer::context::TxCoordinatorEvent;
use signer::emily_client::MockEmilyInteract;
use signer::error::Error;
use signer::keys::PublicKey;
use signer::network::in_memory::InMemoryNetwork;
use signer::stacks::api::AccountInfo;
use signer::stacks::api::MockStacksInteract;
use signer::stacks::api::SignerSetInfo;
use signer::stacks::api::SubmitTxResponse;
use signer::stacks::api::TxRejection;
use signer::stacks::contracts::AsContractCall as _;
use signer::stacks::contracts::ReqContext;
use signer::stacks::contracts::SmartContract;
use signer::stacks::settlement::ActivateSettlement;
use signer::stacks::settlement::RejectExpiredWithdrawal;
use signer::stacks::settlement::SETTLEMENT_CONTRACTS;
use signer::stacks::settlement::SettleCall;
use signer::stacks::settlement::SettlementContractDeploy;
use signer::stacks::settlement::SettlementState;
use signer::stacks::settlement::SettlementUtxo;
use signer::stacks::settlement::UnsettledSweep;
use signer::stacks::settlement::activate_call;
use signer::stacks::settlement::settle_call;
use signer::stacks::wallet::SignerWallet;
use signer::storage::DbRead as _;
use signer::storage::DbWrite as _;
use signer::storage::model::BitcoinBlock;
use signer::storage::model::BitcoinBlockHash;
use signer::storage::model::BitcoinTxRef;
use signer::storage::model::DepositRequest;
use signer::storage::model::SignerKeySet;
use signer::storage::model::StacksBlock;
use signer::storage::model::ToLittleEndianOrder as _;
use signer::storage::model::TxOutput;
use signer::storage::model::TxOutputType;
use signer::storage::model::TxPrevout;
use signer::storage::model::TxPrevoutType;
use signer::storage::model::WithdrawalRequest;
use signer::storage::model::WithdrawalTxOutput;
use signer::storage::postgres::PgStore;
use signer::testing;
use signer::testing::context::*;
use signer::testing::get_rng;
use signer::testing::transaction_coordinator::select_coordinator;
use signer::testing::transaction_signer::TxSignerEventLoopHarness;
use signer::testing::wsts::SignerInfo;
use signer::transaction_coordinator::TxCoordinatorEventLoop;
use signer::util::Sleep;
use test_case::test_case;

use crate::transaction_coordinator::mock_reqwests_status_code_error;

/// The amount of the signers' UTXO in these tests.
const UTXO_AMOUNT: u64 = 100_000;

/// A chain with the signers' UTXO in its second block.
struct SettlementSetup {
    db: PgStore,
    chain: Vec<BitcoinBlock>,
    stacks_block: StacksBlock,
    key_set: SignerKeySet,
    utxo: OutPoint,
}

impl SettlementSetup {
    /// Write a chain with its tip at height 5, the signers' key set and
    /// their UTXO.
    async fn new(signer_keys: &[PublicKey]) -> Self {
        Self::with_tip_height(signer_keys, 5).await
    }

    /// Do the same as `new`, with the chain tip at this height.
    async fn with_tip_height(signer_keys: &[PublicKey], height: usize) -> Self {
        let db = testing::storage::new_test_database().await;
        let genesis = BitcoinBlock::new_genesis();
        let mut chain = vec![genesis];
        for _ in 0..height {
            chain.push(chain.last().unwrap().new_child());
        }
        for block in &chain {
            db.write_bitcoin_block(block).await.unwrap();
        }
        let tip = chain.last().unwrap().block_hash;
        db.set_canonical_bitcoin_blockchain(&tip).await.unwrap();

        // The Stacks chain tip, which holds the requests in these tests.
        let stacks_block = StacksBlock::new_genesis().anchored_to(&chain[1]);
        db.write_stacks_block(&stacks_block).await.unwrap();

        let public_keys = signer_keys.iter().map(Into::into);
        let threshold = signer_keys.len() as u16;
        let key_set = sbtc::SignerKeySet::derive(public_keys, threshold).unwrap();
        let key_set = SignerKeySet::from(key_set);
        db.write_signer_key_set(&key_set).await.unwrap();

        let utxo = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
        let setup = Self {
            db,
            chain,
            stacks_block,
            key_set,
            utxo,
        };
        setup.write_signers_output(utxo.txid, 1).await;
        setup
    }

    /// The context that a signer validates requests with at the chain tip.
    fn req_ctx(&self, signer_keys: &[PublicKey], deployer: &StacksAddress) -> ReqContext {
        ReqContext {
            chain_tip: self.chain.last().unwrap().clone().into(),
            stacks_chain_tip: self.stacks_block.block_hash,
            context_window: 100,
            origin: signer_keys[0],
            signatures_required: 3,
            deployer: deployer.clone(),
        }
    }

    /// The hash of the chain tip.
    fn tip(&self) -> BitcoinBlockHash {
        self.chain.last().unwrap().block_hash
    }

    /// Confirm a transaction at this height, whose first output is a
    /// signers' UTXO.
    async fn write_signers_output(&self, txid: Txid, height: usize) {
        let tx_ref = BitcoinTxRef {
            txid: txid.into(),
            block_hash: self.chain[height].block_hash,
        };
        self.db.write_bitcoin_transaction(&tx_ref).await.unwrap();
        let output = TxOutput {
            txid: txid.into(),
            output_index: 0,
            script_pubkey: self.key_set.script_pubkey.clone(),
            amount: UTXO_AMOUNT,
            output_type: TxOutputType::SignersOutput,
        };
        self.db.write_tx_output(&output).await.unwrap();
    }

    /// Confirm a sweep at this height that spends the signers' UTXO
    /// `prevout`, with an `OP_RETURN` of this version.
    async fn write_sweep(&self, byte: u8, height: usize, prevout: OutPoint, op_return: ScriptBuf) {
        let txid = Txid::from_byte_array([byte; 32]);
        self.write_sweep_with_txid(txid, height, prevout, op_return)
            .await;
    }

    /// Do the same as `write_sweep`, for a sweep with this txid.
    async fn write_sweep_with_txid(
        &self,
        txid: Txid,
        height: usize,
        prevout: OutPoint,
        op_return: ScriptBuf,
    ) {
        self.write_signers_output(txid, height).await;
        let output = TxOutput {
            txid: txid.into(),
            output_index: 1,
            script_pubkey: op_return.into(),
            amount: 0,
            output_type: TxOutputType::SignersOpReturn,
        };
        self.db.write_tx_output(&output).await.unwrap();
        self.write_input(txid, prevout, TxPrevoutType::SignersInput)
            .await;
    }

    /// Record an input of a confirmed transaction.
    async fn write_input(&self, txid: Txid, prevout: OutPoint, prevout_type: TxPrevoutType) {
        let input = TxPrevout {
            txid: txid.into(),
            prevout_txid: prevout.txid.into(),
            prevout_output_index: prevout.vout,
            script_pubkey: self.key_set.script_pubkey.clone(),
            amount: UTXO_AMOUNT,
            prevout_type,
        };
        self.db.write_tx_prevout(&input).await.unwrap();
    }

    /// Record a pending withdrawal request made at height 1.
    async fn write_withdrawal_request(&self) -> WithdrawalRequest {
        let withdrawal = WithdrawalRequest {
            block_hash: self.stacks_block.block_hash,
            bitcoin_block_height: self.chain[1].block_height,
            ..Faker.fake_with_rng(&mut get_rng())
        };
        self.db.write_withdrawal_request(&withdrawal).await.unwrap();
        withdrawal
    }

    /// Record a deposit request and a withdrawal request that the sweep
    /// fulfills.
    async fn write_swept_requests(&self, sweep: Txid) {
        let deposit = DepositRequest {
            // This recipient's contract name is not too long.
            recipient: PrincipalData::from(StacksAddress::burn_address(false)).into(),
            ..Faker.fake_with_rng(&mut get_rng())
        };
        self.db.write_deposit_request(&deposit).await.unwrap();
        self.write_input(sweep, deposit.outpoint(), TxPrevoutType::Deposit)
            .await;

        let withdrawal = self.write_withdrawal_request().await;
        let output = TxOutput {
            txid: sweep.into(),
            output_index: 2,
            script_pubkey: withdrawal.recipient.clone(),
            amount: withdrawal.amount,
            output_type: TxOutputType::Withdrawal,
        };
        self.db.write_tx_output(&output).await.unwrap();
        let withdrawal_output = WithdrawalTxOutput {
            txid: sweep.into(),
            output_index: 2,
            request_id: withdrawal.request_id,
        };
        self.db
            .write_withdrawal_tx_output(&withdrawal_output)
            .await
            .unwrap();
    }
}

/// Build a sweep's `OP_RETURN` with this version byte and data size.
fn op_return(version: u8, size: usize) -> ScriptBuf {
    let mut data = vec![0; size];
    data[..3].copy_from_slice(&[b'T', b'3', version]);
    let data = PushBytesBuf::try_from(data).unwrap();
    ScriptBuf::builder()
        .push_opcode(OP_RETURN)
        .push_slice(data)
        .into_script()
}

/// The configuration that moves to the settlement contracts at `height`.
fn settlement_config(height: u64, deployer: Option<StacksAddress>) -> SettlementConfig {
    SettlementConfig {
        activation_height: height.into(),
        deployer,
    }
}

/// Requests in settlement sweeps are not completed through the original
/// contracts. The push of the `OP_RETURN` data has another length byte when
/// the data is longer than 75 bytes.
#[test_case(op_return(1, 41), 1; "version 1")]
#[test_case(op_return(2, 41), 1; "version 2")]
#[test_case(op_return(2, 80), 1; "version 2 with a long push")]
#[test_case(op_return(3, 35), 0; "settlement sweep")]
#[test_case(op_return(3, 75), 0; "settlement sweep with the longest short push")]
#[test_case(op_return(3, 76), 0; "settlement sweep with the shortest long push")]
#[tokio::test]
async fn swept_requests_leave_out_settlement_sweeps(script: ScriptBuf, expected: usize) {
    let signer_keys: [PublicKey; 3] = Faker.fake_with_rng(&mut get_rng());
    let setup = SettlementSetup::new(&signer_keys).await;
    setup.write_sweep(2, 3, setup.utxo, script).await;
    setup
        .write_swept_requests(Txid::from_byte_array([2; 32]))
        .await;

    let (tip, stacks_tip) = (setup.tip(), setup.stacks_block.block_hash);
    let deposits = setup
        .db
        .get_swept_deposit_requests(&tip, &stacks_tip, 100)
        .await
        .unwrap();
    let withdrawals = setup
        .db
        .get_swept_withdrawal_requests(&tip, &stacks_tip, 100)
        .await
        .unwrap();
    assert_eq!(deposits.len(), expected);
    assert_eq!(withdrawals.len(), expected);

    testing::storage::drop_db(setup.db).await;
}

/// The confirmed sweeps of the signers' UTXO.
#[derive(Debug, Clone, Copy)]
enum Sweeps {
    /// There are none.
    None,
    /// One of an earlier kind.
    Earlier,
    /// Two settlement sweeps, one after the other.
    Settlement,
    /// A settlement sweep that a reorg replaced with one of an earlier
    /// kind.
    Reorged,
}

/// `sbtc-settlement` starts at the UTXO that the first confirmed settlement
/// sweep spent. Until there is one, a sweep of an earlier kind can still
/// spend that UTXO, so there is no `activate` call to make.
#[test_case(Sweeps::None, false; "no sweeps")]
#[test_case(Sweeps::Earlier, false; "earlier kind of sweep")]
#[test_case(Sweeps::Settlement, true; "settlement sweeps")]
#[test_case(Sweeps::Reorged, false; "reorged settlement sweep")]
#[tokio::test]
async fn activation_starts_at_the_first_settlement_sweeps_input(sweeps: Sweeps, activates: bool) {
    let signer_keys: [PublicKey; 3] = Faker.fake_with_rng(&mut get_rng());
    let setup = SettlementSetup::new(&signer_keys).await;
    let ctx = TestContext::builder()
        .with_storage(setup.db.clone())
        .with_mocked_clients()
        .modify_settings(|settings| {
            settings.signer.settlement = Some(settlement_config(3, None));
        })
        .build();

    let sweep = OutPoint::new(Txid::from_byte_array([2; 32]), 0);
    let mut tip = setup.chain[5].clone();
    match sweeps {
        Sweeps::None => {}
        Sweeps::Earlier => setup.write_sweep(2, 4, setup.utxo, op_return(2, 41)).await,
        Sweeps::Settlement => {
            setup.write_sweep(2, 4, setup.utxo, op_return(3, 35)).await;
            setup.write_sweep(3, 5, sweep, op_return(3, 80)).await;
        }
        Sweeps::Reorged => {
            setup.write_sweep(2, 4, setup.utxo, op_return(3, 35)).await;
            // The new fork starts at height 4 and has one more block.
            let mut fork = vec![setup.chain[3].new_child()];
            for _ in 0..2 {
                fork.push(fork.last().unwrap().new_child());
            }
            for block in &fork {
                setup.db.write_bitcoin_block(block).await.unwrap();
            }
            tip = fork.pop().unwrap();
            setup
                .db
                .set_canonical_bitcoin_blockchain(&tip.block_hash)
                .await
                .unwrap();
        }
    }

    let call = activate_call(&ctx, &tip.into()).await.unwrap();
    let expected = ActivateSettlement {
        utxo: SettlementUtxo {
            outpoint: setup.utxo,
            height: 1_u64.into(),
            amount: UTXO_AMOUNT,
        },
        sweep_block_height: 4_u64.into(),
        sweep_block_hash: setup.chain[4].block_hash,
        deployer: ctx.config().signer.settlement_deployer(),
    };
    assert_eq!(call, activates.then_some(expected));

    testing::storage::drop_db(setup.db).await;
}

/// The signers only sign `activate` once the original contracts have
/// completed every request in earlier kinds of sweeps, going by the
/// contracts rather than the database.
#[test_case(false, false; "nothing completed")]
#[test_case(true, false; "deposit completed")]
#[test_case(false, true; "withdrawal completed")]
#[test_case(true, true; "both completed")]
#[tokio::test]
async fn activation_waits_for_completions(is_deposit_completed: bool, is_accepted: bool) {
    let signer_keys: [PublicKey; 3] = Faker.fake_with_rng(&mut get_rng());
    let setup = SettlementSetup::new(&signer_keys).await;
    setup.write_sweep(2, 2, setup.utxo, op_return(2, 41)).await;
    let sweep = Txid::from_byte_array([2; 32]);
    setup.write_swept_requests(sweep).await;
    // The first settlement sweep spends the signers' UTXO that this one
    // created.
    let utxo = OutPoint::new(sweep, 0);
    setup.write_sweep(3, 4, utxo, op_return(3, 35)).await;

    let ctx = TestContext::builder()
        .with_storage(setup.db.clone())
        .with_mocked_clients()
        .modify_settings(|settings| {
            settings.signer.settlement = Some(settlement_config(3, None));
        })
        .build();
    ctx.with_stacks_client(|client| {
        client
            .expect_get_settlement_signers_utxo()
            .returning(|_| Box::pin(async { Ok(None) }));
        client
            .expect_is_deposit_completed()
            .returning(move |_, _| Box::pin(async move { Ok(is_deposit_completed) }));
        client
            .expect_is_withdrawal_completed()
            .returning(move |_, _| Box::pin(async move { Ok(is_accepted) }));
    })
    .await;

    let call = ActivateSettlement {
        utxo: SettlementUtxo {
            outpoint: utxo,
            height: 2_u64.into(),
            amount: UTXO_AMOUNT,
        },
        sweep_block_height: 4_u64.into(),
        sweep_block_hash: setup.chain[4].block_hash,
        deployer: ctx.config().signer.settlement_deployer(),
    };
    let req_ctx = setup.req_ctx(&signer_keys, &ctx.config().signer.deployer);
    let result = call.validate(&ctx, &req_ctx).await;
    assert!(matches!(result, Err(Error::SettlementNotDeployed)));

    ctx.state().set_settlement_contracts_deployed();
    let result = call.validate(&ctx, &req_ctx).await;
    if is_deposit_completed && is_accepted {
        result.unwrap();
    } else {
        let Err(Error::SweptRequestsNotCompleted { deposits, withdrawals }) = result else {
            panic!("expected activation to wait, got {result:?}");
        };
        assert_eq!(deposits, usize::from(!is_deposit_completed));
        assert_eq!(withdrawals, usize::from(!is_accepted));
    }

    // Nor do they sign a call with another UTXO, or another block for the
    // sweep, as after a reorg.
    let other_utxo = SettlementUtxo {
        outpoint: setup.utxo,
        ..call.utxo
    };
    let other_calls = [
        ActivateSettlement {
            utxo: other_utxo,
            ..call.clone()
        },
        ActivateSettlement {
            sweep_block_hash: setup.chain[3].block_hash,
            ..call.clone()
        },
        ActivateSettlement {
            sweep_block_height: 3_u64.into(),
            ..call.clone()
        },
    ];
    for other in other_calls {
        let result = other.validate(&ctx, &req_ctx).await;
        assert!(matches!(result, Err(Error::UnexpectedActivation { .. })));
    }

    // It is not made before the activation height either.
    let early = ReqContext {
        chain_tip: setup.chain[2].clone().into(),
        ..req_ctx
    };
    let result = call.validate(&ctx, &early).await;
    assert!(matches!(result, Err(Error::SettlementNotActivated)));

    testing::storage::drop_db(setup.db).await;
}

/// The state that a coordinator starts its tenure with.
#[derive(Debug, Default)]
struct Tenure {
    is_deployed: bool,
    activation_height: u64,
    state: Option<SettlementState>,
    /// The transactions in every block that Bitcoin Core knows.
    sweeps: Vec<Transaction>,
    /// Why the Stacks node rejects the first transaction, if it does.
    first_rejection: Option<&'static str>,
    /// Whether a Bitcoin block arrives right after the first transaction.
    has_new_block: bool,
    /// How often the original contract says that a deposit is not completed
    /// before it is.
    num_incomplete_polls: usize,
    /// The withdrawal requests that the original contract says are
    /// completed.
    completed_withdrawals: Vec<u64>,
}

/// Run a coordinator tenure with 3 signers, who all have to sign. Returns
/// the signers' wallet and the transactions that they submitted to the
/// Stacks node, whether or not it accepted them.
async fn run_tenure(
    setup: &SettlementSetup,
    signer_info: &[SignerInfo],
    tenure: Tenure,
) -> (SignerWallet, Vec<StacksTransaction>) {
    let (threshold, context_window) = (3, 100);
    let signing_set = signer_info[0].signer_public_keys.clone();
    let chain_tip = setup.chain.last().unwrap().clone().into();
    let private_key = select_coordinator(&setup.tip(), signer_info);

    let mut ctx = TestContext::builder()
        .with_storage(setup.db.clone())
        .with_mocked_clients()
        .build();
    let network_kind = ctx.config().signer.network;
    let wallet = SignerWallet::new(&signing_set, threshold, network_kind, 0).unwrap();
    let config = ctx.config_mut();
    config.signer.private_key = private_key;
    config.signer.bootstrap_signatures_required = threshold;
    config.signer.bootstrap_signing_set = signing_set.clone();
    // Sweeps and rotations only use v2 keys, so there is no DKG.
    config.signer.v2_signing_block_height = Some(0_u64.into());
    config.signer.settlement = Some(settlement_config(
        tenure.activation_height,
        Some(wallet.address().clone()),
    ));

    let signer_set_info = SignerSetInfo {
        aggregate_key: PublicKey::from_private_key(&private_key).into(),
        signer_set: signing_set,
        signatures_required: threshold,
    };
    let state = ctx.state();
    state.set_sbtc_contracts_deployed();
    state.set_bitcoin_chain_tip(chain_tip);
    state.set_stacks_chain_tip(setup.stacks_block.clone().into());
    state.update_registry_signer_set_info(signer_set_info.clone());
    if tenure.is_deployed {
        state.set_settlement_contracts_deployed();
    }
    state.set_settlement_state(tenure.state);

    ctx.with_bitcoin_client(|client| expect_sweeps(client, tenure.sweeps, &[]))
        .await;

    let mut first_rejection = tenure.first_rejection;
    let num_polls = AtomicUsize::new(0);
    let submit_ctx = ctx.clone();
    let new_tip = setup.chain.last().unwrap().new_child().into();
    let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel::<StacksTransaction>();
    ctx.with_stacks_client(|client| {
        client.expect_get_account().returning(|_| {
            let account = AccountInfo {
                balance: 0,
                locked: 0,
                unlock_height: 0_u64.into(),
                nonce: 12,
            };
            Box::pin(async move { Ok(account) })
        });
        client
            .expect_get_current_signer_set_info()
            .returning(move |_| {
                let info = signer_set_info.clone();
                Box::pin(async move { Ok(Some(info)) })
            });
        client
            .expect_estimate_fees()
            .returning(|_, _, _| Box::pin(async { Ok(25_505) }));
        client
            .expect_get_settlement_signers_utxo()
            .returning(|_| Box::pin(async { Ok(None) }));
        client.expect_is_deposit_completed().returning(move |_, _| {
            let num_polls = num_polls.fetch_add(1, Ordering::Relaxed);
            let is_completed = num_polls >= tenure.num_incomplete_polls;
            Box::pin(async move { Ok(is_completed) })
        });
        client
            .expect_is_withdrawal_completed()
            .returning(move |_, request_id| {
                let is_completed = tenure.completed_withdrawals.contains(&request_id);
                Box::pin(async move { Ok(is_completed) })
            });
        client.expect_get_contract_source().returning(|_, _| {
            Box::pin(async {
                let error = mock_reqwests_status_code_error(404).await;
                Err(Error::StacksNodeResponse(error))
            })
        });
        client.expect_submit_tx().returning(move |tx| {
            sender.send(tx.clone()).unwrap();
            if tenure.has_new_block {
                submit_ctx.state().set_bitcoin_chain_tip(new_tip);
            }
            let txid = tx.txid();
            let response = match first_rejection.take() {
                Some(reason) => SubmitTxResponse::Rejection(TxRejection {
                    error: "transaction rejected".to_string(),
                    reason: reason.to_string(),
                    reason_data: None,
                    txid,
                }),
                None => SubmitTxResponse::Acceptance(txid.into()),
            };
            Box::pin(async move { Ok(response) })
        });
    })
    .await;

    let network = InMemoryNetwork::new();
    let coordinator = TxCoordinatorEventLoop {
        context: ctx.clone(),
        network: network.connect(),
        private_key,
        context_window,
        signing_round_max_duration: Duration::from_secs(5),
        bitcoin_presign_request_max_duration: Duration::from_secs(5),
        dkg_max_duration: Duration::from_secs(5),
        is_epoch3: true,
    };
    let coordinator = tokio::spawn(coordinator.run());
    // The signers share a database, which does not matter here.
    let _signers = signer_info
        .iter()
        .map(|info| {
            let connection = network.connect();
            let key = info.signer_private_key;
            TxSignerEventLoopHarness::create(ctx.clone(), connection, context_window, key).start()
        })
        .collect::<Vec<_>>();
    // Yield to get the signers ready.
    Sleep::for_millis(100).await;

    ctx.signal(RequestDeciderEvent::NewRequestsHandled(chain_tip).into())
        .unwrap();
    let completed = TxCoordinatorEvent::TenureCompleted(chain_tip).into();
    ctx.wait_for_signal(Duration::from_secs(20), |signal| signal == &completed)
        .await
        .unwrap();
    coordinator.abort();

    let mut transactions = Vec::new();
    while let Ok(tx) = receiver.try_recv() {
        tx.verify().unwrap();
        transactions.push(tx);
    }
    (wallet, transactions)
}

/// Generate 3 signers and the chain with their UTXO.
async fn setup_signers() -> (Vec<SignerInfo>, SettlementSetup) {
    let signer_info = testing::wsts::generate_signer_info(&mut get_rng(), 3);
    let signing_set = &signer_info[0].signer_public_keys;
    let signer_keys = signing_set.iter().copied().collect::<Vec<_>>();
    let setup = SettlementSetup::new(&signer_keys).await;
    (signer_info, setup)
}

/// Build a block with these transactions.
fn block_with(txdata: Vec<Transaction>) -> Block {
    let mut block = Block {
        header: Header {
            version: Version::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::all_zeros(),
            time: 0,
            bits: CompactTarget::from_consensus(0),
            nonce: 0,
        },
        txdata,
    };
    if let Some(merkle_root) = block.compute_merkle_root() {
        block.header.merkle_root = merkle_root;
    }
    block
}

/// Have Bitcoin Core return these sweeps, all in one block. `deposits` are
/// the outputs that the sweeps spend after the signers' UTXO.
fn expect_sweeps(client: &mut MockBitcoinInteract, sweeps: Vec<Transaction>, deposits: &[TxOut]) {
    let block = block_with(sweeps.clone());
    let deposits = deposits.to_vec();
    client.expect_get_tx_info().returning(move |txid, _| {
        let sweep = sweeps.iter().find(|tx| tx.compute_txid() == *txid);
        let tx_info = sweep.map(|sweep| sweep_tx_info(sweep, &deposits));
        Box::pin(async move { Ok(tx_info) })
    });
    client.expect_get_tx_out_proof().returning(move |txid, _| {
        let proof = MerkleBlock::from_block_with_predicate(&block, |id| id == txid);
        Box::pin(async move { Ok(Some(proof)) })
    });
}

/// Build a settlement sweep that spends a signers' UTXO and these deposits.
fn settlement_sweep(prevout: OutPoint, deposits: Vec<SettledDeposit>) -> Transaction {
    let outpoints = deposits.iter().map(|deposit| deposit.outpoint);
    let input = std::iter::once(prevout)
        .chain(outpoints)
        .map(|previous_output| TxIn {
            previous_output,
            ..TxIn::default()
        })
        .collect();
    let settlement = SettlementData::new(deposits, Vec::new()).unwrap();
    let op_return = settlement.op_return_script(*b"T3", &[]).unwrap();
    Transaction {
        version: transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input,
        output: vec![
            TxOut {
                value: Amount::from_sat(UTXO_AMOUNT),
                script_pubkey: ScriptBuf::new(),
            },
            TxOut {
                value: Amount::ZERO,
                script_pubkey: op_return,
            },
        ],
    }
}

/// The details of a sweep that Bitcoin Core returns.
fn sweep_tx_info(tx: &Transaction, deposits: &[TxOut]) -> BitcoinTxInfo {
    let signers_output = TxOut {
        value: Amount::from_sat(UTXO_AMOUNT),
        script_pubkey: ScriptBuf::new(),
    };
    let prevouts = std::iter::once(&signers_output).chain(deposits);
    let vin = tx
        .input
        .iter()
        .zip(prevouts)
        .map(|(input, prevout)| BitcoinTxVin {
            txid: Some(input.previous_output.txid),
            vout: Some(input.previous_output.vout),
            prevout: Some(BitcoinTxVinPrevout {
                value: prevout.value,
                script_pubkey: OutputScriptPubKey {
                    script: prevout.script_pubkey.clone(),
                },
            }),
        })
        .collect();
    BitcoinTxInfo {
        fee: Some(Amount::ZERO),
        tx: tx.clone(),
        vin,
    }
}

/// The coordinator deploys the settlement contracts before the activation
/// height. From that height it activates them, once they are deployed and
/// a settlement sweep has confirmed.
#[test_case(false, 6, None, 4; "deploys before the activation height")]
#[test_case(false, 5, None, 4; "deploys at the activation height")]
#[test_case(true, 6, None, 0; "waits for the activation height")]
#[test_case(true, 4, None, 0; "waits for a settlement sweep")]
#[test_case(true, 4, Some(5), 1; "activates after a settlement sweep")]
#[tokio::test]
async fn coordinator_prepares_settlement(
    is_deployed: bool,
    activation_height: u64,
    sweep_height: Option<usize>,
    num_transactions: usize,
) {
    let (signer_info, setup) = setup_signers().await;
    if let Some(height) = sweep_height {
        let script = op_return(3, 35);
        setup.write_sweep(2, height, setup.utxo, script).await;
    }
    let tenure = Tenure {
        is_deployed,
        activation_height,
        ..Tenure::default()
    };
    let (wallet, transactions) = run_tenure(&setup, &signer_info, tenure).await;
    assert_eq!(transactions.len(), num_transactions);
    if is_deployed {
        for tx in transactions {
            let TransactionPayload::ContractCall(call) = tx.payload else {
                panic!("expected a contract call");
            };
            assert_eq!(&call.address, wallet.address());
            assert_eq!(call.contract_name.as_str(), "sbtc-settlement");
            assert_eq!(call.function_name.as_str(), "activate");
            let expected = SettlementUtxo {
                outpoint: setup.utxo,
                height: 1_u64.into(),
                amount: UTXO_AMOUNT,
            };
            let sweep_height = sweep_height.unwrap();
            let block_hash = setup.chain[sweep_height].block_hash;
            let block_hash = block_hash.to_le_bytes().to_vec();
            let expected_args = vec![
                expected.as_clarity_value(),
                ClarityValue::UInt(sweep_height as u128),
                ClarityValue::buff_from(block_hash).unwrap(),
            ];
            assert_eq!(call.function_args, expected_args);
        }
    } else {
        for (tx, contract) in transactions.into_iter().zip(SETTLEMENT_CONTRACTS) {
            let TransactionPayload::SmartContract(deploy, _) = tx.payload else {
                panic!("expected a contract deployment");
            };
            assert_eq!(deploy.name.as_str(), contract.contract_name());
        }
    }

    testing::storage::drop_db(setup.db).await;
}

/// The coordinator settles every confirmed sweep in one tenure, in the order
/// they spend each other's signers' UTXO. The later ones cannot settle if
/// one before them fails, but a conflicting nonce means that an earlier
/// tenure's call is still pending. A new Bitcoin block ends the tenure.
#[test_case(None, false, 3; "accepted")]
#[test_case(Some("ConflictingNonceInMempool"), false, 3; "first already pending")]
#[test_case(Some("NotEnoughFunds"), false, 1; "first rejected")]
#[test_case(None, true, 1; "new block after the first")]
#[tokio::test]
async fn coordinator_settles_every_sweep(
    rejection: Option<&'static str>,
    has_new_block: bool,
    num_submitted: usize,
) {
    let (signer_info, setup) = setup_signers().await;
    // Two sweeps confirm in the same block, and the last in the next one.
    let mut sweeps = Vec::new();
    let mut prevout = setup.utxo;
    for height in [3, 3, 4] {
        let sweep = settlement_sweep(prevout, Vec::new());
        let op_return = sweep.output[1].script_pubkey.clone();
        let txid = sweep.compute_txid();
        setup
            .write_sweep_with_txid(txid, height, prevout, op_return)
            .await;
        prevout = OutPoint::new(txid, 0);
        sweeps.push(sweep);
    }

    let utxo = SettlementUtxo {
        outpoint: setup.utxo,
        height: 1_u64.into(),
        amount: UTXO_AMOUNT,
    };
    let expiry_height = 1_u64.into();
    let tenure = Tenure {
        is_deployed: true,
        activation_height: 2,
        state: Some(SettlementState { utxo, expiry_height }),
        sweeps: sweeps.clone(),
        first_rejection: rejection,
        has_new_block,
        ..Tenure::default()
    };
    let (_, transactions) = run_tenure(&setup, &signer_info, tenure).await;

    assert_eq!(transactions.len(), num_submitted);
    let nonce = transactions[0].get_origin_nonce();
    for ((index, tx), sweep) in transactions.into_iter().enumerate().zip(sweeps) {
        assert_eq!(tx.get_origin_nonce(), nonce + index as u64);
        let TransactionPayload::ContractCall(call) = tx.payload else {
            panic!("expected a contract call");
        };
        assert_eq!(call.function_name.as_str(), "settle");
        let sweep_bytes = ClarityValue::buff_from(serialize(&sweep)).unwrap();
        assert!(call.function_args.contains(&sweep_bytes));
    }

    testing::storage::drop_db(setup.db).await;
}

/// The coordinator activates the settlement contracts in the tenure where
/// the original contract completes the last request, which it waits for.
#[tokio::test]
async fn coordinator_waits_for_completions() {
    let (signer_info, setup) = setup_signers().await;
    setup.write_sweep(2, 1, setup.utxo, op_return(2, 41)).await;
    let sweep = Txid::from_byte_array([2; 32]);
    setup.write_swept_requests(sweep).await;
    let prevout = OutPoint::new(sweep, 0);
    setup.write_sweep(3, 5, prevout, op_return(3, 35)).await;
    let (tip, stacks_tip) = (setup.tip(), setup.stacks_block.block_hash);
    let withdrawals = setup
        .db
        .get_swept_withdrawal_requests(&tip, &stacks_tip, 100)
        .await
        .unwrap();

    let tenure = Tenure {
        is_deployed: true,
        activation_height: 5,
        // The coordinator asks once before it tries to mint, which fails
        // because Bitcoin Core does not know this sweep, and then twice
        // while it waits.
        num_incomplete_polls: 3,
        completed_withdrawals: withdrawals.iter().map(|req| req.request_id).collect(),
        ..Tenure::default()
    };
    let (_, transactions) = run_tenure(&setup, &signer_info, tenure).await;

    let [tx] = transactions.as_slice() else {
        panic!("expected one transaction, got {transactions:?}");
    };
    let TransactionPayload::ContractCall(call) = &tx.payload else {
        panic!("expected a contract call");
    };
    assert_eq!(call.function_name.as_str(), "activate");

    testing::storage::drop_db(setup.db).await;
}

/// The coordinator rejects the expired requests that the contracts have not
/// completed, once they are due.
#[test_case(26, 1; "due")]
#[test_case(25, 0; "not due")]
#[tokio::test]
async fn coordinator_rejects_expired_requests(expiry_height: u64, num_transactions: usize) {
    let signer_info = testing::wsts::generate_signer_info(&mut get_rng(), 3);
    let signing_set = &signer_info[0].signer_public_keys;
    let signer_keys = signing_set.iter().copied().collect::<Vec<_>>();
    let setup = SettlementSetup::with_tip_height(&signer_keys, 30).await;
    let expired = setup.write_withdrawal_request().await;
    let completed = setup.write_withdrawal_request().await;

    let utxo = SettlementUtxo {
        outpoint: setup.utxo,
        height: 1_u64.into(),
        amount: UTXO_AMOUNT,
    };
    let state = SettlementState {
        utxo,
        expiry_height: expiry_height.into(),
    };
    let tenure = Tenure {
        is_deployed: true,
        activation_height: 2,
        state: Some(state),
        completed_withdrawals: vec![completed.request_id],
        ..Tenure::default()
    };
    let (_, transactions) = run_tenure(&setup, &signer_info, tenure).await;

    assert_eq!(transactions.len(), num_transactions);
    for tx in transactions {
        let TransactionPayload::ContractCall(call) = tx.payload else {
            panic!("expected a contract call");
        };
        assert_eq!(call.function_name.as_str(), "reject");
        let request_id = ClarityValue::UInt(expired.request_id.into());
        assert_eq!(call.function_args, vec![request_id]);
    }

    testing::storage::drop_db(setup.db).await;
}

/// The signers only sign a `reject` for a request that is due and pending.
#[tokio::test]
async fn reject_is_only_signed_when_due() {
    let signer_keys: [PublicKey; 3] = Faker.fake_with_rng(&mut get_rng());
    let setup = SettlementSetup::with_tip_height(&signer_keys, 30).await;
    let request_id = setup.write_withdrawal_request().await.request_id;
    let ctx = settlement_context(&setup);
    let config = &ctx.config().signer;
    let req_ctx = setup.req_ctx(&signer_keys, &config.deployer);
    let call = RejectExpiredWithdrawal {
        request_id,
        deployer: config.settlement_deployer(),
    };

    // The deadline of a request made at height 1 is height 25.
    for (expiry_height, is_due) in [(25_u64, false), (26, true)] {
        let mut state = ctx.state().settlement_state().unwrap();
        state.expiry_height = expiry_height.into();
        ctx.state().set_settlement_state(Some(state));
        let result = call.validate(&ctx, &req_ctx).await;
        if is_due {
            result.unwrap();
        } else {
            assert!(matches!(result, Err(Error::SettlementRejectNotDue(id)) if id == request_id));
        }
    }

    let unknown = RejectExpiredWithdrawal {
        request_id: request_id.wrapping_add(1),
        ..call.clone()
    };
    let result = unknown.validate(&ctx, &req_ctx).await;
    assert!(matches!(result, Err(Error::SettlementRejectNotDue(_))));

    let deployer = StacksAddress::burn_address(true);
    let elsewhere = RejectExpiredWithdrawal { deployer, ..call };
    let result = elsewhere.validate(&ctx, &req_ctx).await;
    assert!(matches!(
        result,
        Err(Error::UnexpectedSettlementDeployer(_))
    ));

    testing::storage::drop_db(setup.db).await;
}

/// The signers only sign the deployment of a settlement contract from their
/// own wallet, when it is the configured deployer.
#[tokio::test]
async fn deployments_come_from_the_signers_wallet() {
    let context = |deployer| {
        TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.settlement = Some(settlement_config(3, deployer));
            })
            .build()
    };
    let ctx = context(None);
    let config = &ctx.config().signer;
    let sbtc_deployer = config.deployer.clone();
    let wallet = SignerWallet::load_boostrap_wallet(config).unwrap();
    let other = StacksAddress::burn_address(false);

    let ctx = context(Some(wallet.address().clone()));
    ctx.with_stacks_client(|client| {
        client.expect_get_contract_source().returning(|_, _| {
            Box::pin(async {
                let error = mock_reqwests_status_code_error(404).await;
                Err(Error::StacksNodeResponse(error))
            })
        });
    })
    .await;
    let deploy = SettlementContractDeploy {
        contract: SmartContract::SbtcSettlement,
        sbtc_deployer,
        deployer: wallet.address().clone(),
    };
    deploy.validate(&ctx).await.unwrap();

    let other_deployer = SettlementContractDeploy {
        deployer: other.clone(),
        ..deploy.clone()
    };
    let refused = [
        SettlementContractDeploy {
            contract: SmartContract::SbtcRegistry,
            ..deploy.clone()
        },
        SettlementContractDeploy {
            sbtc_deployer: other.clone(),
            ..deploy
        },
        other_deployer.clone(),
    ];
    for deploy in refused {
        let result = deploy.validate(&ctx).await;
        assert!(matches!(
            result,
            Err(Error::UnexpectedSettlementContractDeploy(_))
        ));
    }

    // The configured deployer is not enough if it is not our wallet.
    let result = other_deployer.validate(&context(Some(other))).await;
    assert!(matches!(
        result,
        Err(Error::UnexpectedSettlementContractDeploy(_))
    ));
}

/// Build a context in which the settlement contracts are active and start
/// at the setup's UTXO.
fn settlement_context(
    setup: &SettlementSetup,
) -> TestContext<
    PgStore,
    WrappedMock<MockBitcoinInteract>,
    WrappedMock<MockStacksInteract>,
    WrappedMock<MockEmilyInteract>,
> {
    let ctx = TestContext::builder()
        .with_storage(setup.db.clone())
        .with_mocked_clients()
        .modify_settings(|settings| {
            settings.signer.settlement = Some(settlement_config(2, None));
        })
        .build();
    let utxo = SettlementUtxo {
        outpoint: setup.utxo,
        height: 1_u64.into(),
        amount: UTXO_AMOUNT,
    };
    let expiry_height = 1_u64.into();
    ctx.state()
        .set_settlement_state(Some(SettlementState { utxo, expiry_height }));
    ctx
}

/// Generate a v2 deposit request and the output it is for.
fn generate_deposit(recipient: PrincipalData) -> (CreateDepositRequest, TxOut) {
    let signer_keys: [PublicKey; 3] = Faker.fake_with_rng(&mut get_rng());
    let public_keys = signer_keys.iter().map(Into::into).collect::<BTreeSet<_>>();
    let max_fee = 25_000;
    let inputs = DepositScriptInputsV2::new(public_keys, 2, recipient.clone(), max_fee).unwrap();
    let deposit_script = inputs.deposit_script();
    let reclaim_script = ReclaimScriptInputs::try_new(50, ScriptBuf::new())
        .unwrap()
        .reclaim_script();
    let output = TxOut {
        value: Amount::from_sat(500_000),
        script_pubkey: to_v2_script_pubkey(deposit_script.clone(), reclaim_script.clone()),
    };
    let request = CreateDepositRequest {
        outpoint: OutPoint::new(Txid::from_byte_array([9; 32]), 1),
        reclaim_script,
        deposit_script,
        recipient: Some(recipient),
        max_fee: Some(max_fee),
    };
    (request, output)
}

/// Where a signer can find the request for a swept deposit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestSource {
    /// In its database.
    Database,
    /// Only in Emily.
    Emily,
    /// Only in Emily, which names another recipient.
    EmilyOtherRecipient,
    /// Only in Emily, which returns another valid deposit's scripts.
    EmilyOtherScripts,
    /// Nowhere.
    Missing,
}

/// A signer that missed a deposit request before the sweep confirmed gets
/// it from Emily, but only takes a recipient that the deposit's output
/// commits to.
#[test_case(RequestSource::Database, true; "in the database")]
#[test_case(RequestSource::Emily, true; "in emily")]
#[test_case(RequestSource::EmilyOtherRecipient, false; "in emily with another recipient")]
#[test_case(RequestSource::EmilyOtherScripts, false; "in emily with other scripts")]
#[test_case(RequestSource::Missing, false; "missing")]
#[tokio::test]
async fn settle_verifies_deposit_recipients(source: RequestSource, settles: bool) {
    let signer_keys: [PublicKey; 3] = Faker.fake_with_rng(&mut get_rng());
    let setup = SettlementSetup::new(&signer_keys).await;
    let recipient = PrincipalData::from(StacksAddress::burn_address(false));
    let contract = format!("{}.vault", StacksAddress::burn_address(false));
    let other_recipient = PrincipalData::parse(&contract).unwrap();
    let (request, output) = generate_deposit(recipient.clone());
    let deposit = SettledDeposit {
        outpoint: request.outpoint,
        amount: output.value.to_sat(),
        recipient: recipient.clone(),
    };
    let sweep = settlement_sweep(setup.utxo, vec![deposit.clone()]);
    let op_return = sweep.output[1].script_pubkey.clone();
    setup
        .write_sweep_with_txid(sweep.compute_txid(), 3, setup.utxo, op_return)
        .await;

    let ctx = settlement_context(&setup);
    let sweeps = vec![sweep.clone()];
    ctx.with_bitcoin_client(|client| expect_sweeps(client, sweeps, &[output]))
        .await;
    let emily_request = match source {
        RequestSource::Database => {
            let stored = DepositRequest {
                txid: request.outpoint.txid.into(),
                output_index: request.outpoint.vout,
                recipient: recipient.into(),
                ..Faker.fake_with_rng(&mut get_rng())
            };
            setup.db.write_deposit_request(&stored).await.unwrap();
            None
        }
        RequestSource::Emily => Some(request),
        RequestSource::EmilyOtherRecipient => Some(CreateDepositRequest {
            recipient: Some(other_recipient),
            ..request
        }),
        RequestSource::EmilyOtherScripts => Some(CreateDepositRequest {
            outpoint: request.outpoint,
            ..generate_deposit(other_recipient).0
        }),
        RequestSource::Missing => None,
    };
    if source != RequestSource::Database {
        ctx.with_emily_client(|client| {
            client.expect_get_deposit().returning(move |_, _| {
                let request = emily_request.clone();
                Box::pin(async move { Ok(request) })
            });
        })
        .await;
    }

    let chain_tip = setup.chain[5].clone().into();
    let stored = ctx.state().settlement_state().unwrap().utxo;
    let unsettled = UnsettledSweep::first(&ctx, &chain_tip, &stored)
        .await
        .unwrap()
        .unwrap();
    let result = settle_call(&ctx, &unsettled).await;
    if settles {
        let call = result.unwrap().unwrap();
        assert_eq!(call.args.settlement().deposits(), [deposit]);
    } else if source == RequestSource::Missing {
        assert!(matches!(result, Err(Error::MissingDepositRequest(_))));
    } else {
        assert!(matches!(result, Err(Error::SbtcLib(_))), "{result:?}");
    }

    testing::storage::drop_db(setup.db).await;
}

/// The signers only sign the `settle` call that they would make.
#[tokio::test]
async fn settle_calls_with_changes_are_refused() {
    let signer_keys: [PublicKey; 3] = Faker.fake_with_rng(&mut get_rng());
    let setup = SettlementSetup::new(&signer_keys).await;
    let sweep = settlement_sweep(setup.utxo, Vec::new());
    let op_return = sweep.output[1].script_pubkey.clone();
    setup
        .write_sweep_with_txid(sweep.compute_txid(), 3, setup.utxo, op_return)
        .await;
    // This one is in the same block, but does not spend the signers' UTXO.
    let other_prevout = OutPoint::new(Txid::from_byte_array([8; 32]), 0);
    let other_sweep = settlement_sweep(other_prevout, Vec::new());

    let ctx = settlement_context(&setup);
    let sweeps = vec![sweep.clone(), other_sweep.clone()];
    ctx.with_bitcoin_client(|client| expect_sweeps(client, sweeps.clone(), &[]))
        .await;

    let block = block_with(sweeps);
    let settle = |sweep: &Transaction, height| {
        let txid = sweep.compute_txid();
        let merkle_block = MerkleBlock::from_block_with_predicate(&block, |id| *id == txid);
        let prevouts = [TxOut {
            value: Amount::from_sat(UTXO_AMOUNT),
            script_pubkey: ScriptBuf::new(),
        }];
        let args =
            SettleArgs::from_sweep(sweep, &prevouts, &Default::default(), &merkle_block, height);
        SettleCall {
            args: args.unwrap(),
            deployer: ctx.config().signer.settlement_deployer(),
        }
    };
    let req_ctx = setup.req_ctx(&signer_keys, &ctx.config().signer.deployer);
    let call = settle(&sweep, 3);
    call.validate(&ctx, &req_ctx).await.unwrap();

    let deployer = StacksAddress::burn_address(true);
    let refused = [
        settle(&sweep, 4),
        settle(&other_sweep, 3),
        SettleCall { deployer, ..call },
    ];
    for call in refused {
        let result = call.validate(&ctx, &req_ctx).await;
        assert!(matches!(result, Err(Error::UnexpectedSettleCall(_))));
    }

    testing::storage::drop_db(setup.db).await;
}

/// `settle` arguments cannot name a recipient that the sweep's `OP_RETURN`
/// does not commit to.
#[test]
fn settle_args_need_the_committed_recipient() {
    let deposit = SettledDeposit {
        outpoint: OutPoint::new(Txid::from_byte_array([9; 32]), 1),
        amount: 500_000,
        recipient: StacksAddress::burn_address(false).into(),
    };
    let other = SettledDeposit {
        recipient: StacksAddress::burn_address(true).into(),
        ..deposit.clone()
    };
    let prevout = OutPoint::new(Txid::from_byte_array([1; 32]), 0);
    let sweep = settlement_sweep(prevout, vec![deposit.clone()]);
    let txid = sweep.compute_txid();
    let block = block_with(vec![sweep.clone()]);
    let merkle_block = MerkleBlock::from_block_with_predicate(&block, |id| *id == txid);
    let proof = SettlementProof::from_merkle_block(&merkle_block, &txid).unwrap();
    for (deposit, is_valid) in [(deposit, true), (other, false)] {
        let settlement = SettlementData::new(vec![deposit], Vec::new()).unwrap();
        let args = SettleArgs::new(proof.clone(), 3, sweep.clone(), settlement);
        assert_eq!(args.is_ok(), is_valid);
    }
}
