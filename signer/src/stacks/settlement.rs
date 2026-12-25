//! Stacks transactions for the settlement contracts.
//!
//! The signers deploy the settlement contracts from their multisig wallet as
//! soon as they are configured. From the activation height their sweeps are
//! settlement sweeps. Once one confirms, a single `activate` call moves the
//! deposit, withdrawal and governance roles to the settlement contracts.
//! The original contracts cannot complete a request after that, so it also
//! waits until everything in earlier kinds of sweeps is completed through
//! them.
//!
//! The signers call `settle` for each confirmed settlement sweep, and
//! `reject` for expired withdrawal requests, from the same wallet, though
//! anyone can call both.
//!
//! See `contracts/SETTLEMENT.md` for the contracts' interface.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::sync::LazyLock;

use bitcoin::OutPoint;
use bitcoin::TxOut;
use bitcoin::Txid;
use bitcoin::hashes::Hash as _;
use blockstack_lib::chainstate::stacks::TransactionPayload;
use blockstack_lib::chainstate::stacks::TransactionPostConditionMode;
use blockstack_lib::chainstate::stacks::TransactionSmartContract;
use blockstack_lib::types::chainstate::StacksAddress;
use blockstack_lib::util_lib::strings::StacksString;
use clarity::vm::ClarityName;
use clarity::vm::ContractName;
use clarity::vm::Value as ClarityValue;
use clarity::vm::types::BuffData;
use clarity::vm::types::PrincipalData;
use clarity::vm::types::SequenceData;
use clarity::vm::types::TupleData;
use clarity::vm::types::TupleTypeSignature;
use clarity::vm::types::TypeSignature;
use sbtc::deposits::has_supported_contract_name;
use sbtc::settlement::SettleArgs;
use sbtc::settlement::txid_stacks_bytes;

use crate::bitcoin::BitcoinInteract as _;
use crate::context::Context;
use crate::emily_client::EmilyInteract as _;
use crate::error::Error;
use crate::stacks::api::StacksInteract as _;
use crate::stacks::contracts::AsContractCall;
use crate::stacks::contracts::AsTxPayload;
use crate::stacks::contracts::ReqContext;
use crate::stacks::contracts::SmartContract;
use crate::stacks::contracts::StacksTxPostConditions;
use crate::stacks::wallet::SignerWallet;
use crate::storage::DbRead as _;
use crate::storage::model::BitcoinBlockHash;
use crate::storage::model::BitcoinBlockHeight;
use crate::storage::model::BitcoinBlockRef;
use crate::storage::model::BitcoinTxRef;
use crate::storage::model::ToLittleEndianOrder as _;

// The field names of the signers' UTXO tuple. `ClarityName::from` panics if
// its input is not a valid Clarity name. These are constants and
// `settlement_utxo_round_trips_through_clarity` evaluates them all, so they
// cannot panic in production.
static TXID: LazyLock<ClarityName> = LazyLock::new(|| ClarityName::from("txid"));
static VOUT: LazyLock<ClarityName> = LazyLock::new(|| ClarityName::from("vout"));
static HEIGHT: LazyLock<ClarityName> = LazyLock::new(|| ClarityName::from("height"));
static AMOUNT: LazyLock<ClarityName> = LazyLock::new(|| ClarityName::from("amount"));

/// The type of the signers' UTXO in `sbtc-settlement`.
///
/// `TupleTypeSignature::try_from` only fails if the map is empty, the type
/// is nested more than 32 levels deep, or its values could exceed 1 MiB.
/// This type is far below those limits, and the same test evaluates it.
static SIGNERS_UTXO_TYPE: LazyLock<TupleTypeSignature> = LazyLock::new(|| {
    TupleTypeSignature::try_from(BTreeMap::from([
        (TXID.clone(), TypeSignature::BUFFER_32),
        (VOUT.clone(), TypeSignature::UIntType),
        (HEIGHT.clone(), TypeSignature::UIntType),
        (AMOUNT.clone(), TypeSignature::UIntType),
    ]))
    .unwrap()
});

/// The settlement contracts in the order they are deployed. Each only
/// refers to the ones before it and to the original sBTC contracts.
pub const SETTLEMENT_CONTRACTS: [SmartContract; 4] = [
    SmartContract::SbtcBitcoin,
    SmartContract::SbtcSettlementDeposit,
    SmartContract::SbtcSettlementWithdrawal,
    SmartContract::SbtcSettlement,
];

/// The original sBTC contracts that the settlement contracts call.
const SBTC_CONTRACT_REFERENCES: [&str; 3] =
    ["sbtc-registry", "sbtc-token", "sbtc-bootstrap-signers"];

/// Return the source of a settlement contract for deploying from
/// `deployer`.
///
/// The settlement contracts refer to the original sBTC contracts with
/// relative names, which resolve to the deploying address. The signers'
/// multisig address changes with key rotations, so the settlement
/// contracts are usually deployed from another address than the original
/// contracts, and those references must name `sbtc_deployer`.
pub fn settlement_contract_body(
    contract: SmartContract,
    sbtc_deployer: &StacksAddress,
    deployer: &StacksAddress,
) -> String {
    let body = contract.contract_body();
    if sbtc_deployer == deployer {
        return body.to_string();
    }
    let mut out = String::with_capacity(body.len() + 256);
    let mut rest = body;
    while let Some(index) = rest.find('.') {
        let (before, after) = rest.split_at(index);
        out.push_str(before);
        let name = after[1..]
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .next()
            .unwrap_or_default();
        let preceded_by_word = before
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '\'' || c == '-' || c == '_');
        if SBTC_CONTRACT_REFERENCES.contains(&name) && !preceded_by_word {
            out.push_str(&format!("'{sbtc_deployer}.{name}"));
            rest = &after[1 + name.len()..];
        } else {
            out.push('.');
            rest = &after[1..];
        }
    }
    out.push_str(rest);
    out
}

/// A deployment of a settlement contract from the signers' wallet.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct SettlementContractDeploy {
    /// The contract to deploy.
    pub contract: SmartContract,
    /// The address that deployed the original sBTC contracts.
    pub sbtc_deployer: StacksAddress,
    /// The address deploying this contract, the signers' wallet.
    pub deployer: StacksAddress,
}

impl AsTxPayload for SettlementContractDeploy {
    fn tx_payload(&self) -> TransactionPayload {
        let body = settlement_contract_body(self.contract, &self.sbtc_deployer, &self.deployer);
        // The contract names and sources are constant, apart from the
        // printable addresses we substitute, and our tests deploy them.
        let name = ContractName::from(self.contract.contract_name());
        let code_body =
            StacksString::from_str(&body).expect("BUG! the clarity contract source is invalid");
        let contract = TransactionSmartContract { name, code_body };
        TransactionPayload::SmartContract(contract, None)
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        StacksTxPostConditions {
            post_condition_mode: TransactionPostConditionMode::Allow,
            post_conditions: Vec::new(),
        }
    }
}

impl SettlementContractDeploy {
    /// Check that this signer would deploy this contract now, from the
    /// signers' current wallet. This can be before the activation height.
    pub async fn validate<C>(&self, ctx: &C) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        let config = &ctx.config().signer;
        if config.settlement.is_none() {
            return Err(Error::SettlementNotConfigured);
        }
        if !SETTLEMENT_CONTRACTS.contains(&self.contract)
            || self.sbtc_deployer != config.deployer
            || self.deployer != config.settlement_deployer()
            || &self.deployer != SignerWallet::load(ctx).await?.address()
        {
            return Err(Error::UnexpectedSettlementContractDeploy(Box::new(
                self.clone(),
            )));
        }
        let stacks = ctx.get_stacks_client();
        if self.contract.is_deployed(&stacks, &self.deployer).await? {
            return Err(Error::ContractAlreadyDeployed(
                self.contract.contract_name(),
            ));
        }
        Ok(())
    }
}

/// The signers' UTXO as `sbtc-settlement` stores it.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub struct SettlementUtxo {
    /// The outpoint the next sweep spends.
    pub outpoint: OutPoint,
    /// The height of the burn block that confirmed it.
    pub height: BitcoinBlockHeight,
    /// Its amount in sats, from which `settle` computes the next sweep's
    /// fee.
    pub amount: u64,
}

impl SettlementUtxo {
    /// The Clarity value that `activate` takes and
    /// `get-signers-utxo` returns. The txid is in the displayed order.
    pub fn as_clarity_value(&self) -> ClarityValue {
        let txid = txid_stacks_bytes(&self.outpoint.txid);
        ClarityValue::Tuple(TupleData {
            type_signature: SIGNERS_UTXO_TYPE.clone(),
            data_map: BTreeMap::from([
                (TXID.clone(), buff(txid.to_vec())),
                (VOUT.clone(), ClarityValue::UInt(self.outpoint.vout.into())),
                (HEIGHT.clone(), ClarityValue::UInt((*self.height).into())),
                (AMOUNT.clone(), ClarityValue::UInt(self.amount.into())),
            ]),
        })
    }

    /// Parse the value of `get-signers-utxo`.
    pub fn from_clarity_value(value: ClarityValue) -> Result<Option<Self>, Error> {
        let original = value.clone();
        let invalid = || Error::InvalidSettlementUtxoResponse(Box::new(original.clone()));
        let Some(inner) = value.expect_optional().map_err(|_| invalid())? else {
            return Ok(None);
        };
        let mut tuple = inner.expect_tuple().map_err(|_| invalid())?;
        let txid = tuple
            .data_map
            .remove("txid")
            .ok_or_else(invalid)?
            .expect_buff(32)
            .map_err(|_| invalid())?;
        let vout = tuple
            .data_map
            .remove("vout")
            .ok_or_else(invalid)?
            .expect_u128()
            .map_err(|_| invalid())?;
        let height = tuple
            .data_map
            .remove("height")
            .ok_or_else(invalid)?
            .expect_u128()
            .map_err(|_| invalid())?;
        let amount = tuple
            .data_map
            .remove("amount")
            .ok_or_else(invalid)?
            .expect_u128()
            .map_err(|_| invalid())?;

        let mut txid: [u8; 32] = txid.try_into().map_err(|_| invalid())?;
        txid.reverse();
        Ok(Some(Self {
            outpoint: OutPoint {
                txid: Txid::from_byte_array(txid),
                vout: vout.try_into().map_err(|_| invalid())?,
            },
            height: u64::try_from(height).map_err(|_| invalid())?.into(),
            amount: u64::try_from(amount).map_err(|_| invalid())?,
        }))
    }
}

/// The `activate` call of `sbtc-settlement`, made by the signers' multisig
/// wallet.
///
/// It starts `sbtc-settlement` at the signers' UTXO that the first
/// settlement sweep spends, and moves the deposit, withdrawal and governance
/// roles to the settlement contracts, all in one call.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct ActivateSettlement {
    /// The signers' UTXO that the first settlement sweep spends.
    pub utxo: SettlementUtxo,
    /// The height of the block that confirmed the first settlement sweep.
    pub sweep_block_height: BitcoinBlockHeight,
    /// The hash of the block that confirmed the first settlement sweep.
    ///
    /// A reorg can put this call back in the mempool and confirm another
    /// sweep of the UTXO, one of an earlier kind. If this call then
    /// succeeded, no contract could complete that sweep's requests. The
    /// reorg changes this hash, which makes this call fail. The same holds
    /// for a reorg of any sweep before this one.
    pub sweep_block_hash: BitcoinBlockHash,
    /// The address that deployed `sbtc-settlement`.
    pub deployer: StacksAddress,
}

impl AsTxPayload for ActivateSettlement {
    fn tx_payload(&self) -> TransactionPayload {
        TransactionPayload::ContractCall(self.as_contract_call())
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        AsContractCall::post_conditions(self)
    }
}

impl AsContractCall for ActivateSettlement {
    const CONTRACT_NAME: &'static str = "sbtc-settlement";
    const FUNCTION_NAME: &'static str = "activate";

    fn deployer_address(&self) -> &StacksAddress {
        &self.deployer
    }

    fn as_contract_args(&self) -> Vec<ClarityValue> {
        vec![
            self.utxo.as_clarity_value(),
            ClarityValue::UInt((*self.sweep_block_height).into()),
            buff(self.sweep_block_hash.to_le_bytes().to_vec()),
        ]
    }

    /// Activate only when every later sweep is a settlement sweep, and
    /// nothing swept earlier still needs the original contracts:
    ///
    /// 1. The activation height has passed, the settlement contracts are
    ///    deployed and `sbtc-settlement` is not active yet.
    /// 2. A settlement sweep has confirmed. The UTXO is the one that the
    ///    first one spent, and the block is the one that confirmed that
    ///    sweep. See [`activate_call`].
    /// 3. The original contracts have completed every request in earlier
    ///    kinds of sweeps, since they cannot after this call.
    async fn validate<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        let config = &ctx.config().signer;
        if !config.is_settlement_activated(req_ctx.chain_tip.block_height) {
            return Err(Error::SettlementNotActivated);
        }
        if !ctx.state().settlement_contracts_deployed() {
            return Err(Error::SettlementNotDeployed);
        }
        if self.deployer != config.settlement_deployer() {
            return Err(Error::UnexpectedSettlementDeployer(self.deployer.clone()));
        }
        let stacks = ctx.get_stacks_client();
        if stacks
            .get_settlement_signers_utxo(&self.deployer)
            .await?
            .is_some()
        {
            return Err(Error::SettlementAlreadyInitialized);
        }

        let expected = activate_call(ctx, &req_ctx.chain_tip).await?;
        if expected.as_ref() != Some(self) {
            return Err(Error::UnexpectedActivation {
                proposed: Box::new(self.clone()),
                expected: expected.map(Box::new),
            });
        }

        check_swept_requests_completed(ctx, req_ctx).await
    }
}

/// Return an error unless the original contracts have completed every
/// request in a sweep that is not a settlement sweep.
///
/// Our database only has the completions in Stacks blocks up to the last
/// Bitcoin block, so this asks the contract about the rest. That way, the
/// signers can activate `sbtc-settlement` in the tenure that completes the
/// last requests.
pub async fn check_swept_requests_completed<C>(ctx: &C, req_ctx: &ReqContext) -> Result<(), Error>
where
    C: Context + Send + Sync,
{
    let db = ctx.get_storage();
    let stacks = ctx.get_stacks_client();
    let sbtc_deployer = &ctx.config().signer.deployer;
    let chain_tip = &req_ctx.chain_tip.block_hash;
    let stacks_tip = &req_ctx.stacks_chain_tip;
    let window = req_ctx.context_window;

    let mut deposits = 0;
    for request in db
        .get_swept_deposit_requests(chain_tip, stacks_tip, window)
        .await?
    {
        // No contract can mint to these recipients, so waiting for them
        // would only hold up activation.
        if !has_supported_contract_name(&request.recipient) {
            continue;
        }
        let outpoint = request.deposit_outpoint();
        if !stacks
            .is_deposit_completed(sbtc_deployer, &outpoint)
            .await?
        {
            deposits += 1;
        }
    }
    let mut withdrawals = 0;
    for request in db
        .get_swept_withdrawal_requests(chain_tip, stacks_tip, window)
        .await?
    {
        if !stacks
            .is_withdrawal_completed(sbtc_deployer, request.request_id)
            .await?
        {
            withdrawals += 1;
        }
    }
    if deposits > 0 || withdrawals > 0 {
        return Err(Error::SweptRequestsNotCompleted { deposits, withdrawals });
    }
    Ok(())
}

/// Build the `activate` call, which starts `sbtc-settlement` at the signers'
/// UTXO that the first settlement sweep spent, or return `None` if no
/// settlement sweep has confirmed.
///
/// Before then a sweep of an earlier kind can still spend the signers' UTXO,
/// and the original contracts could not complete its requests after
/// `activate`. A sweep that was signed can confirm for as long as its inputs
/// are unspent, even after it is replaced in our mempool, and we do not
/// know of every sweep that was signed. A confirmed settlement sweep spends
/// the UTXO that such a sweep needs.
pub async fn activate_call<C>(
    ctx: &C,
    chain_tip: &BitcoinBlockRef,
) -> Result<Option<ActivateSettlement>, Error>
where
    C: Context + Send + Sync,
{
    let config = &ctx.config().signer;
    let activation_height = config
        .settlement
        .as_ref()
        .ok_or(Error::SettlementNotConfigured)?
        .activation_height;
    let first_sweep = ctx
        .get_storage()
        .get_first_settlement_sweep(&chain_tip.block_hash, activation_height)
        .await?;

    Ok(first_sweep.map(|sweep| ActivateSettlement {
        utxo: SettlementUtxo {
            outpoint: OutPoint::new(sweep.prevout_txid.into(), sweep.prevout_output_index),
            height: sweep.prevout_block_height,
            amount: sweep.amount,
        },
        sweep_block_height: sweep.sweep_block_height,
        sweep_block_hash: sweep.sweep_block_hash,
        deployer: config.settlement_deployer(),
    }))
}

/// The `settle` call of `sbtc-settlement` for a confirmed sweep.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct SettleCall {
    /// The arguments of the call.
    pub args: SettleArgs,
    /// The address that deployed `sbtc-settlement`.
    pub deployer: StacksAddress,
}

impl AsTxPayload for SettleCall {
    fn tx_payload(&self) -> TransactionPayload {
        TransactionPayload::ContractCall(self.as_contract_call())
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        AsContractCall::post_conditions(self)
    }
}

impl AsContractCall for SettleCall {
    const CONTRACT_NAME: &'static str = "sbtc-settlement";
    const FUNCTION_NAME: &'static str = "settle";
    fn deployer_address(&self) -> &StacksAddress {
        &self.deployer
    }
    fn as_contract_args(&self) -> Vec<ClarityValue> {
        self.args.to_clarity_values()
    }
    /// Settle only a sweep that we would settle: one confirmed on the
    /// canonical chain, with settlement data that matches its OP_RETURN
    /// commitment. It must spend the signers' UTXO stored in
    /// `sbtc-settlement`, or follow such a sweep, since the coordinator
    /// proposes the calls for all of them in one tenure.
    async fn validate<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        let config = &ctx.config().signer;
        if !config.is_settlement_activated(req_ctx.chain_tip.block_height) {
            return Err(Error::SettlementNotActivated);
        }
        let state = ctx
            .state()
            .settlement_state()
            .ok_or(Error::SettlementNotInitialized)?;
        let txid = self.args.txid();
        let chain_tip = &req_ctx.chain_tip;
        let mut unsettled = UnsettledSweep::first(ctx, chain_tip, &state.utxo).await?;
        while let Some(sweep) = unsettled {
            if Txid::from(sweep.tx_ref.txid) == txid {
                if settle_call(ctx, &sweep).await?.as_ref() == Some(self) {
                    return Ok(());
                }
                break;
            }
            unsettled = sweep.next(ctx, chain_tip).await?;
        }
        Err(Error::UnexpectedSettleCall(txid))
    }
}

/// The `reject` call of `sbtc-settlement` for an expired withdrawal
/// request.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct RejectExpiredWithdrawal {
    /// The withdrawal request's ID.
    pub request_id: u64,
    /// The address that deployed `sbtc-settlement`.
    pub deployer: StacksAddress,
}

impl AsTxPayload for RejectExpiredWithdrawal {
    fn tx_payload(&self) -> TransactionPayload {
        TransactionPayload::ContractCall(self.as_contract_call())
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        AsContractCall::post_conditions(self)
    }
}

impl AsContractCall for RejectExpiredWithdrawal {
    const CONTRACT_NAME: &'static str = "sbtc-settlement";
    const FUNCTION_NAME: &'static str = "reject";
    fn deployer_address(&self) -> &StacksAddress {
        &self.deployer
    }
    fn as_contract_args(&self) -> Vec<ClarityValue> {
        vec![ClarityValue::UInt(self.request_id.into())]
    }
    /// Reject only a pending request whose deadline is before the expiry
    /// height of `sbtc-settlement`. The contract checks the
    /// deadline too, so this only keeps us from paying for a call that
    /// fails.
    async fn validate<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        let config = &ctx.config().signer;
        if !config.is_settlement_activated(req_ctx.chain_tip.block_height) {
            return Err(Error::SettlementNotActivated);
        }
        if self.deployer != config.settlement_deployer() {
            return Err(Error::UnexpectedSettlementDeployer(self.deployer.clone()));
        }
        let state = ctx
            .state()
            .settlement_state()
            .ok_or(Error::SettlementNotInitialized)?;
        let expired = ctx
            .get_storage()
            .get_pending_rejected_withdrawal_requests(
                &req_ctx.chain_tip,
                &req_ctx.stacks_chain_tip,
                req_ctx.context_window,
            )
            .await?;
        let due = expired.iter().any(|request| {
            request.request_id == self.request_id
                && reject_is_due(request.bitcoin_block_height, state.expiry_height)
        });
        if !due {
            return Err(Error::SettlementRejectNotDue(self.request_id));
        }
        Ok(())
    }
}

/// A confirmed sweep that `sbtc-settlement` has not settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsettledSweep {
    /// The sweep and the block that confirmed it.
    pub tx_ref: BitcoinTxRef,
    /// The height of that block.
    pub height: BitcoinBlockHeight,
    /// The signers' UTXO that the sweep spends.
    pub signers_input: OutPoint,
}

impl UnsettledSweep {
    /// Find the canonical sweep spending the signers' UTXO stored in
    /// `sbtc-settlement`, which is the first one to settle.
    pub async fn first<C>(
        ctx: &C,
        chain_tip: &BitcoinBlockRef,
        stored: &SettlementUtxo,
    ) -> Result<Option<Self>, Error>
    where
        C: Context,
    {
        Self::spending(ctx, chain_tip, stored.outpoint, stored.height).await
    }

    /// Find the canonical sweep spending the signers' UTXO that this one
    /// created, which settles after this one.
    pub async fn next<C>(&self, ctx: &C, chain_tip: &BitcoinBlockRef) -> Result<Option<Self>, Error>
    where
        C: Context,
    {
        let outpoint = OutPoint::new(self.tx_ref.txid.into(), 0);
        Self::spending(ctx, chain_tip, outpoint, self.height).await
    }

    /// Find the canonical sweep spending a signers' UTXO that confirmed at
    /// `height`.
    async fn spending<C>(
        ctx: &C,
        chain_tip: &BitcoinBlockRef,
        signers_input: OutPoint,
        height: BitcoinBlockHeight,
    ) -> Result<Option<Self>, Error>
    where
        C: Context,
    {
        let db = ctx.get_storage();
        let Some(tx_ref) = db
            .get_canonical_sweep_spending(&chain_tip.block_hash, height, &signers_input)
            .await?
        else {
            return Ok(None);
        };
        let Some(block) = db.get_bitcoin_block(&tx_ref.block_hash).await? else {
            return Ok(None);
        };
        Ok(Some(Self {
            tx_ref,
            height: block.block_height,
            signers_input,
        }))
    }
}

/// Build the `settle` call for a confirmed sweep.
///
/// Everything but the deposit recipients comes from Bitcoin Core. See
/// [`find_swept_deposit`] for those. The sweep's `OP_RETURN` commitment
/// checks all of it.
pub async fn settle_call<C>(ctx: &C, sweep: &UnsettledSweep) -> Result<Option<SettleCall>, Error>
where
    C: Context + Send + Sync,
{
    let bitcoin = ctx.get_bitcoin_client();
    let deployer = ctx.config().signer.settlement_deployer();
    let block_hash = &sweep.tx_ref.block_hash;
    let txid = Txid::from(sweep.tx_ref.txid);
    let Some(tx_info) = bitcoin.get_tx_info(&txid, block_hash).await? else {
        return Ok(None);
    };
    let signers_input = tx_info.tx.input.first().map(|input| input.previous_output);
    if tx_info.tx.compute_txid() != txid || signers_input != Some(sweep.signers_input) {
        return Err(Error::SbtcTxMalformed);
    }
    let prevouts = tx_info
        .vin
        .iter()
        .map(|vin| {
            let prevout = vin.prevout.as_ref()?;
            Some(TxOut {
                value: prevout.value,
                script_pubkey: prevout.script_pubkey.script.clone(),
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or(Error::SbtcTxMalformed)?;

    let mut recipients = HashMap::new();
    for (input, prevout) in tx_info.tx.input.iter().zip(&prevouts).skip(1) {
        let outpoint = input.previous_output;
        let deposit = find_swept_deposit(ctx, outpoint, prevout)
            .await?
            .ok_or(Error::MissingDepositRequest(outpoint))?;
        recipients.insert(outpoint, deposit.recipient);
    }

    let Some(merkle_block) = bitcoin.get_tx_out_proof(&txid, block_hash).await? else {
        return Ok(None);
    };
    let height = *sweep.height;
    let args = SettleArgs::from_sweep(&tx_info.tx, &prevouts, &recipients, &merkle_block, height)?;
    Ok(Some(SettleCall { args, deployer }))
}

/// What the signers need from a swept deposit's request to mint it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweptDeposit {
    /// The principal to mint to.
    pub recipient: PrincipalData,
    /// The deposit's amount, in sats.
    pub amount: u64,
    /// The most that the deposit pays of the sweep's fee, in sats.
    pub max_fee: u64,
}

/// Find the request of a swept deposit, whose output is `tx_out`. Returns
/// `None` if neither we nor Emily have it.
///
/// We only store deposit requests while their outputs are unspent, so we
/// lack the ones we missed before the sweep confirmed. If too many signers
/// lack one then its mint never gets enough signatures. For those we ask
/// Emily for the request, and check it against the output that Bitcoin Core
/// returned. The output commits to the deposit script, and the script to the
/// recipient and the max fee, so this trusts neither Emily nor the
/// coordinator.
pub async fn find_swept_deposit<C>(
    ctx: &C,
    outpoint: OutPoint,
    tx_out: &TxOut,
) -> Result<Option<SweptDeposit>, Error>
where
    C: Context + Send + Sync,
{
    let txid = outpoint.txid.into();
    let stored = ctx
        .get_storage()
        .get_deposit_request(&txid, outpoint.vout)
        .await?;
    if let Some(request) = stored {
        return Ok(Some(SweptDeposit {
            recipient: request.recipient.into(),
            amount: request.amount,
            max_fee: request.max_fee,
        }));
    }

    let request = ctx
        .get_emily_client()
        .get_deposit(&txid, outpoint.vout)
        .await?;
    let Some(request) = request else {
        return Ok(None);
    };
    let is_mainnet = ctx.config().signer.network.is_mainnet();
    let info = request.validate_tx_out(tx_out, is_mainnet)?;
    Ok(Some(SweptDeposit {
        recipient: info.recipient,
        amount: info.amount,
        max_fee: info.max_fee,
    }))
}

/// The state of `sbtc-settlement` that the signers act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettlementState {
    /// The signers' UTXO that the next sweep spends.
    pub utxo: SettlementUtxo,
    /// The contract's expiry height, the locktime of the last sweep that it
    /// settled. It rejects withdrawal requests whose deadline is before it.
    pub expiry_height: BitcoinBlockHeight,
}

/// The first withdrawal request made through `sbtc-settlement-withdrawal`
/// after the signers first set its blocklist. The blocklist screened it
/// and every later request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstScreenedRequest {
    /// The ID of the request.
    pub request_id: u64,
    /// The Bitcoin height the request was made at.
    pub bitcoin_height: BitcoinBlockHeight,
}

/// Read the state of `sbtc-settlement` into the signer state: whether the
/// settlement contracts are deployed, and once they are, the contract's
/// state, which is `None` until `activate`.
pub async fn refresh_settlement_state<C>(ctx: &C) -> Result<(), Error>
where
    C: Context + Send + Sync,
{
    if !are_settlement_contracts_deployed(ctx).await? {
        return Ok(());
    }
    let deployer = ctx.config().signer.settlement_deployer();
    let stacks = ctx.get_stacks_client();
    let state = match stacks.get_settlement_signers_utxo(&deployer).await? {
        None => None,
        Some(utxo) => {
            let expiry_height = stacks.get_settlement_expiry_height(&deployer).await?;
            Some(SettlementState { utxo, expiry_height })
        }
    };
    ctx.state().set_settlement_state(state);

    // The first screened request only changes if the Stacks blocks that
    // made it, or the blocklist update before it, are reorged. So we
    // keep it once its Bitcoin height is final.
    if ctx.state().first_screened_request_id().is_none() {
        let first = stacks.get_first_screened_request(&deployer).await?;
        let finality_height = ctx.state().withdrawal_finality_height();
        if let (Some(first), Some(finality_height)) = (first, finality_height)
            && first.bitcoin_height < finality_height
        {
            ctx.state().set_first_screened_request_id(first.request_id);
        }
    }
    Ok(())
}

/// Return whether the settlement contracts are configured and deployed,
/// remembering when they are.
async fn are_settlement_contracts_deployed<C>(ctx: &C) -> Result<bool, Error>
where
    C: Context,
{
    let config = &ctx.config().signer;
    if config.settlement.is_none() {
        return Ok(false);
    }
    if ctx.state().settlement_contracts_deployed() {
        return Ok(true);
    }
    let stacks = ctx.get_stacks_client();
    let deployer = config.settlement_deployer();
    for contract in SETTLEMENT_CONTRACTS {
        if !contract.is_deployed(&stacks, &deployer).await? {
            return Ok(false);
        }
    }
    ctx.state().set_settlement_contracts_deployed();
    Ok(true)
}

/// Return whether a sweep proposed on top of a chain tip at `height` is a
/// settlement sweep: the activation height has passed and the settlement
/// contracts are deployed.
///
/// `sbtc-settlement` need not be active yet. The signers activate it once
/// the first settlement sweep confirms, and settle the sweep after that.
pub fn makes_settlement_sweeps<C>(ctx: &C, height: BitcoinBlockHeight) -> bool
where
    C: Context,
{
    let state = ctx.state();
    state.settlement_active()
        || (state.settlement_contracts_deployed()
            && ctx.config().signer.is_settlement_activated(height))
}

/// Build a Clarity buffer.
fn buff(data: Vec<u8>) -> ClarityValue {
    ClarityValue::Sequence(SequenceData::Buffer(BuffData { data }))
}

/// Return whether `sbtc-settlement` would reject a request made at
/// `request_height`: its deadline is before `expiry_height`, the expiry
/// height of the contract. The deadline is the last height at which signers
/// sign a sweep that pays the request.
pub fn reject_is_due(
    request_height: BitcoinBlockHeight,
    expiry_height: BitcoinBlockHeight,
) -> bool {
    *expiry_height > (*request_height).saturating_add(crate::WITHDRAWAL_BLOCKS_EXPIRY)
}

#[cfg(test)]
mod tests {
    use super::*;

    use test_case::test_case;

    use crate::config::SettlementConfig;
    use crate::testing::context::BuildContext as _;
    use crate::testing::context::ConfigureMockedClients as _;
    use crate::testing::context::ConfigureSettings as _;
    use crate::testing::context::ConfigureStorage as _;
    use crate::testing::context::TestContext;

    fn address(literal: &str) -> StacksAddress {
        StacksAddress::from(PrincipalData::parse_standard_principal(literal).unwrap())
    }

    /// References to the original contracts name their deployer when the
    /// settlement contracts come from another address, and nothing else
    /// changes.
    #[test]
    fn settlement_contract_bodies_qualify_original_contracts() {
        let sbtc = address("SN3R84XZYA63QS28932XQF3G1J8R9PC3W76P9CSQS");
        let signers = address("SN2V7WTJ7BHR03MPHZ1C9A9ZR6NZGR4WM8HT4V67Y");
        for contract in SETTLEMENT_CONTRACTS {
            let same = settlement_contract_body(contract, &sbtc, &sbtc);
            assert_eq!(same, contract.contract_body());

            let body = settlement_contract_body(contract, &sbtc, &signers);
            for name in SBTC_CONTRACT_REFERENCES {
                let relative = format!(" .{name} ");
                assert!(!body.contains(&relative), "{contract}: {relative}");
            }
            let original = contract.contract_body();
            let expected_count = SBTC_CONTRACT_REFERENCES
                .iter()
                .map(|name| original.matches(&format!(".{name} ")).count())
                .sum::<usize>();
            assert_eq!(body.matches(&format!("'{sbtc}.")).count(), expected_count);
            assert_eq!(
                body.matches(".sbtc-bitcoin").count(),
                original.matches(".sbtc-bitcoin").count()
            );
        }
    }

    #[test]
    fn settlement_utxo_round_trips_through_clarity() {
        let utxo = SettlementUtxo {
            outpoint: OutPoint {
                txid: Txid::from_byte_array([7; 32]),
                vout: 3,
            },
            height: 123_u64.into(),
            amount: 456_789,
        };
        let value = utxo.as_clarity_value();
        // Deserializing with an expected type fails if a field does not
        // match it.
        let expected = TypeSignature::from(SIGNERS_UTXO_TYPE.clone());
        let bytes = value.serialize_to_vec().unwrap();
        let parsed = ClarityValue::try_deserialize_bytes(&bytes, &expected, false).unwrap();
        assert_eq!(parsed, value);

        let value = ClarityValue::some(value).unwrap();
        assert_eq!(
            SettlementUtxo::from_clarity_value(value).unwrap(),
            Some(utxo)
        );
        assert_eq!(
            SettlementUtxo::from_clarity_value(ClarityValue::none()).unwrap(),
            None
        );
    }

    /// Sweeps are settlement sweeps from the activation height if the
    /// settlement contracts are deployed, and always once
    /// `sbtc-settlement` is active.
    #[test_case(false, false, 100, false; "not deployed at the activation height")]
    #[test_case(true, false, 99, false; "deployed before the activation height")]
    #[test_case(true, false, 100, true; "deployed at the activation height")]
    #[test_case(true, true, 100, true; "active")]
    fn settlement_sweeps_start_at_the_activation_height(
        is_deployed: bool,
        is_active: bool,
        height: u64,
        expected: bool,
    ) {
        let ctx = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.settlement = Some(SettlementConfig {
                    activation_height: 100_u64.into(),
                    deployer: None,
                });
            })
            .build();
        if is_deployed {
            ctx.state().set_settlement_contracts_deployed();
        }
        if is_active {
            let utxo = SettlementUtxo {
                outpoint: OutPoint::null(),
                height: 99_u64.into(),
                amount: 1,
            };
            let expiry_height = 99_u64.into();
            let state = SettlementState { utxo, expiry_height };
            ctx.state().set_settlement_state(Some(state));
        }
        assert_eq!(makes_settlement_sweeps(&ctx, height.into()), expected);
    }

    /// The first screened request is kept only once its Bitcoin height is
    /// below the withdrawal finality height, and then it stays.
    #[tokio::test]
    async fn first_screened_request_is_kept_once_final() {
        let ctx = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.settlement = Some(SettlementConfig {
                    activation_height: 100_u64.into(),
                    deployer: None,
                });
            })
            .build();
        let first = FirstScreenedRequest {
            request_id: 7,
            bitcoin_height: 105_u64.into(),
        };
        ctx.with_stacks_client(|client| {
            client
                .expect_get_settlement_signers_utxo()
                .returning(|_| Box::pin(async { Ok(None) }));
            client
                .expect_get_first_screened_request()
                .times(3)
                .returning(move |_| Box::pin(async move { Ok(Some(first)) }));
        })
        .await;

        let state = ctx.state();
        state.set_settlement_contracts_deployed();
        refresh_settlement_state(&ctx).await.unwrap();
        assert_eq!(state.first_screened_request_id(), None);

        state.set_withdrawal_finality_height(Some(105_u64.into()));
        refresh_settlement_state(&ctx).await.unwrap();
        assert_eq!(state.first_screened_request_id(), None);

        state.set_withdrawal_finality_height(Some(106_u64.into()));
        refresh_settlement_state(&ctx).await.unwrap();
        assert_eq!(state.first_screened_request_id(), Some(7));
        assert!(!state.is_screened_withdrawal(6));
        assert!(state.is_screened_withdrawal(7));

        // Once kept, the contract is not read again.
        refresh_settlement_state(&ctx).await.unwrap();
        assert_eq!(state.first_screened_request_id(), Some(7));
    }
}
