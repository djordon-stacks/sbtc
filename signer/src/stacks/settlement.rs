//! Stacks transactions for the settlement contracts.
//!
//! The signers deploy the settlement contracts and hand the deposit,
//! withdrawal, and governance roles over to them through their multisig
//! wallet. Governance moves last, after the role contracts are ready. The
//! signers call `settle` for each
//! confirmed sweep, and `reject` for expired withdrawal requests, from the
//! same wallet, though anyone can call both.
//!
//! See `contracts/SETTLEMENT.md` for the contracts' interface.

use std::collections::HashSet;

use bitcoin::OutPoint;
use bitcoin::hashes::Hash as _;
use bitcoin::hashes::sha256d;
use blockstack_lib::chainstate::stacks::TransactionPayload;
use blockstack_lib::chainstate::stacks::TransactionPostConditionMode;
use blockstack_lib::chainstate::stacks::TransactionSmartContract;
use blockstack_lib::types::chainstate::StacksAddress;
use blockstack_lib::util_lib::strings::StacksString;
use clarity::codec::StacksMessageCodec as _;
use clarity::vm::ClarityName;
use clarity::vm::ContractName;
use clarity::vm::Value as ClarityValue;
use clarity::vm::types::BuffData;
use clarity::vm::types::PrincipalData;
use clarity::vm::types::QualifiedContractIdentifier;
use clarity::vm::types::SequenceData;
use clarity::vm::types::StandardPrincipalData;
use clarity::vm::types::TupleData;
use sbtc::settlement::MAX_MERKLE_BRANCH_LENGTH;
use sbtc::settlement::ProtocolRole;
use sbtc::settlement::SettledDeposit;
use sbtc::settlement::SettlementData;
use sbtc::settlement::SettlementProof;
use sbtc::settlement::parse_op_return;

use crate::bitcoin::BitcoinInteract as _;
use crate::bitcoin::utxo::TxDeconstructor as _;
use crate::context::Context;
use crate::error::Error;
use crate::stacks::api::StacksInteract as _;
use crate::stacks::contracts::AsContractCall;
use crate::stacks::contracts::AsTxPayload;
use crate::stacks::contracts::ReqContext;
use crate::stacks::contracts::SmartContract;
use crate::stacks::contracts::StacksTxPostConditions;
use crate::storage::DbRead as _;
use crate::storage::model::BitcoinBlockHeight;
use crate::storage::model::BitcoinBlockRef;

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
    /// Check that this signer would deploy this contract now.
    pub async fn validate<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        let config = &ctx.config().signer;
        if !config.is_signer_key_rotation_active(req_ctx.chain_tip.block_height) {
            return Err(Error::SignerKeyRotationInactive);
        }
        if !SETTLEMENT_CONTRACTS.contains(&self.contract)
            || self.sbtc_deployer != config.deployer
            || self.deployer != config.settlement_deployer()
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
    /// The Clarity value that `set-signers-utxo` takes and
    /// `get-signers-utxo` returns. The txid is in the displayed order.
    pub fn as_clarity_value(&self) -> ClarityValue {
        let txid = sbtc::settlement::txid_stacks_bytes(&self.outpoint.txid);
        tuple(vec![
            ("txid", buff(txid.to_vec())),
            ("vout", ClarityValue::UInt(self.outpoint.vout.into())),
            ("height", ClarityValue::UInt((*self.height).into())),
            ("amount", ClarityValue::UInt(self.amount.into())),
        ])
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
                txid: bitcoin::Txid::from_byte_array(txid),
                vout: vout.try_into().map_err(|_| invalid())?,
            },
            height: u64::try_from(height).map_err(|_| invalid())?.into(),
            amount: u64::try_from(amount).map_err(|_| invalid())?,
        }))
    }
}

/// The `set-signers-utxo` call of `sbtc-settlement`, made by the signers'
/// multisig wallet.
///
/// It starts `sbtc-settlement` at the current signers' UTXO. The contract
/// takes later calls too, to recover from a sweep that cannot settle, but
/// we only make the first.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct SetSignersUtxo {
    /// The signers' UTXO the first v3 sweep spends.
    pub utxo: SettlementUtxo,
    /// The address that deployed `sbtc-settlement`.
    pub deployer: StacksAddress,
}

impl AsTxPayload for SetSignersUtxo {
    fn tx_payload(&self) -> TransactionPayload {
        TransactionPayload::ContractCall(self.as_contract_call())
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        AsContractCall::post_conditions(self)
    }
}

impl AsContractCall for SetSignersUtxo {
    const CONTRACT_NAME: &'static str = "sbtc-settlement";
    const FUNCTION_NAME: &'static str = "set-signers-utxo";

    fn deployer_address(&self) -> &StacksAddress {
        &self.deployer
    }

    fn as_contract_args(&self) -> Vec<ClarityValue> {
        vec![self.utxo.as_clarity_value()]
    }

    /// Set the signers' UTXO only when every signer would build the first
    /// v3 sweep on it, and nothing swept earlier still needs the
    /// old contracts:
    ///
    /// 1. Signer UTXO rotation is active and `sbtc-settlement` has no
    ///    signers' UTXO.
    /// 2. The UTXO is our signers' UTXO at the chain tip, confirmed at
    ///    `height`, and no transaction in the mempool spends it. Signers
    ///    make no sweeps after the activation height until the hand-off,
    ///    so it stays the signers' UTXO.
    /// 3. No swept deposit or withdrawal still needs its completion.
    async fn validate<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        let config = &ctx.config().signer;
        if !config.is_signer_key_rotation_active(req_ctx.chain_tip.block_height) {
            return Err(Error::SignerKeyRotationInactive);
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

        let expected = current_signers_utxo(ctx, &req_ctx.chain_tip).await?;
        if expected != self.utxo {
            return Err(Error::UnexpectedSettlementUtxo {
                proposed: Box::new(self.utxo),
                expected: Box::new(expected),
            });
        }

        let db = ctx.get_storage();
        let chain_tip = &req_ctx.chain_tip.block_hash;
        let stacks_tip = &req_ctx.stacks_chain_tip;
        let window = req_ctx.context_window;
        let deposits = db.get_swept_deposit_requests(chain_tip, stacks_tip, window);
        let withdrawals = db.get_swept_withdrawal_requests(chain_tip, stacks_tip, window);
        let (deposits, withdrawals) = (deposits.await?.len(), withdrawals.await?.len());
        if deposits > 0 || withdrawals > 0 {
            return Err(Error::SweptRequestsNotCompleted { deposits, withdrawals });
        }
        Ok(())
    }
}

/// Return the signers' UTXO at the chain tip and its confirmation height,
/// requiring that no mempool transaction spends it.
pub async fn current_signers_utxo<C>(
    ctx: &C,
    chain_tip: &BitcoinBlockRef,
) -> Result<SettlementUtxo, Error>
where
    C: Context + Send + Sync,
{
    let db = ctx.get_storage();
    let utxo = db
        .get_signer_utxo(&chain_tip.block_hash)
        .await?
        .ok_or(Error::MissingSignerUtxo)?;

    let bitcoin = ctx.get_bitcoin_client();
    let spenders = bitcoin
        .find_mempool_transactions_spending_output(&utxo.outpoint)
        .await?;
    if !spenders.is_empty() {
        return Err(Error::SignerUtxoBeingSpent(utxo.outpoint));
    }
    let summary = bitcoin
        .get_utxo_info(&utxo.outpoint)
        .await?
        .ok_or(Error::MissingSignerUtxo)?;
    let block = db
        .get_bitcoin_block(&summary.block_hash.into())
        .await?
        .ok_or(Error::MissingSignerUtxo)?;

    Ok(SettlementUtxo {
        outpoint: utxo.outpoint,
        height: block.block_height,
        amount: utxo.amount,
    })
}

/// The steps of the hand-off to the settlement contracts, in order.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum HandoffStep {
    /// Call `sbtc-settlement.set-signers-utxo`.
    SetSignersUtxo,
    /// Move this role to its settlement contract.
    MoveRole(ProtocolRole),
}

/// The roles that move to the settlement contracts, in order. Governance
/// moves last so the bootstrap wrapper can perform the hand-off.
pub const HANDOFF_ROLES: [ProtocolRole; 3] = [
    ProtocolRole::Deposit,
    ProtocolRole::Withdrawal,
    ProtocolRole::Governance,
];

/// Return the settlement contract that takes over `role`.
pub fn role_contract(role: ProtocolRole, settlement_deployer: &StacksAddress) -> PrincipalData {
    let name = match role {
        ProtocolRole::Governance => SmartContract::SbtcSettlement,
        ProtocolRole::Deposit => SmartContract::SbtcSettlementDeposit,
        ProtocolRole::Withdrawal => SmartContract::SbtcSettlementWithdrawal,
    };
    let issuer = StandardPrincipalData::from(settlement_deployer.clone());
    let name = ContractName::from(name.contract_name());
    PrincipalData::Contract(QualifiedContractIdentifier { issuer, name })
}

/// Return whether the settlement contract for `role` holds it.
pub async fn settlement_holds_role<C>(ctx: &C, role: ProtocolRole) -> Result<bool, Error>
where
    C: Context,
{
    let config = &ctx.config().signer;
    let active = ctx
        .get_stacks_client()
        .get_active_protocol(&config.deployer, role)
        .await?;
    Ok(active == Some(role_contract(role, &config.settlement_deployer())))
}

/// Return whether key rotations go through `sbtc-settlement` at
/// `chain_tip`: the activation height has passed, `sbtc-settlement` has a
/// signers' UTXO and it holds the governance role.
pub async fn settlement_rotates_keys<C>(
    ctx: &C,
    chain_tip: BitcoinBlockHeight,
) -> Result<bool, Error>
where
    C: Context,
{
    let config = &ctx.config().signer;
    if !ctx.state().settlement_active() || !config.is_signer_key_rotation_active(chain_tip) {
        return Ok(false);
    }
    settlement_holds_role(ctx, ProtocolRole::Governance).await
}

/// Return the next hand-off step given the chain state, or `None` once
/// the settlement contracts hold all three roles.
pub async fn next_handoff_step<C>(ctx: &C) -> Result<Option<HandoffStep>, Error>
where
    C: Context + Send + Sync,
{
    let config = &ctx.config().signer;
    let settlement_deployer = config.settlement_deployer();
    let stacks = ctx.get_stacks_client();
    if stacks
        .get_settlement_signers_utxo(&settlement_deployer)
        .await?
        .is_none()
    {
        return Ok(Some(HandoffStep::SetSignersUtxo));
    }
    for role in HANDOFF_ROLES {
        if !settlement_holds_role(ctx, role).await? {
            return Ok(Some(HandoffStep::MoveRole(role)));
        }
    }
    Ok(None)
}

/// The `update-protocol-contract-wrapper` call of
/// `sbtc-bootstrap-signers` that moves a role to its settlement contract.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct UpdateProtocolContract {
    /// The role to move.
    pub role: ProtocolRole,
    /// The contract that takes the role.
    pub contract: PrincipalData,
    /// The address that deployed the original sBTC contracts.
    pub deployer: StacksAddress,
}

impl AsTxPayload for UpdateProtocolContract {
    fn tx_payload(&self) -> TransactionPayload {
        TransactionPayload::ContractCall(self.as_contract_call())
    }
    fn post_conditions(&self) -> StacksTxPostConditions {
        AsContractCall::post_conditions(self)
    }
}

impl AsContractCall for UpdateProtocolContract {
    const CONTRACT_NAME: &'static str = "sbtc-bootstrap-signers";
    const FUNCTION_NAME: &'static str = "update-protocol-contract-wrapper";

    fn deployer_address(&self) -> &StacksAddress {
        &self.deployer
    }

    fn as_contract_args(&self) -> Vec<ClarityValue> {
        vec![
            buff(vec![self.role.to_byte()]),
            ClarityValue::Principal(self.contract.clone()),
        ]
    }

    /// Move a role only when it is the next hand-off step: after
    /// `set-signers-utxo`, deposit, withdrawal, then governance.
    async fn validate<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        let config = &ctx.config().signer;
        if !config.is_signer_key_rotation_active(req_ctx.chain_tip.block_height) {
            return Err(Error::SignerKeyRotationInactive);
        }
        if self.deployer != config.deployer {
            return Err(Error::UnexpectedSbtcDeployer(self.deployer.clone()));
        }
        if self.contract != role_contract(self.role, &config.settlement_deployer()) {
            return Err(Error::UnexpectedRoleContract {
                role: self.role,
                contract: self.contract.clone(),
            });
        }
        if next_handoff_step(ctx).await? != Some(HandoffStep::MoveRole(self.role)) {
            return Err(Error::RoleMovedOutOfOrder(self.role));
        }
        Ok(())
    }
}

/// The `settle` call of `sbtc-settlement` for a confirmed sweep.
///
/// The fields are private so that [`SettleCall::new`] can check that they
/// make valid `settle` arguments.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct SettleCall {
    /// The proof that the sweep is in its block, with the block header.
    proof: SettlementProof,
    /// The height of the block.
    height: BitcoinBlockHeight,
    /// The sweep, serialized without witness data.
    tx: Vec<u8>,
    /// The Clarity consensus serialization of the sweep's settlement
    /// data.
    settlement: Vec<u8>,
    /// The address that deployed `sbtc-settlement`.
    deployer: StacksAddress,
}

impl SettleCall {
    /// Create the call, checking that the merkle branch fits `settle` and
    /// that `settlement` is a Clarity value.
    pub fn new(
        proof: SettlementProof,
        height: BitcoinBlockHeight,
        tx: Vec<u8>,
        settlement: Vec<u8>,
        deployer: StacksAddress,
    ) -> Result<Self, Error> {
        let txid = sweep_txid(&tx);
        let length = proof.hashes.len();
        if length > MAX_MERKLE_BRANCH_LENGTH {
            return Err(Error::SettleMerkleBranchTooLong { txid, length });
        }
        ClarityValue::consensus_deserialize(&mut settlement.as_slice())
            .map_err(|error| Error::InvalidSettlementData(error, txid))?;
        Ok(Self {
            proof,
            height,
            tx,
            settlement,
            deployer,
        })
    }

    /// The sweep's txid.
    pub fn txid(&self) -> bitcoin::Txid {
        sweep_txid(&self.tx)
    }

    /// The proof that the sweep is in its block.
    pub fn proof(&self) -> &SettlementProof {
        &self.proof
    }

    /// The height of the block that confirmed the sweep.
    pub fn height(&self) -> BitcoinBlockHeight {
        self.height
    }

    /// The sweep, serialized without witness data.
    pub fn tx(&self) -> &[u8] {
        &self.tx
    }

    /// The Clarity consensus serialization of the settlement data.
    pub fn settlement(&self) -> &[u8] {
        &self.settlement
    }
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
        let hashes = self
            .proof
            .hashes
            .iter()
            .map(|hash| buff(hash.to_vec()))
            .collect();
        let hashes = ClarityValue::cons_list_unsanitized(hashes)
            .expect("BUG! SettleCall::new bounds the merkle branch");
        let proof = tuple(vec![
            ("tx-index", ClarityValue::UInt(self.proof.tx_index.into())),
            ("tx-count", ClarityValue::UInt(self.proof.tx_count.into())),
            ("hashes", hashes),
        ]);
        let settlement = ClarityValue::consensus_deserialize(&mut self.settlement.as_slice())
            .expect("BUG! SettleCall::new checks the settlement data");
        vec![
            buff(self.proof.header.to_vec()),
            ClarityValue::UInt((*self.height).into()),
            buff(self.tx.clone()),
            proof,
            settlement,
        ]
    }
    /// Settle only the sweep that we would settle: the one that spends
    /// the signers' UTXO stored in `sbtc-settlement`, confirmed on the
    /// canonical chain, with settlement data reconstructed from its
    /// transaction and checked against its OP_RETURN commitment.
    async fn validate<C>(&self, ctx: &C, req_ctx: &ReqContext) -> Result<(), Error>
    where
        C: Context + Send + Sync,
    {
        let config = &ctx.config().signer;
        if !config.is_signer_key_rotation_active(req_ctx.chain_tip.block_height) {
            return Err(Error::SignerKeyRotationInactive);
        }
        let state = ctx
            .state()
            .settlement_state()
            .ok_or(Error::SettlementNotInitialized)?;
        let expected = next_settle_call(ctx, &req_ctx.chain_tip, &state.utxo).await?;
        if expected.as_ref() != Some(self) {
            return Err(Error::UnexpectedSettleCall(self.txid()));
        }
        Ok(())
    }
}

/// The txid of a transaction serialized without witness data.
fn sweep_txid(tx: &[u8]) -> bitcoin::Txid {
    bitcoin::Txid::from_raw_hash(sha256d::Hash::hash(tx))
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
        if !config.is_signer_key_rotation_active(req_ctx.chain_tip.block_height) {
            return Err(Error::SignerKeyRotationInactive);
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

/// Build the `settle` call for the canonical sweep spending the UTXO
/// stored in `sbtc-settlement`.
///
/// The sweep's OP_RETURN contains a commitment, not the full settlement
/// data. Reconstruct the data from Bitcoin Core's transaction and the
/// existing deposit requests, then check its hash against that commitment.
pub async fn next_settle_call<C>(
    ctx: &C,
    chain_tip: &BitcoinBlockRef,
    stored: &SettlementUtxo,
) -> Result<Option<SettleCall>, Error>
where
    C: Context + Send + Sync,
{
    let db = ctx.get_storage();
    let bitcoin = ctx.get_bitcoin_client();
    let deployer = ctx.config().signer.settlement_deployer();
    let Some(sweep) = db
        .get_canonical_sweep_spending(&chain_tip.block_hash, stored.height, &stored.outpoint)
        .await?
    else {
        return Ok(None);
    };
    let Some(block) = db.get_bitcoin_block(&sweep.block_hash).await? else {
        return Ok(None);
    };
    let txid = bitcoin::Txid::from(sweep.txid);
    let Some(tx_info) = bitcoin.get_tx_info(&txid, &sweep.block_hash).await? else {
        return Ok(None);
    };
    if tx_info.tx.compute_txid() != txid
        || tx_info.tx.input.first().map(|input| input.previous_output) != Some(stored.outpoint)
    {
        return Err(Error::SbtcTxMalformed);
    }

    let signer_script = tx_info
        .prevout(0)
        .ok_or(Error::SbtcTxMalformed)?
        .script_pubkey
        .clone();
    let (_, withdrawal_outputs) = tx_info.to_outputs(&HashSet::from([signer_script]))?;
    let op_return = tx_info.tx.output.get(1).ok_or(Error::SbtcTxMalformed)?;
    let (_, commitment) =
        parse_op_return(&op_return.script_pubkey).ok_or(Error::SbtcTxMalformed)?;

    let mut deposits = Vec::new();
    for input in tx_info.tx.input.iter().skip(1) {
        let outpoint = input.previous_output;
        let request = db
            .get_deposit_request(&outpoint.txid.into(), outpoint.vout)
            .await?
            .ok_or(Error::MissingDepositRequest(outpoint))?;
        deposits.push(SettledDeposit {
            outpoint,
            amount: request.amount,
            recipient: request.recipient.into(),
        });
    }
    let settlement = SettlementData {
        deposits,
        withdrawals: withdrawal_outputs
            .into_iter()
            .map(|output| output.request_id)
            .collect(),
    };
    if settlement.commitment()? != commitment {
        return Err(Error::SettlementCommitmentMismatch(txid));
    }

    let Some(merkle_block) = bitcoin.get_tx_out_proof(&txid, &sweep.block_hash).await? else {
        return Ok(None);
    };
    let proof = SettlementProof::from_merkle_block(&merkle_block, &txid)?;
    let mut tx = tx_info.tx;
    for input in tx.input.iter_mut() {
        input.witness.clear();
    }
    Ok(Some(SettleCall::new(
        proof,
        block.block_height,
        bitcoin::consensus::serialize(&tx),
        settlement.serialize()?,
        deployer,
    )?))
}

/// The state of `sbtc-settlement` that the signers act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettlementState {
    /// The signers' UTXO that the next sweep spends.
    pub utxo: SettlementUtxo,
    /// The contract's expiry height. It rejects withdrawal requests whose
    /// deadline is before it.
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

/// Read the state of `sbtc-settlement` into the signer state. It is `None`
/// until `set-signers-utxo`.
pub async fn refresh_settlement_state<C>(ctx: &C) -> Result<(), Error>
where
    C: Context + Send + Sync,
{
    if ctx.config().signer.signer_key_rotation.is_none() {
        return Ok(());
    }
    let deployer = ctx.config().signer.settlement_deployer();
    let stacks = ctx.get_stacks_client();
    let state = match stacks.get_settlement_signers_utxo(&deployer).await? {
        None => None,
        Some(utxo) => {
            let expiry_height = stacks
                .get_settlement_expiry_height(&deployer)
                .await?
                .ok_or(Error::MissingSettlementExpiryHeight)?;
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

/// Build a Clarity buffer.
fn buff(data: Vec<u8>) -> ClarityValue {
    ClarityValue::Sequence(SequenceData::Buffer(BuffData { data }))
}

/// Build a Clarity tuple from fields with fixed names and types.
fn tuple(fields: Vec<(&'static str, ClarityValue)>) -> ClarityValue {
    let fields = fields
        .into_iter()
        .map(|(name, value)| (ClarityName::from(name), value))
        .collect();
    let tuple = TupleData::from_data(fields).expect("BUG! the tuple's fields are well formed");
    ClarityValue::Tuple(tuple)
}

/// Return whether `sbtc-settlement` would reject a request made at
/// `request_height`: its deadline is before `expiry_height`, the expiry
/// height of the contract. The deadline is the last height at which a
/// package can be rooted and still pay the request.
pub fn reject_is_due(
    request_height: BitcoinBlockHeight,
    expiry_height: BitcoinBlockHeight,
) -> bool {
    *expiry_height > (*request_height).saturating_add(crate::WITHDRAWAL_BLOCKS_EXPIRY)
}

#[cfg(test)]
mod tests {
    use super::*;

    use clarity::vm::types::PrincipalData;

    use crate::config::SignerKeyRotationConfig;
    use crate::testing::context::BuildContext as _;
    use crate::testing::context::ConfigureMockedClients as _;
    use crate::testing::context::ConfigureSettings as _;
    use crate::testing::context::ConfigureStorage as _;
    use crate::testing::context::TestContext;

    fn address(literal: &str) -> StacksAddress {
        StacksAddress::from(PrincipalData::parse_standard_principal(literal).unwrap())
    }

    /// `SettleCall::new` rejects a merkle branch longer than `settle`
    /// takes and settlement data that is not a Clarity value, naming the
    /// sweep.
    #[test]
    fn settle_calls_check_their_arguments() {
        let deployer = address("SN3R84XZYA63QS28932XQF3G1J8R9PC3W76P9CSQS");
        let tx = vec![5; 60];
        let txid = sweep_txid(&tx);
        let settlement = ClarityValue::UInt(1).serialize_to_vec().unwrap();
        let proof = |length: usize| SettlementProof {
            header: [1; 80],
            tx_index: 0,
            tx_count: 1,
            hashes: vec![[2; 32]; length],
        };

        let call = SettleCall::new(
            proof(MAX_MERKLE_BRANCH_LENGTH),
            1_u64.into(),
            tx.clone(),
            settlement.clone(),
            deployer.clone(),
        )
        .unwrap();
        assert_eq!(call.txid(), txid);
        assert_eq!(call.as_contract_args().len(), 5);

        let long = SettleCall::new(
            proof(MAX_MERKLE_BRANCH_LENGTH + 1),
            1_u64.into(),
            tx.clone(),
            settlement,
            deployer.clone(),
        );
        assert!(matches!(
            long,
            Err(Error::SettleMerkleBranchTooLong { txid: id, length })
                if id == txid && length == MAX_MERKLE_BRANCH_LENGTH + 1
        ));

        let garbage = SettleCall::new(proof(1), 1_u64.into(), tx, vec![0xff], deployer);
        assert!(matches!(garbage, Err(Error::InvalidSettlementData(_, id)) if id == txid));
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
                txid: bitcoin::Txid::from_byte_array([7; 32]),
                vout: 3,
            },
            height: 123_u64.into(),
            amount: 456_789,
        };
        let value = ClarityValue::some(utxo.as_clarity_value()).unwrap();
        assert_eq!(
            SettlementUtxo::from_clarity_value(value).unwrap(),
            Some(utxo)
        );
        assert_eq!(
            SettlementUtxo::from_clarity_value(ClarityValue::none()).unwrap(),
            None
        );
    }

    /// The first screened request is kept only once its Bitcoin height is
    /// below the withdrawal finality height, and then it stays.
    #[tokio::test]
    async fn first_screened_request_is_kept_once_final() {
        let ctx = TestContext::builder()
            .with_in_memory_storage()
            .with_mocked_clients()
            .modify_settings(|settings| {
                settings.signer.signer_key_rotation = Some(SignerKeyRotationConfig {
                    signer_key_seed: [1_u8; 32].into(),
                    activation_height: 100_u64.into(),
                    settlement_deployer: None,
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
