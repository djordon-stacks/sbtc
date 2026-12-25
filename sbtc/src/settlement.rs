//! The arguments of `sbtc-settlement`'s `settle` call.
//!
//! Each sweep's `OP_RETURN` commits to its settlement data with the SHA-256
//! of the data's Clarity consensus serialization, which is what Clarity's
//! `to-consensus-buff?` gives. `sbtc-settlement` checks the commitment and
//! applies the data.
//!
//! [`SettleArgs::from_sweep`] builds the arguments from a confirmed sweep
//! and data that Bitcoin Core returns for it, so any signer can build them.
//! The only exception is the recipients of the sweep's deposits: a v2
//! deposit script holds a hash of its recipient, not the recipient itself.
//! The commitment check catches a wrong recipient.
//!
//! See `contracts/SETTLEMENT.md` for the contract side.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::sync::LazyLock;

use bitcoin::MerkleBlock;
use bitcoin::OutPoint;
use bitcoin::Script;
use bitcoin::ScriptBuf;
use bitcoin::Transaction;
use bitcoin::TxMerkleNode;
use bitcoin::TxOut;
use bitcoin::Txid;
use bitcoin::block::Header;
use bitcoin::hashes::Hash as _;
use bitcoin::hashes::HashEngine as _;
use bitcoin::hashes::sha256;
use bitcoin::hashes::sha256d;
use bitcoin::opcodes::all::OP_RETURN;
use bitcoin::script::Instruction;
use bitcoin::script::PushBytesBuf;
use clarity::codec::StacksMessageCodec;
use clarity::vm::ClarityName;
use clarity::vm::types::BuffData;
use clarity::vm::types::ListData;
use clarity::vm::types::ListTypeData;
use clarity::vm::types::PrincipalData;
use clarity::vm::types::SequenceData;
use clarity::vm::types::TupleData;
use clarity::vm::types::TupleTypeSignature;
use clarity::vm::types::TypeSignature;
use clarity::vm::types::Value;

use crate::error::Error;
use crate::idpack::Decodable as _;
use crate::idpack::Segments;

/// The `OP_RETURN` version byte that marks a settlement commitment.
pub const SETTLEMENT_OP_RETURN_VERSION: u8 = 3;

/// The most deposits one sweep can settle. It matches the `deposits` list
/// size in `sbtc-settlement`.
pub const MAX_SETTLEMENT_DEPOSITS: usize = 50;

/// The most withdrawals one sweep can settle. It matches the
/// `withdrawals` list size in `sbtc-settlement`.
pub const MAX_SETTLEMENT_WITHDRAWALS: usize = 100;

/// The largest sweep, serialized without witness data, that `settle`
/// takes.
pub const MAX_SETTLE_TX_SIZE: usize = 32768;

/// The most merkle branch hashes `settle` takes, enough for blocks of up
/// to 2^24 transactions.
pub const MAX_MERKLE_BRANCH_LENGTH: usize = 24;

/// The size of the data in a settlement `OP_RETURN` before the withdrawal
/// IDs: two magic bytes, the version byte and the commitment.
pub const SETTLEMENT_OP_RETURN_HEADER_SIZE: usize = 35;

// The field names of the tuples that `settle` takes. The conversion panics
// if a name is invalid. `clarity_statics_are_valid` evaluates all of them,
// so they cannot panic in production.
static TXID: LazyLock<ClarityName> = LazyLock::new(|| ClarityName::from("txid"));
static VOUT_INDEX: LazyLock<ClarityName> = LazyLock::new(|| ClarityName::from("vout-index"));
static AMOUNT: LazyLock<ClarityName> = LazyLock::new(|| ClarityName::from("amount"));
static RECIPIENT: LazyLock<ClarityName> = LazyLock::new(|| ClarityName::from("recipient"));
static DEPOSITS: LazyLock<ClarityName> = LazyLock::new(|| ClarityName::from("deposits"));
static WITHDRAWALS: LazyLock<ClarityName> = LazyLock::new(|| ClarityName::from("withdrawals"));
static TX_INDEX: LazyLock<ClarityName> = LazyLock::new(|| ClarityName::from("tx-index"));
static TX_COUNT: LazyLock<ClarityName> = LazyLock::new(|| ClarityName::from("tx-count"));
static HASHES: LazyLock<ClarityName> = LazyLock::new(|| ClarityName::from("hashes"));

/// The type of an element of the `deposits` list.
///
/// `TupleTypeSignature::try_from` only fails if the map is empty, the type
/// is nested more than 32 levels deep, or its values could exceed 1 MiB.
/// This type is far below those limits, and `clarity_statics_are_valid`
/// evaluates it, so it cannot panic in production.
static DEPOSIT_TYPE: LazyLock<TupleTypeSignature> = LazyLock::new(|| {
    TupleTypeSignature::try_from(BTreeMap::from([
        (TXID.clone(), TypeSignature::BUFFER_32),
        (VOUT_INDEX.clone(), TypeSignature::UIntType),
        (AMOUNT.clone(), TypeSignature::UIntType),
        (RECIPIENT.clone(), TypeSignature::PrincipalType),
    ]))
    .unwrap()
});

/// The type of the `deposits` list.
///
/// `ListTypeData::new_list` has the same depth and size limits as
/// described in [`DEPOSIT_TYPE`], and the same test evaluates it.
static DEPOSITS_TYPE: LazyLock<ListTypeData> = LazyLock::new(|| {
    let deposit_type = TypeSignature::from(DEPOSIT_TYPE.clone());
    ListTypeData::new_list(deposit_type, MAX_SETTLEMENT_DEPOSITS as u32).unwrap()
});

/// The type of the `withdrawals` list. It cannot panic in production for
/// the reasons given in [`DEPOSITS_TYPE`].
static WITHDRAWALS_TYPE: LazyLock<ListTypeData> = LazyLock::new(|| {
    ListTypeData::new_list(TypeSignature::UIntType, MAX_SETTLEMENT_WITHDRAWALS as u32).unwrap()
});

/// The type of the `settlement` argument of `settle`. It cannot panic in
/// production for the reasons given in [`DEPOSIT_TYPE`].
static SETTLEMENT_TYPE: LazyLock<TupleTypeSignature> = LazyLock::new(|| {
    TupleTypeSignature::try_from(BTreeMap::from([
        (DEPOSITS.clone(), DEPOSITS_TYPE.clone().into()),
        (WITHDRAWALS.clone(), WITHDRAWALS_TYPE.clone().into()),
    ]))
    .unwrap()
});

/// The type of the merkle branch in the `proof` argument. It cannot panic
/// in production for the reasons given in [`DEPOSITS_TYPE`].
static HASHES_TYPE: LazyLock<ListTypeData> = LazyLock::new(|| {
    ListTypeData::new_list(TypeSignature::BUFFER_32, MAX_MERKLE_BRANCH_LENGTH as u32).unwrap()
});

/// The type of the `proof` argument of `settle`. It cannot panic in
/// production for the reasons given in [`DEPOSIT_TYPE`].
static PROOF_TYPE: LazyLock<TupleTypeSignature> = LazyLock::new(|| {
    TupleTypeSignature::try_from(BTreeMap::from([
        (TX_INDEX.clone(), TypeSignature::UIntType),
        (TX_COUNT.clone(), TypeSignature::UIntType),
        (HASHES.clone(), HASHES_TYPE.clone().into()),
    ]))
    .unwrap()
});

/// A deposit that a sweep mints.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SettledDeposit {
    /// The deposit's outpoint, which the sweep spends.
    pub outpoint: OutPoint,
    /// The deposit's amount: the value of its outpoint. The contract
    /// mints this less the deposit's share of the sweep's fee.
    pub amount: u64,
    /// The principal to mint to.
    pub recipient: PrincipalData,
}

impl SettledDeposit {
    /// The deposit as an element of the `deposits` list.
    fn to_clarity_value(&self) -> Value {
        let txid = txid_stacks_bytes(&self.outpoint.txid);
        Value::Tuple(TupleData {
            type_signature: DEPOSIT_TYPE.clone(),
            data_map: BTreeMap::from([
                (TXID.clone(), buff(txid.to_vec())),
                (VOUT_INDEX.clone(), Value::UInt(self.outpoint.vout.into())),
                (AMOUNT.clone(), Value::UInt(self.amount.into())),
                (RECIPIENT.clone(), Value::Principal(self.recipient.clone())),
            ]),
        })
    }
}

/// Everything Stacks should do because of a sweep.
///
/// Deposits are in the order of the sweep's inputs after input 0, and
/// withdrawals in the order of its outputs after output 1. The contract
/// computes each request's fee from the sweep, so the data holds none.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SettlementData {
    /// The deposits the sweep mints.
    deposits: Vec<SettledDeposit>,
    /// The IDs of the withdrawal requests the sweep pays.
    withdrawals: Vec<u64>,
}

impl SettlementData {
    /// Create settlement data, checking the limits that the types of
    /// `settle`'s `settlement` argument impose.
    pub fn new(deposits: Vec<SettledDeposit>, withdrawals: Vec<u64>) -> Result<Self, Error> {
        if deposits.len() > MAX_SETTLEMENT_DEPOSITS {
            return Err(Error::TooManySettledDeposits(deposits.len()));
        }
        if withdrawals.len() > MAX_SETTLEMENT_WITHDRAWALS {
            return Err(Error::TooManySettledWithdrawals(withdrawals.len()));
        }
        Ok(Self { deposits, withdrawals })
    }

    /// The deposits the sweep mints, in input order.
    pub fn deposits(&self) -> &[SettledDeposit] {
        &self.deposits
    }

    /// The IDs of the withdrawal requests the sweep pays, in output order.
    pub fn withdrawals(&self) -> &[u64] {
        &self.withdrawals
    }

    /// The settlement data as the Clarity value that `settle` takes.
    pub fn to_clarity_value(&self) -> Value {
        let deposits = self
            .deposits
            .iter()
            .map(SettledDeposit::to_clarity_value)
            .collect();
        let withdrawals = self
            .withdrawals
            .iter()
            .map(|request_id| Value::UInt((*request_id).into()))
            .collect();

        Value::Tuple(TupleData {
            type_signature: SETTLEMENT_TYPE.clone(),
            data_map: BTreeMap::from([
                (DEPOSITS.clone(), list(deposits, &DEPOSITS_TYPE)),
                (WITHDRAWALS.clone(), list(withdrawals, &WITHDRAWALS_TYPE)),
            ]),
        })
    }

    /// Return the data's Clarity consensus serialization.
    pub fn serialize(&self) -> Vec<u8> {
        // `Value` has a fallible method with the same name.
        StacksMessageCodec::serialize_to_vec(&self.to_clarity_value())
    }

    /// Return the SHA-256 commitment to this settlement data, which a
    /// sweep's `OP_RETURN` carries.
    pub fn commitment(&self) -> [u8; 32] {
        sha256::Hash::hash(&self.serialize()).to_byte_array()
    }

    /// The sweep's `OP_RETURN` script: the magic bytes, the version byte,
    /// the commitment, and then `withdrawal_ids`, the encoded IDs of the
    /// withdrawals that the sweep pays. Fails if `withdrawal_ids` is too
    /// long for one push.
    pub fn op_return_script(
        &self,
        magic_bytes: [u8; 2],
        withdrawal_ids: &[u8],
    ) -> Result<ScriptBuf, Error> {
        let mut data = Vec::with_capacity(SETTLEMENT_OP_RETURN_HEADER_SIZE + withdrawal_ids.len());
        data.extend_from_slice(&magic_bytes);
        data.push(SETTLEMENT_OP_RETURN_VERSION);
        data.extend_from_slice(&self.commitment());
        data.extend_from_slice(withdrawal_ids);
        let data = PushBytesBuf::try_from(data).map_err(Error::SettlementOpReturnData)?;
        Ok(ScriptBuf::new_op_return(data))
    }
}

/// Build a Clarity list of the given type. The callers make sure that the
/// items match it.
fn list(data: Vec<Value>, list_type: &ListTypeData) -> Value {
    let type_signature = list_type.clone();
    Value::Sequence(SequenceData::List(ListData { data, type_signature }))
}

/// Build a Clarity buffer.
fn buff(data: Vec<u8>) -> Value {
    Value::Sequence(SequenceData::Buffer(BuffData { data }))
}

/// Return a txid's bytes in the order Stacks uses, which is the reverse
/// of the order Bitcoin hashes.
pub fn txid_stacks_bytes(txid: &Txid) -> [u8; 32] {
    let mut bytes = txid.to_byte_array();
    bytes.reverse();
    bytes
}

/// The data in a settlement sweep's `OP_RETURN`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementOpReturn {
    /// The commitment to the sweep's settlement data.
    pub commitment: [u8; 32],
    /// The IDs of the withdrawal requests the sweep pays.
    pub withdrawal_ids: Vec<u64>,
}

impl SettlementOpReturn {
    /// Read a settlement `OP_RETURN` script, or return `None` if it is not
    /// one.
    pub fn parse(script: &Script) -> Option<Self> {
        let mut instructions = script.instructions();
        let Some(Ok(Instruction::Op(OP_RETURN))) = instructions.next() else {
            return None;
        };
        let Some(Ok(Instruction::PushBytes(data))) = instructions.next() else {
            return None;
        };
        if instructions.next().is_some() {
            return None;
        }
        let [_, _, SETTLEMENT_OP_RETURN_VERSION, rest @ ..] = data.as_bytes() else {
            return None;
        };
        let (commitment, encoded_ids) = rest.split_first_chunk::<32>()?;
        let withdrawal_ids = Segments::decode(encoded_ids).ok()?.values().collect();
        Some(Self {
            commitment: *commitment,
            withdrawal_ids,
        })
    }
}

/// The proof that a transaction is in a block, in the form `settle` takes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SettlementProof {
    /// The header of the block that confirmed the transaction.
    header: Header,
    /// The transaction's position in the block.
    tx_index: u32,
    /// The number of transactions in the block, which fixes the shape of
    /// its merkle tree.
    tx_count: u32,
    /// The merkle branch from the txid to the header's merkle root, leaf
    /// to root.
    hashes: Vec<TxMerkleNode>,
}

impl SettlementProof {
    /// Create a proof, checking that its branch fits `settle`.
    pub fn new(
        header: Header,
        tx_index: u32,
        tx_count: u32,
        hashes: Vec<TxMerkleNode>,
    ) -> Result<Self, Error> {
        if hashes.len() > MAX_MERKLE_BRANCH_LENGTH {
            return Err(Error::MerkleBranchTooLong(hashes.len()));
        }
        Ok(Self {
            header,
            tx_index,
            tx_count,
            hashes,
        })
    }

    /// Build the proof of `txid` from a `gettxoutproof` response.
    ///
    /// Bitcoin Core returns a [`MerkleBlock`] that matches only `txid`, so
    /// its partial merkle tree holds exactly the sibling hashes on the
    /// path from the txid to the root. We read them off depth first and
    /// check that they give the header's merkle root.
    pub fn from_merkle_block(merkle_block: &MerkleBlock, txid: &Txid) -> Result<Self, Error> {
        let tree = &merkle_block.txn;
        let num_transactions = tree.num_transactions();
        if num_transactions == 0 {
            return Err(Error::InvalidMerkleProof(*txid));
        }
        let height = tree_height(num_transactions);

        let mut walk = BranchWalk {
            num_transactions,
            bits: tree.bits(),
            hashes: tree.hashes(),
            bit_index: 0,
            hash_index: 0,
            leaf: None,
            branch: vec![None; height as usize],
        };
        walk.node(height, 0)
            .ok_or(Error::InvalidMerkleProof(*txid))?;

        let (tx_index, leaf) = walk.leaf.ok_or(Error::InvalidMerkleProof(*txid))?;
        if leaf != txid.to_byte_array() {
            return Err(Error::InvalidMerkleProof(*txid));
        }
        let hashes = walk
            .branch
            .into_iter()
            .map(|hash| hash.map(TxMerkleNode::from_byte_array))
            .collect::<Option<Vec<_>>>()
            .ok_or(Error::InvalidMerkleProof(*txid))?;

        let proof = Self::new(merkle_block.header, tx_index, num_transactions, hashes)?;
        if !proof.proves(txid) {
            return Err(Error::InvalidMerkleProof(*txid));
        }
        Ok(proof)
    }

    /// The header of the block that confirmed the transaction.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The transaction's position in the block.
    pub fn tx_index(&self) -> u32 {
        self.tx_index
    }

    /// The number of transactions in the block.
    pub fn tx_count(&self) -> u32 {
        self.tx_count
    }

    /// The merkle branch from the txid to the header's merkle root.
    pub fn hashes(&self) -> &[TxMerkleNode] {
        &self.hashes
    }

    /// Compute the merkle root that this proof gives for `txid`, the way
    /// Clarity's `verify-merkle-proof` does.
    pub fn merkle_root(&self, txid: &Txid) -> TxMerkleNode {
        let mut node = txid.to_byte_array();
        for (level, sibling) in self.hashes.iter().enumerate() {
            let mut engine = sha256d::Hash::engine();
            if (self.tx_index >> level) & 1 == 0 {
                engine.input(&node);
                engine.input(sibling.as_byte_array());
            } else {
                engine.input(sibling.as_byte_array());
                engine.input(&node);
            }
            node = sha256d::Hash::from_engine(engine).to_byte_array();
        }
        TxMerkleNode::from_byte_array(node)
    }

    /// Return whether this proof gives the header's merkle root for
    /// `txid`.
    pub fn proves(&self, txid: &Txid) -> bool {
        self.merkle_root(txid) == self.header.merkle_root
    }

    /// The proof as the Clarity tuple that `settle` takes, without the
    /// header.
    fn to_clarity_value(&self) -> Value {
        let hashes = self
            .hashes
            .iter()
            .map(|hash| buff(hash.to_byte_array().to_vec()))
            .collect();

        Value::Tuple(TupleData {
            type_signature: PROOF_TYPE.clone(),
            data_map: BTreeMap::from([
                (TX_INDEX.clone(), Value::UInt(self.tx_index.into())),
                (TX_COUNT.clone(), Value::UInt(self.tx_count.into())),
                (HASHES.clone(), list(hashes, &HASHES_TYPE)),
            ]),
        })
    }
}

/// The arguments of `settle` for one sweep.
///
/// The fields are private so that the constructors can check that they
/// make valid `settle` arguments, and [`SettleArgs::to_clarity_values`]
/// cannot fail.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SettleArgs {
    /// The proof that the sweep is in its block, with the block header.
    proof: SettlementProof,
    /// The height of the block.
    height: u64,
    /// The sweep, without witness data.
    sweep: Transaction,
    /// The sweep's settlement data.
    settlement: SettlementData,
}

impl SettleArgs {
    /// Create the arguments, checking that the proof proves that the
    /// sweep is in the header's block, that the sweep fits `settle`, and
    /// that the settlement data matches the commitment in the sweep's
    /// `OP_RETURN`. The sweep's witness data is dropped.
    pub fn new(
        proof: SettlementProof,
        height: u64,
        mut sweep: Transaction,
        settlement: SettlementData,
    ) -> Result<Self, Error> {
        for input in sweep.input.iter_mut() {
            input.witness.clear();
        }
        let txid = sweep.compute_txid();
        if !proof.proves(&txid) {
            return Err(Error::InvalidMerkleProof(txid));
        }
        let size = bitcoin::consensus::serialize(&sweep).len();
        if size > MAX_SETTLE_TX_SIZE {
            return Err(Error::SweepTooLarge { txid, size });
        }
        let op_return = sweep
            .output
            .get(1)
            .and_then(|output| SettlementOpReturn::parse(&output.script_pubkey))
            .ok_or(Error::NotSettlementSweep(txid))?;
        if op_return.commitment != settlement.commitment() {
            return Err(Error::SettlementCommitmentMismatch(txid));
        }
        Ok(Self {
            proof,
            height,
            sweep,
            settlement,
        })
    }

    /// Build the arguments from a sweep confirmed at `height`.
    ///
    /// `prevouts` are the outputs that the sweep's inputs spend, in input
    /// order, and `merkle_block` is Bitcoin Core's `gettxoutproof` for the
    /// sweep. Deposits take their amounts from `prevouts` and their
    /// recipients from `recipients`. The withdrawals are the IDs in the
    /// sweep's `OP_RETURN`.
    pub fn from_sweep(
        sweep: &Transaction,
        prevouts: &[TxOut],
        recipients: &HashMap<OutPoint, PrincipalData>,
        merkle_block: &MerkleBlock,
        height: u64,
    ) -> Result<Self, Error> {
        let txid = sweep.compute_txid();
        if prevouts.len() != sweep.input.len() {
            return Err(Error::SweepPrevoutCount(txid));
        }
        let op_return = sweep
            .output
            .get(1)
            .and_then(|output| SettlementOpReturn::parse(&output.script_pubkey))
            .ok_or(Error::NotSettlementSweep(txid))?;

        let deposits = sweep
            .input
            .iter()
            .zip(prevouts)
            .skip(1)
            .map(|(input, prevout)| {
                let outpoint = input.previous_output;
                let recipient = recipients
                    .get(&outpoint)
                    .ok_or(Error::MissingDepositRecipient(outpoint))?;
                Ok(SettledDeposit {
                    outpoint,
                    amount: prevout.value.to_sat(),
                    recipient: recipient.clone(),
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;

        let settlement = SettlementData::new(deposits, op_return.withdrawal_ids)?;
        let proof = SettlementProof::from_merkle_block(merkle_block, &txid)?;
        Self::new(proof, height, sweep.clone(), settlement)
    }

    /// The sweep's txid.
    pub fn txid(&self) -> Txid {
        self.sweep.compute_txid()
    }

    /// The signers' UTXO that the sweep spends.
    pub fn signers_input(&self) -> OutPoint {
        self.sweep
            .input
            .first()
            .map(|input| input.previous_output)
            .unwrap_or_else(OutPoint::null)
    }

    /// The proof that the sweep is in its block.
    pub fn proof(&self) -> &SettlementProof {
        &self.proof
    }

    /// The height of the block that confirmed the sweep.
    pub fn height(&self) -> u64 {
        self.height
    }

    /// The sweep, without witness data.
    pub fn sweep(&self) -> &Transaction {
        &self.sweep
    }

    /// The sweep's settlement data.
    pub fn settlement(&self) -> &SettlementData {
        &self.settlement
    }

    /// The arguments as the Clarity values that `settle` takes, in order.
    pub fn to_clarity_values(&self) -> Vec<Value> {
        let header = bitcoin::consensus::serialize(&self.proof.header);
        let sweep = bitcoin::consensus::serialize(&self.sweep);
        vec![
            buff(header),
            Value::UInt(self.height.into()),
            buff(sweep),
            self.proof.to_clarity_value(),
            self.settlement.to_clarity_value(),
        ]
    }
}

/// The height of the merkle tree of a block with this many transactions.
fn tree_height(num_transactions: u32) -> u32 {
    let mut height = 0;
    while width(num_transactions, height) > 1 {
        height += 1;
    }
    height
}

/// The number of nodes at `height` in the merkle tree of a block with
/// this many transactions.
fn width(num_transactions: u32, height: u32) -> u32 {
    (num_transactions + (1 << height) - 1) >> height
}

/// Depth-first walk over a partial merkle tree that matches one leaf,
/// following BIP-37.
struct BranchWalk<'a> {
    /// The number of transactions in the block.
    num_transactions: u32,
    /// The partial merkle tree's flag bits, in depth-first order.
    bits: &'a [bool],
    /// The partial merkle tree's hashes, in depth-first order.
    hashes: &'a [TxMerkleNode],
    /// The index of the next flag bit to read.
    bit_index: usize,
    /// The index of the next hash to read.
    hash_index: usize,
    /// The matched leaf's position and hash, once the walk reaches it.
    leaf: Option<(u32, [u8; 32])>,
    /// The sibling hash at each level of the path to the matched leaf.
    branch: Vec<Option<[u8; 32]>>,
}

impl BranchWalk<'_> {
    /// Return the hash of the node at `height` and `position`, recording
    /// the matched leaf and the sibling hashes along its path. Returns
    /// `None` if the tree is malformed or matches more than one leaf.
    fn node(&mut self, height: u32, position: u32) -> Option<[u8; 32]> {
        let parent_of_match = *self.bits.get(self.bit_index)?;
        self.bit_index += 1;

        if height == 0 || !parent_of_match {
            let hash = self.hashes.get(self.hash_index)?.to_byte_array();
            self.hash_index += 1;
            if height == 0 && parent_of_match {
                if self.leaf.is_some() {
                    return None;
                }
                self.leaf = Some((position, hash));
            }
            return Some(hash);
        }

        let left = self.node(height - 1, position * 2)?;
        let right = if position * 2 + 1 < width(self.num_transactions, height - 1) {
            self.node(height - 1, position * 2 + 1)?
        } else {
            left
        };

        // The child on the path to the match is the one the walk
        // descended into; the other is its sibling at this level.
        if let Some((leaf_position, _)) = self.leaf {
            let level = (height - 1) as usize;
            if self.branch[level].is_none() && (leaf_position >> (height - 1)) >> 1 == position {
                let on_left = (leaf_position >> (height - 1)) & 1 == 0;
                self.branch[level] = Some(if on_left { right } else { left });
            }
        }

        let mut engine = sha256d::Hash::engine();
        engine.input(&left);
        engine.input(&right);
        Some(sha256d::Hash::from_engine(engine).to_byte_array())
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::Amount;
    use bitcoin::Block;
    use bitcoin::BlockHash;
    use bitcoin::CompactTarget;
    use bitcoin::TxIn;
    use bitcoin::Witness;
    use bitcoin::absolute::LockTime;
    use bitcoin::block::Version;
    use bitcoin::transaction;
    use clarity::vm::types::StandardPrincipalData;

    use crate::idpack::BitmapSegmenter;
    use crate::idpack::Encodable as _;
    use crate::idpack::Segmenter as _;

    use super::*;

    fn block(txdata: Vec<Transaction>) -> Block {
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
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        block
    }

    fn filler(num_transactions: u32) -> Vec<Transaction> {
        (0..num_transactions)
            .map(|n| Transaction {
                version: transaction::Version::TWO,
                lock_time: LockTime::from_consensus(n),
                input: Vec::new(),
                output: Vec::new(),
            })
            .collect()
    }

    /// The proof read from a `gettxoutproof`-style merkle block gives the
    /// header's root for every transaction of blocks of many sizes,
    /// including the odd widths where Bitcoin duplicates a node.
    #[test]
    fn merkle_branch_from_merkle_block() {
        for num_transactions in [1, 2, 3, 4, 5, 7, 8, 9, 13, 16, 17, 100] {
            let block = block(filler(num_transactions));
            for (index, tx) in block.txdata.iter().enumerate() {
                let txid = tx.compute_txid();
                let merkle_block = MerkleBlock::from_block_with_predicate(&block, |t| t == &txid);
                let proof = SettlementProof::from_merkle_block(&merkle_block, &txid).unwrap();

                assert_eq!(proof.tx_index() as usize, index);
                assert_eq!(proof.merkle_root(&txid), block.header.merkle_root);
                assert_eq!(proof.header(), &block.header);
            }
        }
    }

    #[test]
    fn merkle_branch_rejects_other_txids() {
        let block = block(filler(6));
        let txid = block.txdata[2].compute_txid();
        let merkle_block = MerkleBlock::from_block_with_predicate(&block, |t| t == &txid);
        let other = block.txdata[3].compute_txid();
        assert!(matches!(
            SettlementProof::from_merkle_block(&merkle_block, &other),
            Err(Error::InvalidMerkleProof(txid)) if txid == other
        ));
    }

    #[test]
    fn merkle_branch_length_is_bounded() {
        let header = block(filler(1)).header;
        let hashes = vec![TxMerkleNode::all_zeros(); MAX_MERKLE_BRANCH_LENGTH + 1];
        assert!(matches!(
            SettlementProof::new(header, 0, 1, hashes),
            Err(Error::MerkleBranchTooLong(length)) if length == MAX_MERKLE_BRANCH_LENGTH + 1
        ));
    }

    /// Evaluate every static that could panic, and check that the values
    /// we build have the types we give them. Deserializing with an expected
    /// type fails if a field or an element does not match it, or if a list
    /// is too long.
    #[test]
    fn clarity_statics_are_valid() {
        let assert_has_type = |value: Value, expected: TypeSignature| {
            let bytes = StacksMessageCodec::serialize_to_vec(&value);
            let parsed = Value::try_deserialize_bytes(&bytes, &expected, false).unwrap();
            assert_eq!(parsed, value);
            assert_eq!(TypeSignature::type_of(&value).unwrap(), expected);
        };

        let deposit = settlement().deposits()[0].clone();
        for (deposits, withdrawals) in [
            (0, 0),
            (1, 1),
            (MAX_SETTLEMENT_DEPOSITS, MAX_SETTLEMENT_WITHDRAWALS),
        ] {
            let deposits = vec![deposit.clone(); deposits];
            let data = SettlementData::new(deposits, vec![u64::MAX; withdrawals]).unwrap();
            assert_has_type(data.to_clarity_value(), SETTLEMENT_TYPE.clone().into());
        }

        let header = block(filler(1)).header;
        for length in [0, 1, MAX_MERKLE_BRANCH_LENGTH] {
            let hashes = vec![TxMerkleNode::all_zeros(); length];
            let proof = SettlementProof::new(header, 0, 1, hashes).unwrap();
            assert_has_type(proof.to_clarity_value(), PROOF_TYPE.clone().into());
        }
    }

    fn recipient() -> PrincipalData {
        PrincipalData::Standard(StandardPrincipalData::transient())
    }

    fn settlement() -> SettlementData {
        let deposit = SettledDeposit {
            outpoint: OutPoint::new(Txid::from_byte_array([1; 32]), 2),
            amount: 100_000,
            recipient: recipient(),
        };
        SettlementData::new(vec![deposit], vec![5]).unwrap()
    }

    /// A settlement that uses every field, shared with
    /// `contracts/tests/sbtc-settlement.test.ts` so that both sides agree
    /// on its serialization and commitment.
    #[test]
    fn cross_check_serialization() {
        let address = "ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM";
        let deposit = SettledDeposit {
            outpoint: OutPoint::new(Txid::from_byte_array([1; 32]), 2),
            amount: 100_000,
            recipient: PrincipalData::parse(address).unwrap(),
        };
        let data = SettlementData::new(vec![deposit], vec![5, 6]).unwrap();
        println!("serialized: {}", hex::encode(data.serialize()));
        assert_eq!(hex::encode(data.commitment()), CROSS_CHECK_COMMITMENT);
    }

    const CROSS_CHECK_COMMITMENT: &str =
        "5ddcdfa750ca5af1efbedcfb1c37edf663800eb2b6d1480cf95894002e4fcb8f";

    #[test]
    fn op_return_round_trips_the_commitment() {
        let data = settlement();
        let ids = BitmapSegmenter.package(&[5]).unwrap().encode();

        let script = data.op_return_script(*b"SB", &ids).unwrap();
        let expected = SettlementOpReturn {
            commitment: data.commitment(),
            withdrawal_ids: vec![5],
        };
        assert_eq!(SettlementOpReturn::parse(&script), Some(expected));

        // Without withdrawals there are no IDs after the commitment.
        let script = data.op_return_script(*b"SB", &[]).unwrap();
        assert_eq!(script.len(), 2 + SETTLEMENT_OP_RETURN_HEADER_SIZE);
        let parsed = SettlementOpReturn::parse(&script).unwrap();
        assert!(parsed.withdrawal_ids.is_empty());
    }

    /// Changing any field changes the commitment.
    #[test]
    fn commitment_binds_every_field() {
        let base = settlement().commitment();
        let deposit = settlement().deposits()[0].clone();
        let changed = [
            SettlementData::new(vec![deposit.clone()], vec![6]),
            SettlementData::new(
                vec![SettledDeposit {
                    amount: deposit.amount + 1,
                    ..deposit.clone()
                }],
                vec![5],
            ),
            SettlementData::new(
                vec![SettledDeposit {
                    outpoint: OutPoint { vout: 3, ..deposit.outpoint },
                    ..deposit.clone()
                }],
                vec![5],
            ),
            SettlementData::new(
                vec![SettledDeposit {
                    recipient: PrincipalData::parse("ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM")
                        .unwrap(),
                    ..deposit
                }],
                vec![5],
            ),
        ];
        for data in changed {
            assert_ne!(data.unwrap().commitment(), base);
        }
    }

    /// The Clarity tuple serializes its fields in name order, as
    /// `to-consensus-buff?` does.
    #[test]
    fn serialization_starts_with_the_tuple_header() {
        let bytes = settlement().serialize();
        // 0x0c is the tuple type prefix, followed by a 4-byte field count.
        assert_eq!(&bytes[..5], &[0x0c, 0, 0, 0, 2]);
        // The first field in name order is "deposits".
        assert_eq!(&bytes[5..14], b"\x08deposits");
    }

    #[test]
    fn limits_are_enforced() {
        let withdrawals = vec![1; MAX_SETTLEMENT_WITHDRAWALS + 1];
        assert!(matches!(
            SettlementData::new(Vec::new(), withdrawals),
            Err(Error::TooManySettledWithdrawals(count)) if count == MAX_SETTLEMENT_WITHDRAWALS + 1
        ));
    }

    /// A sweep with one deposit and one withdrawal, committing to
    /// `settlement`, and the outputs its inputs spend.
    fn sweep(settlement: &SettlementData) -> (Transaction, Vec<TxOut>) {
        let deposit = &settlement.deposits()[0];
        let input = |outpoint| TxIn {
            previous_output: outpoint,
            witness: Witness::from_slice(&[[7; 64]]),
            ..Default::default()
        };
        let output = |sats| TxOut {
            value: Amount::from_sat(sats),
            script_pubkey: ScriptBuf::new(),
        };
        let ids = BitmapSegmenter
            .package(settlement.withdrawals())
            .unwrap()
            .encode();
        let op_return = TxOut {
            value: Amount::ZERO,
            script_pubkey: settlement.op_return_script(*b"SB", &ids).unwrap(),
        };
        let sweep = Transaction {
            version: transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![
                input(OutPoint::new(Txid::from_byte_array([9; 32]), 0)),
                input(deposit.outpoint),
            ],
            output: vec![output(1_000_000), op_return, output(40_000)],
        };
        let prevouts = vec![output(950_000), output(deposit.amount)];
        (sweep, prevouts)
    }

    /// The arguments built from a confirmed sweep take the deposit amounts
    /// from the spent outputs and the withdrawal IDs from the
    /// `OP_RETURN`, and drop the witness data.
    #[test]
    fn settle_args_from_a_sweep() {
        let expected = settlement();
        let (tx, prevouts) = sweep(&expected);
        let txid = tx.compute_txid();
        let mut txdata = filler(4);
        txdata.insert(2, tx.clone());
        let block = block(txdata);
        let merkle_block = MerkleBlock::from_block_with_predicate(&block, |t| t == &txid);
        let deposit = &expected.deposits()[0];
        let recipients = HashMap::from([(deposit.outpoint, deposit.recipient.clone())]);

        let args = SettleArgs::from_sweep(&tx, &prevouts, &recipients, &merkle_block, 7).unwrap();
        assert_eq!(args.settlement(), &expected);
        assert_eq!(args.txid(), txid);
        assert_eq!(args.signers_input(), tx.input[0].previous_output);
        assert_eq!(args.proof().tx_index(), 2);
        assert!(
            args.sweep()
                .input
                .iter()
                .all(|input| input.witness.is_empty())
        );
        assert_eq!(args.to_clarity_values().len(), 5);

        // The recipients are not on chain, so the caller supplies them.
        let missing = SettleArgs::from_sweep(&tx, &prevouts, &HashMap::new(), &merkle_block, 7);
        assert!(matches!(
            missing,
            Err(Error::MissingDepositRecipient(outpoint)) if outpoint == deposit.outpoint
        ));

        // A wrong amount does not match the commitment.
        let mut wrong = prevouts.clone();
        wrong[1].value += Amount::from_sat(1);
        let mismatch = SettleArgs::from_sweep(&tx, &wrong, &recipients, &merkle_block, 7);
        assert!(matches!(
            mismatch,
            Err(Error::SettlementCommitmentMismatch(id)) if id == txid
        ));
    }

    /// The arguments from their parts must match the sweep's commitment.
    #[test]
    fn settle_args_check_the_commitment() {
        let expected = settlement();
        let (tx, _) = sweep(&expected);
        let txid = tx.compute_txid();
        let block = block(vec![tx.clone()]);
        let merkle_block = MerkleBlock::from_block_with_predicate(&block, |t| t == &txid);
        let proof = SettlementProof::from_merkle_block(&merkle_block, &txid).unwrap();

        let args = SettleArgs::new(proof.clone(), 7, tx.clone(), expected).unwrap();
        assert_eq!(args.height(), 7);

        let other = SettlementData::new(Vec::new(), vec![5]).unwrap();
        assert!(matches!(
            SettleArgs::new(proof, 7, tx, other),
            Err(Error::SettlementCommitmentMismatch(id)) if id == txid
        ));
    }
}
