//! Settlement data: what Stacks should do because of a sweep.
//!
//! Each sweep's `OP_RETURN` commits to its settlement data with the SHA-256
//! of the data's Clarity consensus serialization, which is what Clarity's
//! `to-consensus-buff?` gives. `sbtc-settlement` checks the commitment and
//! applies the data.
//!
//! See `contracts/SETTLEMENT.md` for the contract side.

use bitcoin::MerkleBlock;
use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use bitcoin::TxMerkleNode;
use bitcoin::Txid;
use bitcoin::hashes::Hash as _;
use bitcoin::hashes::HashEngine as _;
use bitcoin::hashes::sha256;
use bitcoin::hashes::sha256d;
use bitcoin::opcodes::all::OP_RETURN;
use bitcoin::script::Instruction;
use bitcoin::script::PushBytesBuf;
use bitcoin::secp256k1::PublicKey;
use clarity::vm::ClarityName;
use clarity::vm::errors::Error as ClarityError;
use clarity::vm::types::PrincipalData;
use clarity::vm::types::TupleData;
use clarity::vm::types::Value;

use crate::custody::CUSTODY_PACKAGE_POSITIONS;
use crate::error::Error;

/// The `OP_RETURN` version byte that marks a settlement commitment.
pub const SETTLEMENT_OP_RETURN_VERSION: u8 = 3;

/// The most sweeps in a package.
pub const MAX_SETTLEMENT_PACKAGE_COUNT: usize = CUSTODY_PACKAGE_POSITIONS;

/// The most deposits one sweep can settle. It matches the `deposits` list
/// size in `sbtc-settlement`.
pub const MAX_SETTLEMENT_DEPOSITS: usize = 50;

/// The most withdrawals one sweep can settle. It matches the
/// `withdrawals` list size in `sbtc-settlement`.
pub const MAX_SETTLEMENT_WITHDRAWALS: usize = 100;

/// The most role changes one sweep can make, from `set-roles` in
/// `settle`.
pub const MAX_SETTLEMENT_ROLE_CHANGES: usize = 3;

/// The longest token name, in bytes, from `(string-ascii 32)` in
/// `settle`.
pub const MAX_TOKEN_NAME_LENGTH: usize = 32;

/// The longest token symbol, in bytes, from `(string-ascii 10)` in
/// `settle`.
pub const MAX_TOKEN_SYMBOL_LENGTH: usize = 10;

/// The longest token URI, in characters, from `(string-utf8 256)` in
/// `settle`.
pub const MAX_TOKEN_URI_LENGTH: usize = 256;

/// The most keys a signer set can have, from `new-keys` in the registry's
/// `rotate-keys`.
pub const MAX_SIGNER_SET_SIZE: usize = 128;

/// A role in the sBTC registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtocolRole {
    /// The contract that governs the protocol.
    Governance,
    /// The contract that mints deposits.
    Deposit,
    /// The contract that handles withdrawals.
    Withdrawal,
}

impl ProtocolRole {
    /// The role's byte in the registry.
    pub fn to_byte(self) -> u8 {
        match self {
            Self::Governance => 0x00,
            Self::Deposit => 0x01,
            Self::Withdrawal => 0x02,
        }
    }
}

/// A deposit that a sweep mints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettledDeposit {
    /// The deposit's outpoint, which the sweep spends.
    pub outpoint: OutPoint,
    /// The deposit's amount: the value of its outpoint. The contract
    /// mints this less the deposit's share of the sweep's fee.
    pub amount: u64,
    /// The principal to mint to.
    pub recipient: PrincipalData,
}

/// A signer-set rotation that a sweep authorizes, which `settle` applies
/// through the registry's `rotate-keys`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRotation {
    /// The new signers' public keys, in the order the registry stores
    /// them. The new multisig principal depends on this order.
    pub new_keys: Vec<PublicKey>,
    /// The number of signatures the new multisig principal requires.
    pub signatures_required: u16,
    /// The registry's aggregate-key field for this rotation. The registry
    /// refuses a value it has seen before.
    pub aggregate_key: [u8; 33],
}

impl KeyRotation {
    /// Check the limits that the registry and `settle` impose: more than
    /// one key, at most [`MAX_SIGNER_SET_SIZE`], and a threshold of more
    /// than half of them.
    pub fn validate(&self) -> Result<(), Error> {
        let keys = self.new_keys.len();
        let threshold = usize::from(self.signatures_required);
        if !(2..=MAX_SIGNER_SET_SIZE).contains(&keys) || threshold <= keys / 2 || threshold > keys {
            return Err(Error::InvalidKeyRotation {
                keys,
                signatures_required: self.signatures_required,
            });
        }
        Ok(())
    }
}

/// Protocol changes that a sweep authorizes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdminActions {
    /// Registry roles to move to new contracts.
    pub set_roles: Vec<(ProtocolRole, PrincipalData)>,
    /// A new sBTC token name.
    pub token_name: Option<String>,
    /// A new sBTC token symbol.
    pub token_symbol: Option<String>,
    /// A new sBTC token URI. The outer option says whether to change the
    /// URI and the inner one is the new URI, so `Some(None)` removes it.
    /// This mirrors `settle`, whose `token-uri` is
    /// `(optional (optional (string-utf8 256)))`.
    pub token_uri: Option<Option<String>>,
    /// A new signer set. `settle` skips it when the registry already
    /// holds these keys and threshold, so every sweep of a package can
    /// carry it.
    pub rotate_keys: Option<KeyRotation>,
}

impl AdminActions {
    /// Check the limits that the types of `settle`'s `actions` impose.
    pub fn validate(&self) -> Result<(), Error> {
        let invalid = |text: &str, max: usize| !text.is_ascii() || text.len() > max;
        if self.set_roles.len() > MAX_SETTLEMENT_ROLE_CHANGES {
            return Err(Error::TooManyRoleChanges(self.set_roles.len()));
        }
        if let Some(name) = &self.token_name
            && invalid(name, MAX_TOKEN_NAME_LENGTH)
        {
            return Err(Error::InvalidTokenName(name.clone()));
        }
        if let Some(symbol) = &self.token_symbol
            && invalid(symbol, MAX_TOKEN_SYMBOL_LENGTH)
        {
            return Err(Error::InvalidTokenSymbol(symbol.clone()));
        }
        if let Some(Some(uri)) = &self.token_uri {
            let length = uri.chars().count();
            if length > MAX_TOKEN_URI_LENGTH {
                return Err(Error::TokenUriTooLong(length));
            }
        }
        if let Some(rotation) = &self.rotate_keys {
            rotation.validate()?;
        }
        Ok(())
    }

    /// Whether this holds no actions.
    pub fn is_empty(&self) -> bool {
        self == &Self::default()
    }
}

/// Everything Stacks should do because of a sweep.
///
/// Deposits are in the order of the sweep's inputs after input 0, and
/// withdrawals in the order of its outputs after output 1. The contract
/// computes each request's fee from the sweep, so the data holds none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettlementData {
    /// The deposits the sweep mints.
    pub deposits: Vec<SettledDeposit>,
    /// The IDs of the withdrawal requests the sweep pays.
    pub withdrawals: Vec<u64>,
    /// The protocol changes the sweep authorizes.
    pub actions: AdminActions,
}

fn name(name: &str) -> ClarityName {
    ClarityName::try_from(name.to_string()).expect("static clarity names are valid")
}

fn clarity_error(error: ClarityError) -> Error {
    Error::SettlementClarityValue(Box::new(error))
}

fn tuple(fields: Vec<(&str, Value)>) -> Result<Value, Error> {
    let fields = fields
        .into_iter()
        .map(|(key, value)| (name(key), value))
        .collect();
    TupleData::from_data(fields)
        .map(Value::Tuple)
        .map_err(clarity_error)
}

fn list(items: Vec<Value>) -> Result<Value, Error> {
    Value::cons_list_unsanitized(items).map_err(clarity_error)
}

fn buff(bytes: &[u8]) -> Result<Value, Error> {
    Value::buff_from(bytes.to_vec()).map_err(clarity_error)
}

fn optional(value: Option<Value>) -> Result<Value, Error> {
    match value {
        Some(value) => Value::some(value).map_err(clarity_error),
        None => Ok(Value::none()),
    }
}

/// Return a txid's bytes in the order Stacks uses, which is the reverse
/// of the order Bitcoin hashes.
pub fn txid_stacks_bytes(txid: &bitcoin::Txid) -> [u8; 32] {
    let mut bytes = txid.to_byte_array();
    bytes.reverse();
    bytes
}

impl SettlementData {
    /// Check the limits that the types of `settle`'s `settlement`
    /// argument impose. A sweep whose data breaks them could never settle.
    pub fn validate(&self) -> Result<(), Error> {
        if self.deposits.len() > MAX_SETTLEMENT_DEPOSITS {
            return Err(Error::TooManySettledDeposits(self.deposits.len()));
        }
        if self.withdrawals.len() > MAX_SETTLEMENT_WITHDRAWALS {
            return Err(Error::TooManySettledWithdrawals(self.withdrawals.len()));
        }
        self.actions.validate()
    }

    /// The settlement data as the Clarity value that `settle` takes.
    pub fn to_clarity_value(&self) -> Result<Value, Error> {
        self.validate()?;

        let deposits = self
            .deposits
            .iter()
            .map(|deposit| {
                tuple(vec![
                    ("txid", buff(&txid_stacks_bytes(&deposit.outpoint.txid))?),
                    ("vout-index", Value::UInt(deposit.outpoint.vout.into())),
                    ("amount", Value::UInt(deposit.amount.into())),
                    ("recipient", Value::Principal(deposit.recipient.clone())),
                ])
            })
            .collect::<Result<Vec<_>, _>>()?;

        let withdrawals = self
            .withdrawals
            .iter()
            .map(|request_id| Value::UInt((*request_id).into()))
            .collect();

        let set_roles = self
            .actions
            .set_roles
            .iter()
            .map(|(role, contract)| {
                tuple(vec![
                    ("role", buff(&[role.to_byte()])?),
                    ("contract", Value::Principal(contract.clone())),
                ])
            })
            .collect::<Result<Vec<_>, _>>()?;

        let ascii = |text: &Option<String>| -> Result<Value, Error> {
            let value = text
                .as_ref()
                .map(|text| Value::string_ascii_from_bytes(text.as_bytes().to_vec()))
                .transpose()
                .map_err(clarity_error)?;
            optional(value)
        };
        let token_uri = match &self.actions.token_uri {
            None => Value::none(),
            Some(uri) => {
                let inner = uri
                    .as_ref()
                    .map(|uri| Value::string_utf8_from_bytes(uri.as_bytes().to_vec()))
                    .transpose()
                    .map_err(clarity_error)?;
                optional(Some(optional(inner)?))?
            }
        };
        let rotate_keys = match &self.actions.rotate_keys {
            None => None,
            Some(rotation) => {
                let new_keys = rotation
                    .new_keys
                    .iter()
                    .map(|key| buff(&key.serialize()))
                    .collect::<Result<Vec<_>, _>>()?;
                Some(tuple(vec![
                    ("new-keys", list(new_keys)?),
                    ("new-aggregate-pubkey", buff(&rotation.aggregate_key)?),
                    (
                        "new-signature-threshold",
                        Value::UInt(rotation.signatures_required.into()),
                    ),
                ])?)
            }
        };
        let actions = tuple(vec![
            ("set-roles", list(set_roles)?),
            ("token-name", ascii(&self.actions.token_name)?),
            ("token-symbol", ascii(&self.actions.token_symbol)?),
            ("token-uri", token_uri),
            ("rotate-keys", optional(rotate_keys)?),
        ])?;

        tuple(vec![
            ("deposits", list(deposits)?),
            ("withdrawals", list(withdrawals)?),
            ("actions", actions),
        ])
    }

    /// Return the data's Clarity consensus serialization, which is the
    /// `settlement` argument of `settle`.
    pub fn serialize(&self) -> Result<Vec<u8>, Error> {
        self.to_clarity_value()?
            .serialize_to_vec()
            .map_err(|error| Error::SettlementSerialization(Box::new(error)))
    }

    /// Return the SHA-256 commitment to this settlement data, which a
    /// sweep's `OP_RETURN` carries.
    pub fn commitment(&self) -> Result<[u8; 32], Error> {
        let bytes = self.serialize()?;
        Ok(sha256::Hash::hash(&bytes).to_byte_array())
    }

    /// The sweep's `OP_RETURN` script: the magic bytes, the version byte,
    /// the sweep's package position and count, the commitment, and then
    /// `withdrawal_ids`, the encoded IDs of the withdrawals that the
    /// sweep pays.
    pub fn op_return_script(
        &self,
        magic_bytes: [u8; 2],
        package: PackagePosition,
        withdrawal_ids: &[u8],
    ) -> Result<ScriptBuf, Error> {
        let mut data = Vec::with_capacity(SETTLEMENT_OP_RETURN_HEADER_SIZE + withdrawal_ids.len());
        data.extend_from_slice(&magic_bytes);
        data.push(SETTLEMENT_OP_RETURN_VERSION);
        data.push(package.position);
        data.push(package.count);
        data.extend_from_slice(&self.commitment()?);
        data.extend_from_slice(withdrawal_ids);
        let data = PushBytesBuf::try_from(data).map_err(Error::SettlementOpReturnData)?;
        Ok(ScriptBuf::new_op_return(data))
    }
}

/// The size of the data in a settlement `OP_RETURN` before the withdrawal
/// IDs: two magic bytes, the version byte, the package position and
/// count, and the commitment.
pub const SETTLEMENT_OP_RETURN_HEADER_SIZE: usize = 37;

/// A sweep's position in its package of chained sweeps, and the number of
/// sweeps in the package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackagePosition {
    /// The sweep's position in its package, starting at 0.
    position: u8,
    /// The number of sweeps in the package.
    count: u8,
}

impl PackagePosition {
    /// The sweep at `position` of a package of `count` sweeps. Fails
    /// unless `position < count <= MAX_SETTLEMENT_PACKAGE_COUNT`.
    pub fn new(position: usize, count: usize) -> Result<Self, Error> {
        let error = || Error::InvalidPackagePosition { position, count };
        if position >= count || count > MAX_SETTLEMENT_PACKAGE_COUNT {
            return Err(error());
        }
        Ok(Self {
            position: u8::try_from(position).map_err(|_| error())?,
            count: u8::try_from(count).map_err(|_| error())?,
        })
    }

    /// The sweep's position in its package, starting at 0.
    pub fn position(&self) -> u8 {
        self.position
    }

    /// The number of sweeps in the package.
    pub fn count(&self) -> u8 {
        self.count
    }
}

/// Read the package position and the commitment from a settlement
/// `OP_RETURN` script.
pub fn parse_op_return(script: &bitcoin::Script) -> Option<(PackagePosition, [u8; 32])> {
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
    let [
        _,
        _,
        SETTLEMENT_OP_RETURN_VERSION,
        position,
        count,
        rest @ ..,
    ] = data.as_bytes()
    else {
        return None;
    };
    let package = PackagePosition::new(usize::from(*position), usize::from(*count)).ok()?;
    let commitment = rest.get(..32)?.try_into().ok()?;
    Some((package, commitment))
}

/// The inclusion proof of a transaction, in the form `settle` takes.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct SettlementProof {
    /// The 80-byte header of the block that confirmed the transaction.
    pub header: [u8; 80],
    /// The transaction's position in the block.
    pub tx_index: u32,
    /// The number of transactions in the block, which fixes the shape of
    /// its merkle tree.
    pub tx_count: u32,
    /// The merkle branch from the txid to the header's merkle root, leaf
    /// to root, each hash in the byte order Bitcoin hashes it.
    pub hashes: Vec<[u8; 32]>,
}

/// The most merkle branch hashes `settle` takes, enough for blocks of up
/// to 2^24 transactions.
pub const MAX_MERKLE_BRANCH_LENGTH: usize = 24;

impl SettlementProof {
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
            .collect::<Option<Vec<_>>>()
            .ok_or(Error::InvalidMerkleProof(*txid))?;
        if hashes.len() > MAX_MERKLE_BRANCH_LENGTH {
            return Err(Error::InvalidMerkleProof(*txid));
        }

        let proof = Self {
            header: bitcoin::consensus::serialize(&merkle_block.header)
                .try_into()
                .map_err(|_| Error::InvalidMerkleProof(*txid))?,
            tx_index,
            tx_count: num_transactions,
            hashes,
        };
        let root = proof.merkle_root(txid);
        if root != merkle_block.header.merkle_root.to_byte_array() {
            return Err(Error::InvalidMerkleProof(*txid));
        }
        Ok(proof)
    }

    /// Compute the merkle root that this proof gives for `txid`, the way
    /// Clarity's `verify-merkle-proof` does.
    pub fn merkle_root(&self, txid: &Txid) -> [u8; 32] {
        let mut node = txid.to_byte_array();
        for (level, sibling) in self.hashes.iter().enumerate() {
            let mut engine = sha256d::Hash::engine();
            if (self.tx_index >> level) & 1 == 0 {
                engine.input(&node);
                engine.input(sibling);
            } else {
                engine.input(sibling);
                engine.input(&node);
            }
            node = sha256d::Hash::from_engine(engine).to_byte_array();
        }
        node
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
    use bitcoin::Txid;
    use clarity::vm::types::StandardPrincipalData;

    use super::*;

    use bitcoin::Block;
    use bitcoin::Transaction;
    use bitcoin::block::Header;
    use bitcoin::block::Version;
    use bitcoin::transaction;
    use test_case::test_case;

    fn block(num_transactions: u32) -> Block {
        let txdata: Vec<Transaction> = (0..num_transactions)
            .map(|n| Transaction {
                version: transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::from_consensus(n),
                input: Vec::new(),
                output: Vec::new(),
            })
            .collect();
        let mut block = Block {
            header: Header {
                version: Version::TWO,
                prev_blockhash: bitcoin::BlockHash::all_zeros(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 0,
                bits: bitcoin::CompactTarget::from_consensus(0),
                nonce: 0,
            },
            txdata,
        };
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        block
    }

    /// The proof read from a `gettxoutproof`-style merkle block gives the
    /// header's root for every transaction of blocks of many sizes,
    /// including the odd widths where Bitcoin duplicates a node.
    #[test]
    fn merkle_branch_from_merkle_block() {
        for num_transactions in [1, 2, 3, 4, 5, 7, 8, 9, 13, 16, 17, 100] {
            let block = block(num_transactions);
            for tx in &block.txdata {
                let txid = tx.compute_txid();
                let merkle_block = MerkleBlock::from_block_with_predicate(&block, |t| t == &txid);
                let proof = SettlementProof::from_merkle_block(&merkle_block, &txid).unwrap();

                let index = block.txdata.iter().position(|t| t == tx).unwrap();
                assert_eq!(proof.tx_index as usize, index);
                assert_eq!(
                    proof.merkle_root(&txid),
                    block.header.merkle_root.to_byte_array()
                );
                assert_eq!(
                    proof.header.to_vec(),
                    bitcoin::consensus::serialize(&block.header)
                );
            }
        }
    }

    #[test]
    fn merkle_branch_rejects_other_txids() {
        let block = block(6);
        let txid = block.txdata[2].compute_txid();
        let merkle_block = MerkleBlock::from_block_with_predicate(&block, |t| t == &txid);
        let other = block.txdata[3].compute_txid();
        assert!(matches!(
            SettlementProof::from_merkle_block(&merkle_block, &other),
            Err(Error::InvalidMerkleProof(txid)) if txid == other
        ));
    }

    fn settlement() -> SettlementData {
        SettlementData {
            deposits: vec![SettledDeposit {
                outpoint: OutPoint::new(Txid::from_byte_array([1; 32]), 2),
                amount: 100_000,
                recipient: PrincipalData::Standard(StandardPrincipalData::transient()),
            }],
            withdrawals: vec![5],
            actions: AdminActions::default(),
        }
    }

    /// A settlement that uses every field, shared with
    /// `contracts/tests/sbtc-settlement.test.ts` so that both sides agree
    /// on its serialization and commitment.
    fn cross_check_settlement() -> SettlementData {
        let address = "ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM";
        SettlementData {
            deposits: vec![SettledDeposit {
                outpoint: OutPoint::new(Txid::from_byte_array([1; 32]), 2),
                amount: 100_000,
                recipient: PrincipalData::parse(address).unwrap(),
            }],
            withdrawals: vec![5, 6],
            actions: AdminActions {
                set_roles: vec![(
                    ProtocolRole::Deposit,
                    PrincipalData::parse(&format!("{address}.sbtc-settlement-deposit")).unwrap(),
                )],
                token_name: Some("sBTC".to_string()),
                token_symbol: Some("sBTC".to_string()),
                token_uri: Some(Some("https://example.com/sbtc.json".to_string())),
                rotate_keys: Some(KeyRotation {
                    new_keys: vec![cross_check_key(2), cross_check_key(3)],
                    signatures_required: 2,
                    aggregate_key: [4; 33],
                }),
            },
        }
    }

    /// The public key of a secret key made of `byte`, as in
    /// `contracts/tests/sbtc-settlement.test.ts`.
    fn cross_check_key(byte: u8) -> PublicKey {
        let secret = bitcoin::secp256k1::SecretKey::from_slice(&[byte; 32]).unwrap();
        PublicKey::from_secret_key(bitcoin::secp256k1::SECP256K1, &secret)
    }

    #[test]
    fn cross_check_serialization() {
        let data = cross_check_settlement();
        let serialized = hex::encode(data.serialize().unwrap());
        let commitment = hex::encode(data.commitment().unwrap());
        println!("serialized: {serialized}");
        println!("commitment: {commitment}");
        assert_eq!(commitment, CROSS_CHECK_COMMITMENT);
    }

    const CROSS_CHECK_COMMITMENT: &str =
        "cf46a8d2858f905cae8fa7687a86da1ee8fa1a3354ccd4eabb8174be6351318a";

    #[test]
    fn op_return_round_trips_the_package_and_commitment() {
        let data = settlement();
        let package = PackagePosition::new(3, 25).unwrap();
        let expected = Some((package, data.commitment().unwrap()));

        let script = data.op_return_script(*b"SB", package, &[]).unwrap();
        assert_eq!(script.len(), 2 + SETTLEMENT_OP_RETURN_HEADER_SIZE);
        assert_eq!(script.as_bytes()[5..7], [3, 25]);
        assert_eq!(parse_op_return(&script), expected);

        // With more than 75 bytes of data the push is an OP_PUSHDATA1.
        let script = data.op_return_script(*b"SB", package, &[7; 43]).unwrap();
        assert_eq!(script.as_bytes()[..3], [0x6a, 0x4c, 80]);
        assert_eq!(parse_op_return(&script), expected);
    }

    #[test_case(0, 1, true; "a package of one")]
    #[test_case(24, 25, true; "the last of the largest package")]
    #[test_case(0, 0, false; "an empty package")]
    #[test_case(1, 1, false; "past the end")]
    #[test_case(0, 26, false; "too many sweeps")]
    fn package_positions(position: usize, count: usize, valid: bool) {
        assert_eq!(PackagePosition::new(position, count).is_ok(), valid);
    }

    /// Admin actions that `settle`'s types cannot hold are rejected.
    #[test]
    fn admin_actions_respect_the_contract_types() {
        let at_limits = AdminActions {
            set_roles: Vec::new(),
            token_name: Some("n".repeat(MAX_TOKEN_NAME_LENGTH)),
            token_symbol: Some("s".repeat(MAX_TOKEN_SYMBOL_LENGTH)),
            token_uri: Some(Some("\u{e9}".repeat(MAX_TOKEN_URI_LENGTH))),
            rotate_keys: None,
        };
        at_limits.validate().unwrap();

        let long_name = AdminActions {
            token_name: Some("n".repeat(MAX_TOKEN_NAME_LENGTH + 1)),
            ..at_limits.clone()
        };
        let long_symbol = AdminActions {
            token_symbol: Some("s".repeat(MAX_TOKEN_SYMBOL_LENGTH + 1)),
            ..at_limits.clone()
        };
        let non_ascii = AdminActions {
            token_name: Some("\u{e9}".to_string()),
            ..at_limits.clone()
        };
        let long_uri = AdminActions {
            token_uri: Some(Some("u".repeat(MAX_TOKEN_URI_LENGTH + 1))),
            ..at_limits.clone()
        };
        assert!(matches!(
            long_name.validate(),
            Err(Error::InvalidTokenName(_))
        ));
        assert!(matches!(
            long_symbol.validate(),
            Err(Error::InvalidTokenSymbol(_))
        ));
        assert!(matches!(
            non_ascii.validate(),
            Err(Error::InvalidTokenName(_))
        ));
        assert!(matches!(
            long_uri.validate(),
            Err(Error::TokenUriTooLong(length)) if length == MAX_TOKEN_URI_LENGTH + 1
        ));
    }

    /// Changing any field changes the commitment.
    #[test]
    fn commitment_binds_every_field() {
        let base = settlement().commitment().unwrap();

        let mut data = settlement();
        data.withdrawals[0] += 1;
        assert_ne!(data.commitment().unwrap(), base);

        let mut data = settlement();
        data.deposits[0].amount += 1;
        assert_ne!(data.commitment().unwrap(), base);

        let mut data = settlement();
        data.actions.token_uri = Some(None);
        assert_ne!(data.commitment().unwrap(), base);

        let mut data = settlement();
        data.actions.rotate_keys = Some(rotation(2, 2));
        let rotated = data.commitment().unwrap();
        assert_ne!(rotated, base);

        data.actions.rotate_keys = Some(KeyRotation {
            aggregate_key: [5; 33],
            ..rotation(2, 2)
        });
        assert_ne!(data.commitment().unwrap(), rotated);
    }

    fn rotation(keys: u8, signatures_required: u16) -> KeyRotation {
        KeyRotation {
            new_keys: (1..=keys).map(cross_check_key).collect(),
            signatures_required,
            aggregate_key: [4; 33],
        }
    }

    #[test_case(2, 2, true; "two of two")]
    #[test_case(3, 2, true; "two of three")]
    #[test_case(1, 1, false; "a single key")]
    #[test_case(4, 2, false; "half of the keys")]
    #[test_case(3, 4, false; "more signatures than keys")]
    fn key_rotations_respect_the_registry(keys: u8, signatures_required: u16, valid: bool) {
        assert_eq!(
            rotation(keys, signatures_required).validate().is_ok(),
            valid
        );
    }

    /// The Clarity tuple serializes its fields in name order, as
    /// `to-consensus-buff?` does.
    #[test]
    fn serialization_starts_with_the_tuple_header() {
        let bytes = settlement()
            .to_clarity_value()
            .unwrap()
            .serialize_to_vec()
            .unwrap();
        // 0x0c is the tuple type prefix, followed by a 4-byte field count.
        assert_eq!(&bytes[..5], &[0x0c, 0, 0, 0, 3]);
        // The first field in name order is "actions".
        assert_eq!(&bytes[5..13], b"\x07actions");
    }

    #[test]
    fn limits_are_enforced() {
        let mut data = settlement();
        data.withdrawals = vec![1; MAX_SETTLEMENT_WITHDRAWALS + 1];
        assert!(matches!(
            data.commitment(),
            Err(Error::TooManySettledWithdrawals(count)) if count == MAX_SETTLEMENT_WITHDRAWALS + 1
        ));
    }
}
