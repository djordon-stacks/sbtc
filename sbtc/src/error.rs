//! Top-level error type for the sbtc library
//!

use bitcoin::OutPoint;
use bitcoin::ScriptBuf;
use bitcoin::Txid;

/// Errors
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A merkle block does not prove the inclusion of exactly the given
    /// transaction.
    #[error("the merkle block does not prove the inclusion of transaction {0}")]
    InvalidMerkleProof(bitcoin::Txid),
    /// A v2 deposit request did not include its recipient.
    #[error("v2 deposit request is missing the recipient")]
    MissingV2DepositRecipient,
    /// A v2 deposit request did not include its maximum fee.
    #[error("v2 deposit request is missing the maximum fee")]
    MissingV2DepositMaxFee,
    /// A v2 deposit script did not start with the expected canonical prefix.
    #[error("invalid v2 deposit prefix: expected {expected}, got {actual}")]
    InvalidDepositPrefix {
        /// The prefix supplied by the deposit script.
        actual: ScriptBuf,
        /// The canonical prefix implied by the recipient and maximum fee.
        expected: ScriptBuf,
    },
    /// The v2 signing threshold is invalid for the number of signers.
    #[error("invalid v2 deposit threshold {signatures_required} for {signer_count} signers")]
    InvalidDepositThreshold {
        /// The requested signing threshold.
        signatures_required: u16,
        /// The number of distinct signing keys.
        signer_count: usize,
    },
    /// A v2 signer key set contains more keys than the protocol supports.
    #[error("v2 signer key set contains {signer_count} keys; the maximum is {max_signers}")]
    TooManySignerKeys {
        /// The number of distinct signing keys supplied.
        signer_count: usize,
        /// The maximum supported number of signing keys.
        max_signers: usize,
    },
    /// A custody key set has an invalid threshold for its number of keys.
    #[error("invalid custody threshold {signatures_required} for {signer_count} keys")]
    InvalidCustodyThreshold {
        /// The requested signing threshold.
        signatures_required: u16,
        /// The number of keys in the set.
        signer_count: usize,
    },
    /// A custody key set contains the same key twice.
    #[error("custody key set contains a duplicate key")]
    DuplicateCustodyKey,
    /// A custody signing script did not have the canonical form.
    #[error("invalid custody signing script")]
    InvalidCustodyScript,
    /// BIP32 derivation failed.
    #[error("BIP32 derivation failed: {0}")]
    Bip32(#[source] bitcoin::bip32::Error),
    /// A custody key announcement carried an invalid proof of possession.
    #[error("invalid proof of possession for custody key {0}")]
    InvalidProofOfPossession(secp256k1::PublicKey),
    /// A custody key announcement was not signed by the announcing signer.
    #[error("invalid announcement signature from signer {0}")]
    InvalidAnnouncementSignature(secp256k1::PublicKey),
    /// Settlement data has more deposits than `settle` takes.
    #[error("settlement data has {0} deposits, more than the {max} that settle takes", max = crate::settlement::MAX_SETTLEMENT_DEPOSITS)]
    TooManySettledDeposits(usize),
    /// Settlement data has more withdrawals than `settle` takes.
    #[error("settlement data has {0} withdrawals, more than the {max} that settle takes", max = crate::settlement::MAX_SETTLEMENT_WITHDRAWALS)]
    TooManySettledWithdrawals(usize),
    /// Admin actions move more roles than `settle` takes.
    #[error("admin actions move {0} roles, more than the {max} that settle takes", max = crate::settlement::MAX_SETTLEMENT_ROLE_CHANGES)]
    TooManyRoleChanges(usize),
    /// A new token name is not ASCII or is longer than `settle` takes.
    #[error("token name {0:?} is not ASCII or is longer than {max} bytes", max = crate::settlement::MAX_TOKEN_NAME_LENGTH)]
    InvalidTokenName(String),
    /// A new token symbol is not ASCII or is longer than `settle` takes.
    #[error("token symbol {0:?} is not ASCII or is longer than {max} bytes", max = crate::settlement::MAX_TOKEN_SYMBOL_LENGTH)]
    InvalidTokenSymbol(String),
    /// A new token URI is longer than `settle` takes.
    #[error("token URI has {0} characters, more than {max}", max = crate::settlement::MAX_TOKEN_URI_LENGTH)]
    TokenUriTooLong(usize),
    /// A key rotation has too few or too many keys, or a threshold that
    /// is not more than half of them.
    #[error("key rotation to {signatures_required} of {keys} keys is invalid")]
    InvalidKeyRotation {
        /// The number of keys in the new set.
        keys: usize,
        /// The new set's threshold.
        signatures_required: u16,
    },
    /// Settlement data that passed validation could not be built as a
    /// Clarity value.
    #[error("could not build the settlement data as a Clarity value: {0}")]
    SettlementClarityValue(#[source] Box<clarity::vm::errors::Error>),
    /// The settlement data's Clarity value could not be serialized.
    #[error("could not serialize the settlement data: {0:?}")]
    SettlementSerialization(Box<clarity::vm::errors::InterpreterError>),
    /// The data of a settlement `OP_RETURN` is too long for one push.
    #[error("could not push the settlement OP_RETURN data: {0}")]
    SettlementOpReturnData(#[source] bitcoin::script::PushBytesError),
    /// A sweep's position in its package is not less than the package's
    /// size, or the package is larger than a package can be.
    #[error("invalid package position {position} of {count} sweeps")]
    InvalidPackagePosition {
        /// The sweep's position in its package.
        position: usize,
        /// The number of sweeps in the package.
        count: usize,
    },
    /// A v2 signer UTXO script did not have the canonical `multi_a` form.
    #[error("invalid v2 signer script")]
    InvalidSignerScript,
    /// This happens when we realize that the lock-time in the reclaim
    /// script disables the OP_CSV check.
    #[error("invalid lock-time: {0}")]
    DisabledLockTime(#[source] bitcoin::locktime::relative::DisabledLockTimeError),
    /// The end of the deposit script has a fixed format that is very
    /// similar to a P2PK check_sig script, the script violated that format
    #[error("script is CHECKSIG part of script")]
    InvalidDepositCheckSigPart,
    /// The deposit script was invalid
    #[error("invalid deposit script")]
    InvalidDepositScript,
    /// Length of the deposit script is necessarily too short.
    #[error("script is invalid, it is too short")]
    InvalidDepositScriptLength,
    /// The reclaim script was invalid because it was too long.
    #[error("the reclaim script was too long: {0} bytes")]
    InvalidReclaimScriptLength(usize),
    /// The lock time included in the reclaim script was invalid. This
    /// could be because the number is out of range for an acceptable lock
    /// time, or because the 32nd bit has been set.
    #[error("the lock time included in the reclaim script was invalid: {0}")]
    InvalidReclaimScriptLockTime(i64),
    /// The reclaim script was invalid.
    #[error("the reclaim script format was invalid")]
    InvalidReclaimScript,
    /// The reclaim script lock time was invalid
    #[error("reclaim script lock time was either too large or non-minimal: {0}")]
    ScriptNum(#[source] bitcoin::script::Error),
    /// The X-only public key was invalid
    #[error("the x-only public key in the script was invalid: {0}")]
    InvalidXOnlyPublicKey(#[source] secp256k1::Error),
    /// The deposit script was non-standard because it did not follow the
    /// minimal push rule.
    #[error("deposit script did not follow the minimal push rule")]
    NonMinimalPushDepositScript,
    /// Could not parse the Stacks principal address.
    #[error("could not parse the stacks principal address: {0}")]
    ParseStacksAddress(#[source] stacks_common::codec::Error),
    /// The network of the recipient address does not match the expected
    /// network.
    #[error("incorrect network of the recipient address: {0}")]
    RecipientNetworkMismatch(clarity::vm::types::PrincipalData),
    /// The recipient's contract name is too long for Stacks 4.1.
    #[error("the recipient's contract name is longer than 40 bytes: {0}")]
    RecipientContractNameTooLong(clarity::vm::types::PrincipalData),
    /// This happens when the lock-time is given in time units instead of
    /// block units.
    #[error("lock-time given in time units, but only block units are supported: {0}")]
    UnsupportedLockTimeUnits(u32),
    /// Failed to extract the outpoint from the bitcoin::Transaction.
    #[error("could not get outpoint {1} from BTC transaction: {0}")]
    OutpointIndex(
        #[source] bitcoin::blockdata::transaction::OutputsIndexError,
        OutPoint,
    ),
    /// The ScriptPubKey of the UTXO did not match what was expected from
    /// the given deposit script and reclaim script.
    #[error("mismatch in expected and actual ScriptPubKeys. outpoint: {0}")]
    UtxoScriptPubKeyMismatch(OutPoint),
    /// Failed to parse the hex as a bitcoin::Transaction.
    #[error("The txid of the transaction did not match the given txid")]
    TxidMismatch {
        /// This is the transaction ID of the actual transaction
        from_tx: Txid,
        /// This is the transaction ID of from the request
        from_request: Txid,
    },
    /// The reclaim script contained an OP_SUCCESSx opcode.
    #[error("the reclaim script contained an OP_SUCCESSx opcode: {0}")]
    ReclaimScriptWithSuccessOp(bitcoin::ScriptBuf),

    /// This is thrown when failing to parse a hex string into bytes.
    #[cfg(any(test, feature = "webhooks"))]
    #[error("could not decode the hex string into bytes: {0}")]
    DecodeHexBytes(#[source] hex::FromHexError),
    /// This is thrown when failing to parse a hex string into bytes when
    /// deserializing a string into a Stacks type.
    #[cfg(any(test, feature = "webhooks"))]
    #[error("could not parse hex to Stacks type {1}: {0}")]
    DecodeHexArray(#[source] bitcoin::hex::HexToArrayError, &'static str),
    /// An error when attempting to generically decode bytes using the
    /// trait implementation.
    #[cfg(any(test, feature = "webhooks"))]
    #[error("got an error when attempting to call StacksMessageCodec::consensus_deserialize {0}")]
    StacksCodec(#[source] stacks_common::codec::Error),

    /// Error when parsing a URL
    #[cfg(feature = "testing")]
    #[error("could not parse the provided URL: {0}")]
    InvalidUrl(#[source] url::ParseError),

    /// Test containers compose error
    #[cfg(feature = "testing")]
    #[error("test containers compose error: {0}")]
    ComposeError(#[source] testcontainers::compose::ComposeError),

    /// Got an error while interacting with test containers
    #[cfg(feature = "testing")]
    #[error("got an error while interacting with test containers: {0}")]
    Testcontainers(#[source] testcontainers::TestcontainersError),
}
