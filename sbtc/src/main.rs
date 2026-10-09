//! Command-line utility for constructing sBTC deposit addresses.

use std::collections::BTreeSet;
use std::str::FromStr as _;
use std::time::Duration;

use bitcoin::Address;
use bitcoin::Network;
use bitcoin::ScriptBuf;
use bitcoin::XOnlyPublicKey;
use bitcoin::opcodes::all as opcodes;
use clap::Args;
use clap::Parser;
use clap::Subcommand;
use clap::ValueEnum;
use clarity::vm::Value as ClarityValue;
use clarity::vm::types::ListData;
use clarity::vm::types::PrincipalData;
use clarity::vm::types::SequenceData;
use sbtc::deposits::DepositScriptInputs;
use sbtc::deposits::DepositScriptInputsV2;
use sbtc::deposits::ReclaimScriptInputs;
use sbtc::deposits::to_v2_script_pubkey;
use secp256k1::PublicKey;
use serde::Deserialize;

const DEFAULT_MAX_FEE: u64 = 80_000;
const DEFAULT_LOCK_TIME: u32 = 950;
const DEFAULT_STACKS_API_URL: &str = "https://api.hiro.so";
const DEFAULT_DEPLOYER: &str = "SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("invalid Stacks recipient: {0}")]
    InvalidRecipient(String),
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid reclaim script hex: {0}")]
    InvalidReclaimScript(String),
    #[error("invalid response from the Stacks API: {0}")]
    InvalidStacksResponse(String),
    #[error("the sBTC registry has no aggregate key")]
    MissingAggregateKey,
    #[error("the sBTC registry signer data is incomplete")]
    MissingSignerData,
    #[error("the sBTC registry requires version 2 deposit addresses")]
    RegistryRequiresV2,
    #[error("--signers-aggregate-pubkey can only be used with version 1 deposits")]
    AggregateKeyOnlyV1,
    #[error("Stacks API request failed: {0}")]
    Request(#[from] reqwest::Error),
    #[error("could not construct the deposit address: {0}")]
    DepositAddress(#[from] sbtc::error::Error),
}

/// Utilities for working with sBTC.
#[derive(Debug, Parser)]
#[command(name = "sbtc")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Compute the Bitcoin address for an sBTC deposit.
    ComputeDepositAddress(ComputeDepositAddress),
}

#[derive(Debug, Args)]
#[command(group(
    clap::ArgGroup::new("reclaim")
        .required(true)
        .multiple(false)
        .args(["reclaim_pubkey", "reclaim_script"])
))]
struct ComputeDepositAddress {
    /// The Stacks principal that will receive the minted sBTC.
    recipient: String,

    /// Hex-encoded public key that controls the reclaim path. Accepts a
    /// 32-byte x-only or 33-byte compressed key.
    #[arg(long, value_name = "PUBLIC_KEY")]
    reclaim_pubkey: Option<String>,

    /// Complete hex-encoded reclaim script, including its lock-time prefix.
    #[arg(long, value_name = "HEX")]
    reclaim_script: Option<String>,

    /// Maximum Bitcoin L1 fee, in satoshis, chargeable during the signers'
    /// sweep.
    #[arg(long, default_value_t = DEFAULT_MAX_FEE)]
    max_fee: u64,

    /// The relative lock time, in Bitcoin blocks. Only used with `--reclaim-pubkey`.
    #[arg(long, default_value_t = DEFAULT_LOCK_TIME, conflicts_with = "reclaim_script")]
    lock_time: u32,

    /// Deposit script version. When omitted, the version is selected from
    /// the sBTC registry.
    #[arg(long, value_enum)]
    deposit_version: Option<DepositVersion>,

    /// Override the signer aggregate key for a version 1 deposit. When used
    /// with `--deposit-version v1`, the registry is not queried.
    #[arg(long, value_name = "PUBLIC_KEY")]
    signers_aggregate_pubkey: Option<String>,

    /// Base URL for the Stacks API used to query the sBTC registry smart
    /// contract.
    #[arg(long, default_value = DEFAULT_STACKS_API_URL)]
    stacks_api_url: String,

    /// The Stacks address that deployed the sBTC registry smart contract.
    #[arg(long, default_value = DEFAULT_DEPLOYER)]
    deployer: String,

    /// The Bitcoin network for the resulting address.
    #[arg(long, value_enum, default_value_t = BitcoinNetwork::Mainnet)]
    network: BitcoinNetwork,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum BitcoinNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum DepositVersion {
    V1,
    V2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RegistryKey {
    V1(XOnlyPublicKey),
    V2,
}

#[derive(Debug)]
struct RegistrySignerData {
    registry_key: RegistryKey,
    signer_set: BTreeSet<PublicKey>,
    signatures_required: u16,
}

impl From<BitcoinNetwork> for Network {
    fn from(value: BitcoinNetwork) -> Self {
        match value {
            BitcoinNetwork::Mainnet => Network::Bitcoin,
            BitcoinNetwork::Testnet => Network::Testnet,
            BitcoinNetwork::Signet => Network::Signet,
            BitcoinNetwork::Regtest => Network::Regtest,
        }
    }
}

#[derive(Debug, Deserialize)]
struct CallReadResponse {
    okay: bool,
    result: String,
    cause: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    match Cli::parse().command {
        Command::ComputeDepositAddress(args) => compute_deposit_address(args).await,
    }
}

async fn compute_deposit_address(args: ComputeDepositAddress) -> Result<(), Error> {
    let recipient = PrincipalData::parse(&args.recipient)
        .map_err(|_| Error::InvalidRecipient(args.recipient.clone()))?;
    let supplied_aggregate_key = args
        .signers_aggregate_pubkey
        .as_deref()
        .map(parse_x_only_public_key)
        .transpose()?;
    let (deposit_version, signer_data) =
        if needs_registry_signer_data(args.deposit_version, supplied_aggregate_key.is_some()) {
            let signer_data = fetch_signer_data(&args.stacks_api_url, &args.deployer).await?;
            let deposit_version =
                select_deposit_version(args.deposit_version, signer_data.registry_key)?;
            (deposit_version, Some(signer_data))
        } else {
            (DepositVersion::V1, None)
        };

    let reclaim_script = match (args.reclaim_pubkey, args.reclaim_script) {
        (Some(key), None) => {
            let key = parse_x_only_public_key(&key)?;
            let user_script = ScriptBuf::builder()
                .push_opcode(opcodes::OP_DROP)
                .push_slice(key.serialize())
                .push_opcode(opcodes::OP_CHECKSIG)
                .into_script();
            ReclaimScriptInputs::try_new(args.lock_time, user_script)?.reclaim_script()
        }
        (None, Some(script)) => {
            let script = ScriptBuf::from_hex(script.trim_start_matches("0x"))
                .map_err(|error| Error::InvalidReclaimScript(error.to_string()))?;
            ReclaimScriptInputs::parse(&script)?.reclaim_script()
        }
        _ => unreachable!("clap requires exactly one reclaim input"),
    };

    let network = args.network.into();
    let address = match deposit_version {
        DepositVersion::V1 => {
            let signers_public_key = match supplied_aggregate_key {
                Some(key) => key,
                None => match signer_data
                    .as_ref()
                    .expect("v1 without a supplied aggregate key queries the registry")
                    .registry_key
                {
                    RegistryKey::V1(key) => key,
                    RegistryKey::V2 => return Err(Error::RegistryRequiresV2),
                },
            };
            DepositScriptInputs {
                signers_public_key,
                recipient,
                max_fee: args.max_fee,
            }
            .to_address(reclaim_script, network)
        }
        DepositVersion::V2 => {
            if supplied_aggregate_key.is_some() {
                return Err(Error::AggregateKeyOnlyV1);
            }
            let signer_data = signer_data.expect("v2 always queries the registry");
            let signer_key_set = sbtc::SignerKeySet::derive(
                signer_data.signer_set,
                signer_data.signatures_required,
            )?;
            let deposit_script = DepositScriptInputsV2 {
                signer_key_set,
                recipient,
                max_fee: args.max_fee,
            }
            .deposit_script();
            let script_pubkey = to_v2_script_pubkey(deposit_script, reclaim_script);
            Address::from_script(&script_pubkey, network)
                .expect("a v2 deposit scriptPubKey is always a valid address")
        }
    };

    println!("{address}");
    Ok(())
}

fn needs_registry_signer_data(
    requested: Option<DepositVersion>,
    has_supplied_aggregate_key: bool,
) -> bool {
    requested != Some(DepositVersion::V1) || !has_supplied_aggregate_key
}

fn select_deposit_version(
    requested: Option<DepositVersion>,
    registry_key: RegistryKey,
) -> Result<DepositVersion, Error> {
    match (requested, registry_key) {
        (Some(DepositVersion::V1), RegistryKey::V2) => Err(Error::RegistryRequiresV2),
        (Some(version), _) => Ok(version),
        (None, RegistryKey::V1(_)) => Ok(DepositVersion::V1),
        (None, RegistryKey::V2) => Ok(DepositVersion::V2),
    }
}

fn parse_x_only_public_key(value: &str) -> Result<XOnlyPublicKey, Error> {
    let key = value.strip_prefix("0x").unwrap_or(value);
    XOnlyPublicKey::from_str(key)
        .or_else(|_| PublicKey::from_str(key).map(|key| key.x_only_public_key().0))
        .map_err(|_| Error::InvalidPublicKey(value.to_owned()))
}

async fn fetch_signer_data(api_url: &str, deployer: &str) -> Result<RegistrySignerData, Error> {
    let url = format!(
        "{}/v2/contracts/call-read/{deployer}/sbtc-registry/get-current-signer-data?tip=latest",
        api_url.trim_end_matches('/')
    );
    let response = reqwest::Client::new()
        .post(url)
        .timeout(REQUEST_TIMEOUT)
        .json(&serde_json::json!({ "sender": deployer, "arguments": [] }))
        .send()
        .await?
        .error_for_status()?
        .json::<CallReadResponse>()
        .await?;
    if !response.okay {
        return Err(Error::InvalidStacksResponse(
            response
                .cause
                .unwrap_or_else(|| "read-only call failed".to_owned()),
        ));
    }
    let value = ClarityValue::try_deserialize_hex_untyped(&response.result)
        .map_err(|error| Error::InvalidStacksResponse(error.to_string()))?;
    parse_signer_data(value)
}

fn parse_signer_data(value: ClarityValue) -> Result<RegistrySignerData, Error> {
    let ClarityValue::Tuple(mut tuple) = value else {
        return Err(Error::InvalidStacksResponse(
            "current signer data was not a tuple".into(),
        ));
    };
    let aggregate_key = tuple
        .data_map
        .remove("current-aggregate-pubkey")
        .ok_or(Error::MissingSignerData)?;
    let signer_set = tuple
        .data_map
        .remove("current-signer-set")
        .ok_or(Error::MissingSignerData)?;
    let signatures_required = tuple
        .data_map
        .remove("current-signature-threshold")
        .ok_or(Error::MissingSignerData)?;

    let registry_key = parse_registry_key(aggregate_key)?;
    let ClarityValue::Sequence(SequenceData::List(ListData { data, .. })) = signer_set else {
        return Err(Error::InvalidStacksResponse(
            "current signer set was not a list".into(),
        ));
    };
    let signer_set = data
        .into_iter()
        .map(|value| match value {
            ClarityValue::Sequence(SequenceData::Buffer(buffer)) => {
                PublicKey::from_slice(&buffer.data).map_err(|_| {
                    Error::InvalidStacksResponse(
                        "signer set contained an invalid public key".into(),
                    )
                })
            }
            _ => Err(Error::InvalidStacksResponse(
                "signer set contained a non-buffer value".into(),
            )),
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    let ClarityValue::UInt(signatures_required) = signatures_required else {
        return Err(Error::InvalidStacksResponse(
            "signature threshold was not an unsigned integer".into(),
        ));
    };
    let signatures_required = u16::try_from(signatures_required)
        .map_err(|_| Error::InvalidStacksResponse("invalid signature threshold".into()))?;
    if signer_set.is_empty()
        || signatures_required == 0
        || usize::from(signatures_required) > signer_set.len()
    {
        return Err(Error::MissingSignerData);
    }

    Ok(RegistrySignerData {
        registry_key,
        signer_set,
        signatures_required,
    })
}

fn parse_registry_key(value: ClarityValue) -> Result<RegistryKey, Error> {
    let ClarityValue::Sequence(SequenceData::Buffer(buffer)) = value else {
        return Err(Error::InvalidStacksResponse(
            "aggregate key was not a buffer".into(),
        ));
    };
    if buffer.data.as_slice() == [0] {
        return Err(Error::MissingAggregateKey);
    }
    if buffer.data.len() == 33 && buffer.data[0] == 0xff {
        return Ok(RegistryKey::V2);
    }
    let key = PublicKey::from_slice(&buffer.data)
        .map_err(|_| Error::InvalidStacksResponse("aggregate key was not a public key".into()))?;
    Ok(RegistryKey::V1(key.x_only_public_key().0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    const RECIPIENT: &str = "SP000000000000000000002Q6VF78";
    const KEY: &str = "026c44dfe47941b0271c642c549d9a763afce7c6b0495c72f1a32c2f09898ea3df";

    #[test]
    fn compute_address_defaults() {
        let cli = Cli::try_parse_from([
            "sbtc",
            "compute-deposit-address",
            RECIPIENT,
            "--reclaim-pubkey",
            KEY,
        ])
        .unwrap();
        let Command::ComputeDepositAddress(args) = cli.command;

        assert_eq!(args.max_fee, DEFAULT_MAX_FEE);
        assert_eq!(args.lock_time, DEFAULT_LOCK_TIME);
        assert_eq!(args.stacks_api_url, DEFAULT_STACKS_API_URL);
        assert_eq!(args.deployer, DEFAULT_DEPLOYER);
        assert_eq!(args.deposit_version, None);
        assert!(args.signers_aggregate_pubkey.is_none());
        assert!(matches!(args.network, BitcoinNetwork::Mainnet));
    }

    #[test]
    fn signers_aggregate_pubkey_option_is_accepted() {
        let cli = Cli::try_parse_from([
            "sbtc",
            "compute-deposit-address",
            RECIPIENT,
            "--reclaim-pubkey",
            KEY,
            "--signers-aggregate-pubkey",
            KEY,
        ])
        .unwrap();
        let Command::ComputeDepositAddress(args) = cli.command;

        assert_eq!(args.signers_aggregate_pubkey.as_deref(), Some(KEY));
    }

    #[test]
    fn reclaim_input_is_required_and_exclusive() {
        let missing = Cli::try_parse_from(["sbtc", "compute-deposit-address", RECIPIENT]);
        assert_eq!(
            missing.unwrap_err().kind(),
            ErrorKind::MissingRequiredArgument
        );

        let duplicate = Cli::try_parse_from([
            "sbtc",
            "compute-deposit-address",
            RECIPIENT,
            "--reclaim-pubkey",
            KEY,
            "--reclaim-script",
            "51",
        ]);
        assert_eq!(duplicate.unwrap_err().kind(), ErrorKind::ArgumentConflict);
    }

    #[test]
    fn lock_time_cannot_be_used_with_a_reclaim_script() {
        let script = Cli::try_parse_from([
            "sbtc",
            "compute-deposit-address",
            RECIPIENT,
            "--reclaim-script",
            "00b2",
        ]);
        assert!(script.is_ok());

        let explicit_lock_time = Cli::try_parse_from([
            "sbtc",
            "compute-deposit-address",
            RECIPIENT,
            "--reclaim-script",
            "00b2",
            "--lock-time",
            "950",
        ]);
        assert_eq!(
            explicit_lock_time.unwrap_err().kind(),
            ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn compressed_and_x_only_keys_are_accepted() {
        let compressed = parse_x_only_public_key(KEY).unwrap();
        let x_only = parse_x_only_public_key(&compressed.to_string()).unwrap();
        assert_eq!(compressed, x_only);
        assert_eq!(
            compressed,
            parse_x_only_public_key(&format!("0x{KEY}")).unwrap()
        );
    }

    #[test]
    fn registry_key_is_decoded_from_clarity() {
        let key = PublicKey::from_str(KEY).unwrap();
        let value = ClarityValue::buff_from(key.serialize().to_vec()).unwrap();
        assert_eq!(
            parse_registry_key(value).unwrap(),
            RegistryKey::V1(key.x_only_public_key().0)
        );

        let mut v2_key = vec![0xff];
        v2_key.extend([42; 32]);
        assert!(matches!(
            parse_registry_key(ClarityValue::buff_from(v2_key).unwrap()),
            Ok(RegistryKey::V2)
        ));
        assert!(matches!(
            parse_registry_key(ClarityValue::buff_from(vec![0]).unwrap()),
            Err(Error::MissingAggregateKey)
        ));
    }

    #[test]
    fn registry_v2_key_makes_v2_mandatory() {
        let v1_key = RegistryKey::V1(parse_x_only_public_key(KEY).unwrap());
        assert_eq!(
            select_deposit_version(None, v1_key).unwrap(),
            DepositVersion::V1
        );
        assert_eq!(
            select_deposit_version(Some(DepositVersion::V2), v1_key).unwrap(),
            DepositVersion::V2
        );
        assert_eq!(
            select_deposit_version(None, RegistryKey::V2).unwrap(),
            DepositVersion::V2
        );
        assert!(matches!(
            select_deposit_version(Some(DepositVersion::V1), RegistryKey::V2),
            Err(Error::RegistryRequiresV2)
        ));
    }

    #[test]
    fn explicit_v1_with_an_aggregate_key_does_not_need_the_registry() {
        assert!(!needs_registry_signer_data(Some(DepositVersion::V1), true));
        assert!(needs_registry_signer_data(Some(DepositVersion::V1), false));
        assert!(needs_registry_signer_data(Some(DepositVersion::V2), true));
        assert!(needs_registry_signer_data(None, true));
    }

    #[test]
    fn v2_deposit_address_vector() {
        let identity_key = PublicKey::from_str(KEY).unwrap();
        let signer_key_set = sbtc::SignerKeySet::derive([identity_key], 1).unwrap();
        let recipient = PrincipalData::parse(RECIPIENT).unwrap();
        let reclaim_key = identity_key.x_only_public_key().0;
        let reclaim_script = ReclaimScriptInputs::try_new(
            DEFAULT_LOCK_TIME,
            ScriptBuf::builder()
                .push_opcode(opcodes::OP_DROP)
                .push_slice(reclaim_key.serialize())
                .push_opcode(opcodes::OP_CHECKSIG)
                .into_script(),
        )
        .unwrap()
        .reclaim_script();
        let deposit_script = DepositScriptInputsV2 {
            signer_key_set,
            recipient,
            max_fee: DEFAULT_MAX_FEE,
        }
        .deposit_script();
        let script_pubkey = to_v2_script_pubkey(deposit_script.clone(), reclaim_script);
        let address = Address::from_script(&script_pubkey, Network::Bitcoin).unwrap();

        assert_eq!(
            deposit_script.to_hex_string(),
            "82012088a820bc94e3d783ea495b3e32378c650a0d3ebcf1db9289b9457d8fdd49e069e35392882067b65731c55d6561b0530377187f9147d6808dac379332eb8950420d7335abfcac519c"
        );
        assert_eq!(
            address.to_string(),
            "bc1prnf9r6c0y6emg36ks53yk8943c7esm2mdnsuz0y0eq95p8sk2aasf4waxx"
        );
    }
}
