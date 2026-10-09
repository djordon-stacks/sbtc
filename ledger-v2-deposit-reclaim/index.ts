import { AppClient, WalletPolicy } from '@ledgerhq/ledger-bitcoin';
import Transport from '@ledgerhq/hw-transport-node-hid';
import { principalCV, serializeCV } from '@stacks/transactions';
import * as bitcoin from 'bitcoinjs-lib';
import { BIP32Factory } from 'bip32';
import * as secp256k1 from '@bitcoinerlab/secp256k1';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

bitcoin.initEccLib(secp256k1);

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const bip32 = BIP32Factory(secp256k1);
const NETWORK = bitcoin.networks.regtest;
const STATE_FILE = resolve(__dirname, 'v2-deposit-wallet.json');
const POLICY_NAME = 'sBTC v2 reclaim';
const LEDGER_ORIGIN_PATH = "86'/1'/0'";
const TAPLEAF_VERSION = 0xc0;
const DEFAULT_AMOUNT = 100_000;
// The signers require max_fee to cover a positive minimum transaction fee.
// Zero therefore keeps this otherwise-valid deposit out of their sweeps.
const DEFAULT_MAX_FEE = 0;
const SIGNATURES_REQUIRED = 2;
const DEFAULT_LOCK_TIME = 10;
const DEFAULT_RECLAIM_FEE = 1_000;
const DEFAULT_RECIPIENT = 'ST3497E9JFQ7KB9VEHAZRWYKF3296WQZEXBPXG193';
const DEFAULT_BITCOIN_RPC = 'http://devnet:devnet@127.0.0.1:18442/wallet/depositor';
const DEFAULT_EMILY_URL = 'http://127.0.0.1:3031';
const DEFAULT_EMILY_API_KEY = 'testApiKey';

// BIP-341's provably unspendable internal key, also used by the sBTC crate.
const NUMS_KEY = Buffer.from(
  '50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0',
  'hex',
);
const NUMS_XPUB = bip32.fromPublicKey(
  Buffer.concat([Buffer.from([0x02]), NUMS_KEY]),
  Buffer.alloc(32),
  NETWORK,
);
// BIP-388 derives every policy key at /<change>/<index>. The sBTC v2
// deposit format fixes both components at zero.
const V2_UNSPENDABLE_TAPROOT_KEY = Buffer.from(
  NUMS_XPUB.derive(0).derive(0).publicKey.subarray(1),
);

// These are the intentionally public and insecure development signer keys in
// docker/docker-compose.yml. They are used only to reproduce the local
// signers' v2 /0/0 signing keys.
const LOCAL_SIGNER_PRIVATE_KEYS = [
  '41634762d89dfa09133a4a8e9c1378d0161d29cd0a9433b51f1e3d32947a73dc',
  '9bfecf16c9c12792589dd2b843f850d5b89b81a04f8ab91c083bdf6709fbefee',
  '3ec0ca5770a356d6cd1a9bfcbf6cd151eb1bd85c388cc00648ec4ef5853fdb74',
];
const SIGNER_CHAIN_CODE_DOMAIN = Buffer.from('sbtc/signer/chain-code/v1');

interface BuildDepositScriptOptions {
  signerKeys: Buffer[];
  signaturesRequired: number;
  commitment: Buffer;
}

interface BuildPolicyOptions extends BuildDepositScriptOptions {
  signerKeyRoots: string[];
  ledgerXpub: string;
  fingerprintHex: string;
  lockTime: number;
}

interface TaprootOutput {
  address: string;
  scriptPubKey: Buffer;
  controlBlock: Buffer;
}

interface CliOptions {
  deposit?: boolean;
  reclaim?: boolean;
  amount?: string;
  recipient?: string;
  'max-fee'?: string;
  'lock-time'?: string;
  change?: string;
  index?: string;
  fee?: string;
  to?: string;
  'bitcoin-rpc'?: string;
  'emily-url'?: string;
  'emily-api-key'?: string;
  help?: boolean;
}

interface State {
  amount: number;
  maxFee: number;
  lockTime: number;
  recipient: string;
  serializedRecipient: string;
  change: number;
  index: number;
  ledgerOriginPath: string;
  ledgerXpub: string;
  masterFingerprint: string;
  policyName: string;
  policyTemplate: string;
  policyKeyRoots: string[];
  policyId: string;
  policyHmac: string;
  address: string;
  scriptPubKey: string;
  depositScript: string;
  reclaimScript: string;
  controlBlock: string;
  signerKeys: string[];
  signaturesRequired: number;
  bitcoinTxid: string;
  bitcoinTxOutputIndex: number;
  transactionHex: string;
  emilyRegistered: boolean;
}

interface EmilyDepositRequest {
  bitcoinTxid: string;
  bitcoinTxOutputIndex: number;
  reclaimScript: string;
  depositScript: string;
  transactionHex: string;
  recipient: string;
  maxFee: number;
}

interface EmilyDepositResponse {
  status?: string;
}

interface JsonRpcResponse<T> {
  result: T;
  error?: unknown;
}

interface GetTxOutResponse {
  confirmations?: number;
}

function sha256(data: Uint8Array): Buffer {
  return createHash('sha256').update(data).digest();
}

function taggedHash(tag: string, data: Uint8Array): Buffer {
  const tagHash = sha256(Buffer.from(tag));
  return sha256(Buffer.concat([tagHash, tagHash, data]));
}

function encodeCompactSize(value: number): Buffer {
  if (value < 0xfd) return Buffer.from([value]);
  if (value <= 0xffff) {
    const result = Buffer.alloc(3);
    result[0] = 0xfd;
    result.writeUInt16LE(value, 1);
    return result;
  }
  const result = Buffer.alloc(5);
  result[0] = 0xfe;
  result.writeUInt32LE(value, 1);
  return result;
}

function tapLeafHash(script: Buffer): Buffer {
  return taggedHash(
    'TapLeaf',
    Buffer.concat([Buffer.from([TAPLEAF_VERSION]), encodeCompactSize(script.length), script]),
  );
}

function pushData(data: Buffer): Buffer {
  if (data.length > 75) throw new Error(`only short pushes are supported, got ${data.length} bytes`);
  return Buffer.concat([Buffer.from([data.length]), data]);
}

function encodeScriptNumber(value: number): Buffer {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`invalid non-negative script number: ${value}`);
  }
  if (value === 0) return Buffer.alloc(0);
  const bytes = [];
  let remaining = value;
  while (remaining > 0) {
    bytes.push(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  if ((bytes.at(-1) ?? 0) & 0x80) bytes.push(0);
  return Buffer.from(bytes);
}

function pushScriptNumber(value: number): Buffer {
  if (value === 0) return Buffer.from([bitcoin.opcodes.OP_0]);
  if (value >= 1 && value <= 16) {
    return Buffer.from([bitcoin.opcodes.OP_1 + value - 1]);
  }
  return pushData(encodeScriptNumber(value));
}

function uint64Be(value: number): Buffer {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`invalid unsigned integer: ${value}`);
  }
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
}

function recipientHex(recipient: string): string {
  return serializeCV(principalCV(recipient));
}

function depositCommitment(maxFee: number, serializedRecipientHex: string): Buffer {
  const recipient = Buffer.from(serializedRecipientHex, 'hex');
  const preimage = sha256(Buffer.concat([uint64Be(maxFee), recipient]));
  return sha256(preimage);
}

function publicKeyFromSecret(secretKey: Buffer): Buffer {
  const publicKey = secp256k1.pointFromScalar(secretKey, true);
  if (!publicKey) throw new Error('invalid secp256k1 secret key');
  return Buffer.from(publicKey);
}

function deriveLocalSignerPolicyKeys(): Array<{ signingKey: Buffer; keyRoot: string }> {
  return LOCAL_SIGNER_PRIVATE_KEYS.map((privateKeyHex) => {
    const configuredPublicKey = publicKeyFromSecret(Buffer.from(privateKeyHex, 'hex'));
    const chainCode = sha256(Buffer.concat([SIGNER_CHAIN_CODE_DOMAIN, configuredPublicKey]));
    const signerRoot = bip32.fromPublicKey(configuredPublicKey, chainCode, NETWORK);
    return {
      signingKey: Buffer.from(signerRoot.derive(0).derive(0).publicKey.subarray(1)),
      keyRoot: signerRoot.toBase58(),
    };
  }).sort((left, right) => Buffer.compare(left.signingKey, right.signingKey));
}

/** Return the local signers' canonical v2 `/0/0` signing keys. */
function deriveLocalSignerKeys(): Buffer[] {
  return deriveLocalSignerPolicyKeys().map(({ signingKey }) => signingKey);
}

function buildDepositScript({
  signerKeys,
  signaturesRequired,
  commitment,
}: BuildDepositScriptOptions): { script: Buffer; sortedKeys: Buffer[] } {
  const sortedKeys = [...signerKeys].sort(Buffer.compare);
  if (signaturesRequired < 1 || signaturesRequired > sortedKeys.length) {
    throw new Error('the signature threshold must be between one and the signer count');
  }
  const chunks = [
    Buffer.from([bitcoin.opcodes.OP_SIZE]),
    pushScriptNumber(32),
    Buffer.from([bitcoin.opcodes.OP_EQUALVERIFY, bitcoin.opcodes.OP_SHA256]),
    pushData(commitment),
    Buffer.from([bitcoin.opcodes.OP_EQUALVERIFY]),
  ];
  sortedKeys.forEach((key, index) => {
    chunks.push(pushData(key));
    chunks.push(
      Buffer.from([
        index === 0 ? bitcoin.opcodes.OP_CHECKSIG : bitcoin.opcodes.OP_CHECKSIGADD,
      ]),
    );
  });
  chunks.push(
    pushScriptNumber(signaturesRequired),
    Buffer.from([bitcoin.opcodes.OP_NUMEQUAL]),
  );
  return { script: Buffer.concat(chunks), sortedKeys };
}

// This is the concrete script produced by
// and_v(v:older(lockTime),pk(ledger-key)). OP_VERIFY consumes the script
// number left on the stack by OP_CHECKSEQUENCEVERIFY.
function buildReclaimScript(lockTime: number, ledgerKey: Buffer): Buffer {
  return Buffer.concat([
    pushScriptNumber(lockTime),
    Buffer.from([bitcoin.opcodes.OP_CHECKSEQUENCEVERIFY, bitcoin.opcodes.OP_VERIFY]),
    pushData(ledgerKey),
    Buffer.from([bitcoin.opcodes.OP_CHECKSIG]),
  ]);
}

function buildPolicy({
  commitment,
  signerKeys,
  signerKeyRoots,
  signaturesRequired,
  ledgerXpub,
  fingerprintHex,
  lockTime,
}: BuildPolicyOptions): {
  template: string;
  keyRoots: string[];
  walletPolicy: WalletPolicy;
} {
  const depositLeaf =
    `and_v(v:sha256(${commitment.toString('hex')}),` +
    `multi_a(${signaturesRequired},${signerKeys.map((_, index) => `@${index + 1}/**`).join(',')}))`;
  const ledgerKeyIndex = signerKeys.length + 1;
  const reclaimLeaf = `and_v(v:older(${lockTime}),pk(@${ledgerKeyIndex}/**))`;
  const template = `tr(@0/**,{${depositLeaf},${reclaimLeaf}})`;
  const keyRoots = [
    NUMS_XPUB.toBase58(),
    ...signerKeyRoots,
    `[${fingerprintHex}/${LEDGER_ORIGIN_PATH}]${ledgerXpub}`,
  ];
  return { template, keyRoots, walletPolicy: new WalletPolicy(POLICY_NAME, template, keyRoots) };
}

function buildTaprootOutput(depositScript: Buffer, reclaimScript: Buffer): TaprootOutput {
  const payment = bitcoin.payments.p2tr({
    internalPubkey: V2_UNSPENDABLE_TAPROOT_KEY,
    scriptTree: [{ output: depositScript }, { output: reclaimScript }],
    redeem: { output: reclaimScript, redeemVersion: TAPLEAF_VERSION },
    network: NETWORK,
  });
  const controlBlock = payment.witness?.at(-1);
  if (!payment.address || !payment.output || !controlBlock) {
    throw new Error('failed to construct the Taproot deposit output');
  }
  return {
    address: payment.address,
    scriptPubKey: payment.output,
    controlBlock,
  };
}

/** Verify that a testnet address displayed by Ledger locks to the expected output script. */
function verifyLedgerAddress(ledgerAddress: string, expectedScriptPubKey: Buffer): void {
  const ledgerScriptPubKey = bitcoin.address.toOutputScript(
    ledgerAddress,
    bitcoin.networks.testnet,
  );
  if (!ledgerScriptPubKey.equals(expectedScriptPubKey)) {
    throw new Error(
      `Ledger returned an address for script ${ledgerScriptPubKey.toString('hex')}, ` +
        `expected ${expectedScriptPubKey.toString('hex')}`,
    );
  }
}

function serializeWitness(items: Buffer[]): Buffer {
  const encoded = [encodeCompactSize(items.length)];
  for (const item of items) encoded.push(encodeCompactSize(item.length), item);
  return Buffer.concat(encoded);
}

function parsePositiveInteger(
  value: string | undefined,
  name: string,
  defaultValue: number,
): number {
  const parsed = Number(value ?? defaultValue);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) {
    throw new Error(`${name} must be a positive integer`);
  }
  return parsed;
}

function parseNonNegativeInteger(
  value: string | undefined,
  name: string,
  defaultValue: number,
): number {
  const parsed = Number(value ?? defaultValue);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    throw new Error(`${name} must be a non-negative integer`);
  }
  return parsed;
}

function saveState(state: State): void {
  writeFileSync(STATE_FILE, `${JSON.stringify(state, null, 2)}\n`);
}

function loadState(): State {
  if (!existsSync(STATE_FILE)) throw new Error(`no ${STATE_FILE}; run --deposit first`);
  return JSON.parse(readFileSync(STATE_FILE, 'utf8'));
}

class BitcoinRpc {
  private readonly authorization: string;
  private readonly endpoint: string;
  private requestId = 0;

  constructor(endpoint: string) {
    const url = new URL(endpoint);
    const username = decodeURIComponent(url.username);
    const password = decodeURIComponent(url.password);
    this.authorization = `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`;
    url.username = '';
    url.password = '';
    this.endpoint = url.toString();
  }

  async call<T>(method: string, params: unknown[] = []): Promise<T> {
    const response = await fetch(this.endpoint, {
      method: 'POST',
      headers: { authorization: this.authorization, 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++this.requestId, method, params }),
    });
    const body = (await response.json()) as JsonRpcResponse<T>;
    if (!response.ok || body.error) {
      throw new Error(`Bitcoin RPC ${method} failed: ${JSON.stringify(body.error ?? body)}`);
    }
    return body.result;
  }
}

async function registerWithEmily({
  emilyUrl,
  apiKey,
  body,
}: {
  emilyUrl: string;
  apiKey: string;
  body: EmilyDepositRequest;
}): Promise<EmilyDepositResponse> {
  const response = await fetch(`${emilyUrl.replace(/\/$/, '')}/deposit`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': apiKey },
    body: JSON.stringify(body),
  });
  const responseBody = await response.text();
  if (!response.ok) {
    throw new Error(`Emily returned ${response.status}: ${responseBody}`);
  }
  return JSON.parse(responseBody) as EmilyDepositResponse;
}

async function withLedger<T>(callback: (app: AppClient) => Promise<T>): Promise<T> {
  const transport = await Transport.default.create();
  try {
    return await callback(new AppClient(transport));
  } finally {
    await transport.close();
  }
}

async function createDeposit(options: CliOptions): Promise<void> {
  const amount = parsePositiveInteger(options.amount, '--amount', DEFAULT_AMOUNT);
  const maxFee = parseNonNegativeInteger(options['max-fee'], '--max-fee', DEFAULT_MAX_FEE);
  const lockTime = parsePositiveInteger(options['lock-time'], '--lock-time', DEFAULT_LOCK_TIME);
  const change = Number(options.change ?? 0);
  const index = Number(options.index ?? 0);
  if (![change, index].every((value) => Number.isSafeInteger(value) && value >= 0)) {
    throw new Error('--change and --index must be non-negative integers');
  }
  if (change !== 0 || index !== 0) {
    throw new Error(
      'sBTC v2 fixes the NUMS and signer derivation paths at /0/0; --change and --index must both be 0',
    );
  }

  const recipient = options.recipient ?? DEFAULT_RECIPIENT;
  const serializedRecipient = recipientHex(recipient);
  const commitment = depositCommitment(maxFee, serializedRecipient);
  const signerPolicyKeys = deriveLocalSignerPolicyKeys();
  const signerKeys = signerPolicyKeys.map(({ signingKey }) => signingKey);
  const { script: depositScript, sortedKeys } = buildDepositScript({
    signerKeys,
    signaturesRequired: SIGNATURES_REQUIRED,
    commitment,
  });
  const bitcoinRpcUrl = options['bitcoin-rpc'] ?? process.env.BITCOIN_RPC_URL ?? DEFAULT_BITCOIN_RPC;
  const emilyUrl = options['emily-url'] ?? process.env.EMILY_URL ?? DEFAULT_EMILY_URL;
  const emilyApiKey =
    options['emily-api-key'] ?? process.env.EMILY_API_KEY ?? DEFAULT_EMILY_API_KEY;

  await withLedger(async (app) => {
    console.log('Reading the Ledger account...');
    const fingerprintHex = await app.getMasterFingerprint();
    const ledgerXpub = await app.getExtendedPubkey(`m/${LEDGER_ORIGIN_PATH}`);
    const ledgerKey = Buffer.from(
      bip32.fromBase58(ledgerXpub, NETWORK).derive(change).derive(index).publicKey.subarray(1),
    );
    const reclaimScript = buildReclaimScript(lockTime, ledgerKey);
    const output = buildTaprootOutput(depositScript, reclaimScript);
    const policy = buildPolicy({
      commitment,
      signerKeys: sortedKeys,
      signerKeyRoots: signerPolicyKeys.map(({ keyRoot }) => keyRoot),
      signaturesRequired: SIGNATURES_REQUIRED,
      ledgerXpub,
      fingerprintHex,
      lockTime,
    });

    console.log('\nWallet policy:');
    console.log(`  ${policy.template}`);
    console.log(`\nComputed deposit address: ${output.address}`);
    console.log('\nRegistering the policy. Confirm it on the Ledger...');
    const [policyId, policyHmac] = await app.registerWallet(policy.walletPolicy);

    console.log('\nVerifying the deposit address on the Ledger...');
    const ledgerAddress = await app.getWalletAddress(
      policy.walletPolicy,
      policyHmac,
      change,
      index,
      true,
    );
    verifyLedgerAddress(ledgerAddress, output.scriptPubKey);
    console.log(`  Ledger testnet address: ${ledgerAddress}`);
    console.log(`  Equivalent regtest address: ${output.address}`);

    const rpc = new BitcoinRpc(bitcoinRpcUrl);
    console.log(`\nFunding ${output.address} with ${amount} sats...`);
    const txid = await rpc.call<string>('sendtoaddress', [
      output.address,
      amount / 100_000_000,
    ]);
    const transactionHex = await rpc.call<string>('getrawtransaction', [txid, false]);
    const transaction = bitcoin.Transaction.fromHex(transactionHex);
    const outputIndex = transaction.outs.findIndex(
      (txOutput) => Buffer.from(txOutput.script).equals(output.scriptPubKey),
    );
    if (outputIndex < 0) throw new Error('funding transaction does not contain the deposit output');

    const state: State = {
      amount,
      maxFee,
      lockTime,
      recipient,
      serializedRecipient,
      change,
      index,
      ledgerOriginPath: LEDGER_ORIGIN_PATH,
      ledgerXpub,
      masterFingerprint: fingerprintHex,
      policyName: POLICY_NAME,
      policyTemplate: policy.template,
      policyKeyRoots: policy.keyRoots,
      policyId: policyId.toString('hex'),
      policyHmac: policyHmac.toString('hex'),
      address: output.address,
      scriptPubKey: output.scriptPubKey.toString('hex'),
      depositScript: depositScript.toString('hex'),
      reclaimScript: reclaimScript.toString('hex'),
      controlBlock: output.controlBlock.toString('hex'),
      signerKeys: sortedKeys.map((key) => key.toString('hex')),
      signaturesRequired: SIGNATURES_REQUIRED,
      bitcoinTxid: txid,
      bitcoinTxOutputIndex: outputIndex,
      transactionHex,
      emilyRegistered: false,
    };
    saveState(state);

    console.log(`Registering v2 deposit ${txid}:${outputIndex} with Emily...`);
    const emilyDeposit = await registerWithEmily({
      emilyUrl,
      apiKey: emilyApiKey,
      body: {
        bitcoinTxid: txid,
        bitcoinTxOutputIndex: outputIndex,
        reclaimScript: state.reclaimScript,
        depositScript: state.depositScript,
        transactionHex,
        recipient: serializedRecipient,
        maxFee,
      },
    });
    state.emilyRegistered = true;
    saveState(state);

    console.log('\nDeposit created:');
    console.log(`  outpoint: ${txid}:${outputIndex}`);
    console.log(`  Emily status: ${emilyDeposit.status ?? 'registered'}`);
    console.log(`  reclaim delay: ${lockTime} blocks after confirmation`);
    console.log(`  state: ${STATE_FILE}`);
  });
}

async function reclaimDeposit(options: CliOptions): Promise<void> {
  const state = loadState();
  const fee = parsePositiveInteger(options.fee, '--fee', DEFAULT_RECLAIM_FEE);
  if (fee >= state.amount) throw new Error(`fee (${fee}) must be less than amount (${state.amount})`);

  const bitcoinRpcUrl =
    options['bitcoin-rpc'] ?? process.env.BITCOIN_RPC_URL ?? DEFAULT_BITCOIN_RPC;
  const rpc = new BitcoinRpc(bitcoinRpcUrl);
  const txOut = await rpc.call<GetTxOutResponse | null>('gettxout', [
    state.bitcoinTxid,
    state.bitcoinTxOutputIndex,
    true,
  ]);
  if (!txOut) throw new Error('the deposit output is spent or is not known to Bitcoin Core');
  const confirmations = txOut.confirmations ?? 0;
  if (confirmations < state.lockTime) {
    throw new Error(
      `deposit has ${confirmations} confirmations; reclaim requires ${state.lockTime} ` +
        `(${state.lockTime - confirmations} more)`,
    );
  }

  const destination =
    options.to ??
    (await rpc.call<string>('getnewaddress', ['ledger-v2-reclaim', 'bech32']));
  bitcoin.address.toOutputScript(destination, NETWORK);
  const ledgerNode = bip32
    .fromBase58(state.ledgerXpub, NETWORK)
    .derive(state.change)
    .derive(state.index);
  const ledgerKey = Buffer.from(ledgerNode.publicKey.subarray(1));
  const reclaimScript = Buffer.from(state.reclaimScript, 'hex');
  const controlBlock = Buffer.from(state.controlBlock, 'hex');
  const leafHash = tapLeafHash(reclaimScript);

  const psbt = new bitcoin.Psbt({ network: NETWORK });
  psbt.setVersion(2);
  psbt.addInput({
    hash: state.bitcoinTxid,
    index: state.bitcoinTxOutputIndex,
    sequence: state.lockTime,
    nonWitnessUtxo: Buffer.from(state.transactionHex, 'hex'),
    witnessUtxo: {
      script: Buffer.from(state.scriptPubKey, 'hex'),
      value: state.amount,
    },
    tapLeafScript: [
      { leafVersion: TAPLEAF_VERSION, script: reclaimScript, controlBlock },
    ],
    tapBip32Derivation: [
      {
        masterFingerprint: Buffer.from(state.masterFingerprint, 'hex'),
        pubkey: ledgerKey,
        path: `m/${state.ledgerOriginPath}/${state.change}/${state.index}`,
        leafHashes: [leafHash],
      },
    ],
  });
  psbt.addOutput({ address: destination, value: state.amount - fee });

  const policy = new WalletPolicy(
    state.policyName,
    state.policyTemplate,
    state.policyKeyRoots,
  );
  await withLedger(async (app) => {
    console.log(`Reclaiming ${state.bitcoinTxid}:${state.bitcoinTxOutputIndex}`);
    console.log(`  confirmations: ${confirmations}`);
    console.log(`  destination: ${destination}`);
    console.log(`  fee: ${fee} sats`);
    console.log('\nRequesting the Ledger signature...');
    const signatures = await app.signPsbt(
      psbt.toBuffer(),
      policy,
      Buffer.from(state.policyHmac, 'hex'),
    );
    const match = signatures.find(
      ([inputIndex, signature]) =>
        inputIndex === 0 &&
        signature.pubkey.equals(ledgerKey) &&
        signature.tapleafHash?.equals(leafHash),
    );
    if (!match) throw new Error('Ledger did not return the expected reclaim-leaf signature');

    const signature = match[1].signature;
    psbt.updateInput(0, {
      finalScriptWitness: serializeWitness([signature, reclaimScript, controlBlock]),
    });
    const transaction = psbt.extractTransaction();
    const txid = await rpc.call<string>('sendrawtransaction', [transaction.toHex()]);
    console.log(`\nReclaim broadcast: ${txid}`);
  });
}

function usage(): void {
  console.log(`Usage:
  tsx index.ts --deposit [--amount 100000] [--recipient ST...] [--max-fee 0]
                [--lock-time 10]
                [--bitcoin-rpc URL] [--emily-url URL] [--emily-api-key KEY]

  tsx index.ts --reclaim [--fee 1000] [--to bcrt1...] [--bitcoin-rpc URL]
`);
}

function parseCliOptions(args: string[]): CliOptions {
  // `pnpm run <script> -- ...` forwards its separator to scripts that already
  // contain arguments (such as `--deposit`). Remove it before Node interprets
  // everything after it as positional arguments.
  const { values } = parseArgs({
    args: args.filter((argument) => argument !== '--'),
    options: {
      deposit: { type: 'boolean' },
      reclaim: { type: 'boolean' },
      amount: { type: 'string' },
      recipient: { type: 'string' },
      'max-fee': { type: 'string' },
      'lock-time': { type: 'string' },
      change: { type: 'string' },
      index: { type: 'string' },
      fee: { type: 'string' },
      to: { type: 'string' },
      'bitcoin-rpc': { type: 'string' },
      'emily-url': { type: 'string' },
      'emily-api-key': { type: 'string' },
      help: { type: 'boolean' },
    },
  }) as { values: CliOptions };

  return { ...values };
}

async function main(): Promise<void> {
  const values = parseCliOptions(process.argv.slice(2));

  if (values.help || (!values.deposit && !values.reclaim)) {
    usage();
    return;
  }
  if (values.deposit === values.reclaim) throw new Error('choose exactly one of --deposit or --reclaim');
  if (values.deposit) await createDeposit(values);
  else await reclaimDeposit(values);
}

export {
  buildDepositScript,
  buildReclaimScript,
  buildTaprootOutput,
  depositCommitment,
  deriveLocalSignerKeys,
  parseCliOptions,
  recipientHex,
  verifyLedgerAddress,
};

if (process.argv[1] && resolve(process.argv[1]) === __filename) {
  main().catch((error: unknown) => {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`\nError: ${message}`);
    if (error instanceof Error && error.stack) console.error(error.stack);
    process.exitCode = 1;
  });
}
