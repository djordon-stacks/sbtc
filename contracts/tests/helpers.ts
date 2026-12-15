import { mapGet, rov, varGet } from "@clarigen/test";
import { project, accounts } from "./clarigen-types";
import { cvToValue, projectFactory, projectErrors } from "@clarigen/core";
import { poxAddressToTuple, poxAddressToBtcAddress } from "@stacks/stacking";
import { c32ToB58 } from "c32check";
import {
  AddressHashMode,
  AddressVersion,
  addressFromPublicKeys,
  addressToString,
  bufferCV,
  createStacksPublicKey,
  tupleCV,
} from "@stacks/transactions";
import * as secp from "@noble/secp256k1";
import { hex } from "@scure/base";
import { sha256 as nobleSha256 } from "@scure/btc-signer/utils.js";

export const contracts = projectFactory(project, "simnet");

export const deployer = accounts.deployer.address;
export const alice = accounts.wallet_1.address;
export const bob = accounts.wallet_2.address;
export const charlie = accounts.wallet_3.address;

export const registry = contracts.sbtcRegistry;
export const deposit = contracts.sbtcDeposit;
export const deposit2 = contracts.sbtcDepositUpdateTest;
export const signers = contracts.sbtcBootstrapSigners;
export const withdrawal = contracts.sbtcWithdrawal;
export const token = contracts.sbtcToken;
export const tokenTest = contracts.sbtcTokenTest;
export const depositUpdate = contracts.sbtcDepositUpdateTest;
export const bitcoin = contracts.sbtcBitcoin;
export const settlement = contracts.sbtcSettlement;
export const settlementDeposit = contracts.sbtcSettlementDeposit;
export const settlementWithdrawal = contracts.sbtcSettlementWithdrawal;

export const controllerId = `${accounts.deployer.address}.controller`;

const _errors = projectErrors(project);

export const errors = {
  registry: _errors.sbtcRegistry,
  deposit: _errors.sbtcDeposit,
  signers: _errors.sbtcBootstrapSigners,
  withdrawal: _errors.sbtcWithdrawal,
  token: _errors.sbtcToken,
  bitcoin: _errors.sbtcBitcoin,
  settlement: _errors.sbtcSettlement,
  settlementDeposit: _errors.sbtcSettlementDeposit,
  settlementWithdrawal: _errors.sbtcSettlementWithdrawal,
};

export function getLastWithdrawalRequestId() {
  return varGet(
    registry.identifier,
    registry.variables.lastWithdrawalRequestId
  );
}

export function getWithdrawalRequest(id: number | bigint) {
  return mapGet(registry.identifier, registry.maps.withdrawalRequests, id);
}

export function currentSignerAddr() {
  return rov(registry.getCurrentSignerPrincipal());
}

/**
 * Helper function to convert a BTC address string to a PoX address
 * in the "JS Native" format
 */
export function btcAddressToPoxAddress(addr: string): {
  version: Uint8Array;
  hashbytes: Uint8Array;
} {
  const cv = poxAddressToTuple(addr);
  return cvToValue(cv);
}

/**
 * Convert a STX address string to a BTC address.
 * Mainly a helper function for generating BTC addresses.
 */
export function stxAddrToBtcAddr(stxAddr: string, version?: number) {
  return c32ToB58(stxAddr, version);
}

/**
 * Helper function to convert a PoX address in the "JS Native" format
 * to a BTC address string
 */
export function poxAddrToBtcAddress(poxAddr: {
  version: Uint8Array;
  hashbytes: Uint8Array;
}) {
  const cv = tupleCV({
    version: bufferCV(poxAddr.version),
    hashbytes: bufferCV(poxAddr.hashbytes),
  });
  return poxAddressToBtcAddress(cv, "mainnet");
}

/**
 * Convert a STX address (string) to a pox address
 */
export function stxAddressToPoxAddress(stxAddr: string) {
  return btcAddressToPoxAddress(stxAddrToBtcAddr(stxAddr, 0));
}

export const randomPrivateKey = secp.utils.randomSecretKey;

/**
 * Get a random public key
 */
export function randomPublicKey() {
  return secp.getPublicKey(randomPrivateKey(), true);
}

/**
 * Generate a list of random public keys
 */
export function randomPublicKeys(n = 15) {
  return Array.from({ length: n }, () => randomPublicKey());
}

/**
 * Given a list of public keys and a threshold,
 * construct a multisig Stacks principal
 */
export function constructMultisigAddress(
  pubkeys: Uint8Array[],
  m: number | bigint,
  isTestnet = true
) {
  return addressToString(
    addressFromPublicKeys(
      isTestnet
        ? AddressVersion.TestnetMultiSig
        : AddressVersion.MainnetMultiSig,
      AddressHashMode.P2SH,
      Number(m),
      pubkeys.map((k) => createStacksPublicKey(hex.encode(k)))
    )
  );
}

export function getCurrentBurnInfo() {
  if (simnet.blockHeight === 1) {
    simnet.mineEmptyBlocks(1);
  }
  const burnHeight = simnet.burnBlockHeight;
  const burnHash = rov(deposit.getBurnHeader(burnHeight));
  if (burnHash === null) {
    throw new Error("No burn header found for current height");
  }
  return { burnHeight: burnHeight, burnHash };
}

/*
 * Bitcoin helpers for the settlement tests.
 *
 * Txids passed around here are in the displayed order, which is the
 * order Stacks uses. Merkle roots and merkle proof hashes are in the
 * order Bitcoin hashes them.
 */

export function sha256(data: Uint8Array) {
  return Uint8Array.from(nobleSha256(data));
}

export function sha256d(data: Uint8Array) {
  return sha256(sha256(data));
}

export function reverseBytes(data: Uint8Array) {
  return Uint8Array.from(data).reverse();
}

export function concatBytes(...parts: Uint8Array[]) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function randomBytes(n: number) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 32) {
    out.set(randomPrivateKey().slice(0, Math.min(32, n - i)), i);
  }
  return out;
}

/** Bitcoin's CompactSize encoding of an integer */
export function varint(n: number | bigint) {
  const value = BigInt(n);
  if (value < 0xfdn) return new Uint8Array([Number(value)]);
  if (value <= 0xffffn)
    return concatBytes(new Uint8Array([0xfd]), uintLE(value, 2));
  if (value <= 0xffffffffn)
    return concatBytes(new Uint8Array([0xfe]), uintLE(value, 4));
  return concatBytes(new Uint8Array([0xff]), uintLE(value, 8));
}

export function uintLE(n: number | bigint, size: number) {
  let value = BigInt(n);
  const out = new Uint8Array(size);
  for (let i = 0; i < size; i++) {
    out[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  return out;
}

export type BtcInput = {
  /** The prevout txid, in the displayed order */
  txid: Uint8Array;
  vout: number | bigint;
  scriptSig?: Uint8Array;
  sequence?: number;
};

export type BtcOutput = {
  value: number | bigint;
  script: Uint8Array;
};

/** Serialize a transaction without witness data */
export function serializeTx({
  version = 2,
  inputs,
  outputs,
  locktime = 0,
}: {
  version?: number;
  inputs: BtcInput[];
  outputs: BtcOutput[];
  locktime?: number;
}) {
  return concatBytes(
    uintLE(version, 4),
    varint(inputs.length),
    ...inputs.flatMap((input) => {
      const scriptSig = input.scriptSig ?? new Uint8Array();
      return [
        reverseBytes(input.txid),
        uintLE(input.vout, 4),
        varint(scriptSig.length),
        scriptSig,
        uintLE(input.sequence ?? 0xfffffffd, 4),
      ];
    }),
    varint(outputs.length),
    ...outputs.flatMap((output) => [
      uintLE(output.value, 8),
      varint(output.script.length),
      output.script,
    ]),
    uintLE(locktime, 4)
  );
}

/** The txid of a serialized transaction, in the displayed order */
export function txidOf(tx: Uint8Array) {
  return reverseBytes(sha256d(tx));
}

/**
 * Compute a block's merkle root from its leaves (txids in the order
 * Bitcoin hashes them) and the merkle branch of the leaf at `index`.
 */
export function merkleProof(leaves: Uint8Array[], index: number) {
  let level = leaves;
  let position = index;
  const hashes: Uint8Array[] = [];
  while (level.length > 1) {
    if (level.length % 2 === 1) {
      level = [...level, level[level.length - 1]];
    }
    hashes.push(level[position ^ 1]);
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(sha256d(concatBytes(level[i], level[i + 1])));
    }
    level = next;
    position >>= 1;
  }
  return {
    root: level[0],
    proof: {
      txIndex: BigInt(index),
      txCount: BigInt(leaves.length),
      hashes,
    },
  };
}

/**
 * Put a transaction at `index` in a block of `size` transactions, the
 * others random, and return the merkle root and the transaction's proof.
 */
export function blockWith(tx: Uint8Array, size = 5, index = 2) {
  const leaves = Array.from({ length: size }, () => randomBytes(32));
  leaves[index] = sha256d(tx);
  return merkleProof(leaves, index);
}

/** An 80-byte block header with the given merkle root */
export function headerWith(merkleRoot: Uint8Array) {
  return concatBytes(
    uintLE(0x20000000, 4),
    randomBytes(32),
    merkleRoot,
    uintLE(1700000000, 4),
    uintLE(0x1d00ffff, 4),
    uintLE(0, 4)
  );
}
