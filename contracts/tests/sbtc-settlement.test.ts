import { CoreNodeEventType, cvToValue } from "@clarigen/core";
import {
  filterEvents,
  rov,
  rovOk,
  tx as callTx,
  txErr,
  txOk,
} from "@clarigen/test";
import { hex } from "@scure/base";
import * as secp256k1 from "@noble/secp256k1";
import { hash160 as bitcoinHash160 } from "@scure/btc-signer/utils.js";
import { c32address } from "c32check";
import { OutScript } from "@scure/btc-signer";
import { Cl } from "@stacks/transactions";
import { beforeEach, describe, expect, test } from "vitest";
import {
  alice,
  blockWith,
  bob,
  BtcInput,
  BtcOutput,
  charlie,
  concatBytes,
  constructMultisigAddress,
  deployer,
  deposit,
  errors,
  getCurrentBurnInfo,
  headerWith,
  randomBytes,
  randomPublicKey,
  randomPublicKeys,
  registry,
  serializeTx,
  settlement,
  settlementDeposit,
  settlementWithdrawal,
  signers,
  stxAddressToPoxAddress,
  token,
  txidOf,
  withdrawal,
} from "./helpers";

type Settlement = {
  deposits: {
    txid: Uint8Array;
    voutIndex: bigint;
    amount: bigint;
    recipient: string;
  }[];
  withdrawals: bigint[];
};

type Utxo = { txid: Uint8Array; vout: bigint; height: bigint; amount: bigint };

/** The amount of the signers' UTXO that `activate` stores */
const initialAmount = 1_000_000n;

const governanceRole = new Uint8Array([0]);
const depositRole = new Uint8Array([1]);
const withdrawalRole = new Uint8Array([2]);

const alicePoxAddr = stxAddressToPoxAddress(alice);
const aliceScript = OutScript.encode({
  type: "pkh",
  hash: alicePoxAddr.hashbytes,
});

function scriptOf(recipient: { version: Uint8Array; hashbytes: Uint8Array }) {
  const script = rov(settlementWithdrawal.recipientScript(recipient));
  if (script === null) throw new Error("recipient has no output script");
  return script;
}

function newSettlement(fields: Partial<Settlement> = {}): Settlement {
  return {
    deposits: [],
    withdrawals: [],
    ...fields,
  };
}

function newDeposit(amount = 100_000n, recipient: string = alice) {
  return { txid: randomBytes(32), voutIndex: 0n, amount, recipient };
}

/** A P2TR script for the signers' new UTXO */
function signersScript() {
  return OutScript.encode({ type: "tr", pubkey: randomPublicKey().slice(1) });
}

/**
 * An OP_RETURN pushing `<magic> 0x03 <commitment> <withdrawalIds>`, with
 * testnet magic bytes. Data longer than 75 bytes takes an OP_PUSHDATA1.
 */
function commitmentScript(
  commitment: Uint8Array,
  withdrawalIds: Uint8Array = new Uint8Array(),
) {
  const data = concatBytes(
    new Uint8Array([0x54, 0x32, 0x03]),
    commitment,
    withdrawalIds,
  );
  const push =
    data.length <= 75
      ? new Uint8Array([data.length])
      : new Uint8Array([0x4c, data.length]);
  return concatBytes(new Uint8Array([0x6a]), push, data);
}

function commitment(data: Settlement) {
  const value = rov(settlement.settlementCommitment(data));
  if (!value) throw new Error("No commitment");
  return value;
}

/**
 * Build a sweep with the layout `settle` expects: input 0 spends `utxo`,
 * input i + 1 spends deposit i, output 0 is the new signers' UTXO, output
 * 1 commits to `data`, and output i + 2 is `withdrawalOutputs[i]`. Output
 * 0 holds what is left after the outputs and `txFee`. `signedAt` is the
 * Bitcoin height the signers sign the sweep at, its locktime.
 */
function buildSweep(
  utxo: { txid: Uint8Array; vout: bigint; amount?: bigint },
  data: Settlement,
  withdrawalOutputs: BtcOutput[] = [],
  overrides: {
    commitment?: Uint8Array;
    inputs?: BtcInput[];
    outputs?: BtcOutput[];
    signedAt?: bigint;
    txFee?: bigint;
  } = {},
) {
  const signersAmount =
    (utxo.amount ?? initialAmount) +
    data.deposits.reduce((total, d) => total + d.amount, 0n) -
    withdrawalOutputs.reduce((total, o) => total + BigInt(o.value), 0n) -
    (overrides.txFee ?? 0n);
  const inputs = overrides.inputs ?? [
    { txid: utxo.txid, vout: utxo.vout },
    ...data.deposits.map((d) => ({ txid: d.txid, vout: d.voutIndex })),
  ];
  const outputs = overrides.outputs ?? [
    { value: signersAmount, script: signersScript() },
    {
      value: 0n,
      script: commitmentScript(overrides.commitment ?? commitment(data)),
    },
    ...withdrawalOutputs,
  ];
  const locktime = Number(overrides.signedAt ?? 0n);
  return serializeTx({ inputs, outputs, locktime });
}

/**
 * Settle a sweep through `settle-verified`, putting it in a block whose
 * header hash is `burnHash`.
 */
function settleSweep(
  sweep: Uint8Array,
  data: Settlement,
  height: number | bigint,
  opts: {
    burnHash?: Uint8Array;
    merkleRoot?: Uint8Array;
    sender?: string;
  } = {},
) {
  const { root, proof } = blockWith(sweep);
  const receipt = callTx(
    settlement.settleVerified(
      opts.merkleRoot ?? root,
      opts.burnHash ?? randomBytes(32),
      height,
      sweep,
      proof,
      data,
    ),
    opts.sender ?? bob,
  );
  // Private functions come back as a response: `value` is the ok value,
  // `true`, or the error code.
  return { ...receipt, value: receipt.value.value };
}

function signersUtxo(): Utxo {
  const utxo = rov(settlement.getSignersUtxo());
  if (!utxo) throw new Error("Not initialized");
  return utxo;
}

/** The hash of the Bitcoin block at this height */
function burnHashAt(height: bigint) {
  const burnHash = rov(deposit.getBurnHeader(height));
  if (!burnHash) throw new Error("No Bitcoin block at this height");
  return burnHash;
}

/**
 * Activate sbtc-settlement as the signer principal, which sets the
 * signers' UTXO and takes the deposit, withdrawal and governance roles
 */
function activate(height = BigInt(simnet.burnBlockHeight)) {
  const utxo = {
    txid: randomBytes(32),
    vout: 1n,
    height,
    amount: initialAmount,
  };
  txOk(settlement.activate(utxo, burnHashAt(height)), deployer);
  return utxo;
}

/** The contracts that hold the governance, deposit and withdrawal roles */
function roleHolders() {
  return [governanceRole, depositRole, withdrawalRole].map((role) =>
    rov(registry.getActiveProtocol(role)),
  );
}

/** Mint sBTC through the bootstrap signers, before activation */
function fund(recipient: string, amount: bigint) {
  const { burnHeight, burnHash } = getCurrentBurnInfo();
  txOk(
    deposit.completeDepositWrapper({
      txid: randomBytes(32),
      voutIndex: 0,
      amount,
      recipient,
      burnHash,
      burnHeight,
      sweepTxid: randomBytes(32),
    }),
    deployer,
  );
}

/**
 * Activate sbtc-settlement. `beforeHandoff` runs while the original
 * contracts still hold the roles.
 */
function setup({
  funded = 0n,
  beforeHandoff,
}: { funded?: bigint; beforeHandoff?: () => void } = {}) {
  if (funded > 0n) fund(alice, funded);
  beforeHandoff?.();
  return activate();
}

function requestWithdrawal(
  amount = 10_000n,
  maxFee = 1_000n,
  recipient = alicePoxAddr,
) {
  const id = txOk(
    settlementWithdrawal.initiateWithdrawalRequest({
      amount,
      recipient,
      maxFee,
    }),
    alice,
  ).value;
  const request = rov(registry.getWithdrawalRequest(id));
  if (!request) throw new Error("Request not stored");
  return { id, ...request };
}

type Event = { topic: string; result?: { isOk: boolean; value: unknown } };

function printEvents(events: Parameters<typeof filterEvents>[0]): Event[] {
  return filterEvents(events, CoreNodeEventType.ContractEvent).map((e) =>
    cvToValue(e.data.value, true),
  );
}

/** The `result` of each event with the given topic, ok or err code */
function results(events: Parameters<typeof filterEvents>[0], topic: string) {
  return printEvents(events)
    .filter((e) => e.topic === topic)
    .map((e) => {
      const result = e.result as { isOk: boolean; value: unknown };
      return result.isOk ? "ok" : result.value;
    });
}

function balance(who: string) {
  return rovOk(token.getBalanceAvailable(who));
}

function lockedBalance(who: string) {
  return rovOk(token.getBalanceLocked(who));
}

describe("activate", () => {
  const utxo = { txid: randomBytes(32), vout: 3n, height: 7n, amount: 5n };
  let burnHash: Uint8Array;
  beforeEach(() => {
    simnet.mineEmptyBurnBlocks(10);
    burnHash = burnHashAt(utxo.height);
  });
  const originalHolders = [
    signers.identifier,
    deposit.identifier,
    withdrawal.identifier,
  ];
  const settlementHolders = [
    settlement.identifier,
    settlementDeposit.identifier,
    settlementWithdrawal.identifier,
  ];

  test("only the signer principal can activate", () => {
    expect(txErr(settlement.activate(utxo, burnHash), alice).value).toEqual(
      errors.signers.ERR_INVALID_CALLER,
    );
    expect(rov(settlement.getSignersUtxo())).toBeNull();
    expect(roleHolders()).toEqual(originalHolders);
  });

  test("stores the UTXO and takes every role", () => {
    expect(rov(settlement.isActive())).toBe(false);
    expect(roleHolders()).toEqual(originalHolders);
    txOk(settlement.activate(utxo, burnHash), deployer);
    expect(signersUtxo()).toEqual(utxo);
    // Nothing expires before a sweep settles
    expect(rov(settlement.getExpiryHeight())).toEqual(0n);
    expect(rov(settlement.isActive())).toBe(true);
    expect(roleHolders()).toEqual(settlementHolders);
  });

  test("happens once", () => {
    txOk(settlement.activate(utxo, burnHash), deployer);
    expect(
      txErr(settlement.activate({ ...utxo, vout: 4n }, burnHash), deployer)
        .value,
    ).toEqual(errors.settlement.ERR_ALREADY_ACTIVATED);
    expect(signersUtxo()).toEqual(utxo);
  });

  test("takes only the hash of the UTXO's block", () => {
    const future = BigInt(simnet.burnBlockHeight + 10);
    for (const [height, hash] of [
      // A reorg of the UTXO's block
      [utxo.height, randomBytes(32)],
      [utxo.height + 1n, burnHash],
      [future, burnHash],
    ] as const) {
      expect(
        txErr(settlement.activate({ ...utxo, height }, hash), deployer).value,
      ).toEqual(errors.settlement.ERR_SWEEP_BLOCK);
    }
    expect(rov(settlement.getSignersUtxo())).toBeNull();
    expect(roleHolders()).toEqual(originalHolders);
  });

  // After a reorg, Stacks nodes replay the completions and `activate` from
  // the orphaned fork.
  test("fails along with replayed completions after a reorg", () => {
    fund(alice, 1_000_000n);
    const requestId = txOk(
      withdrawal.initiateWithdrawalRequest({
        amount: 10_000n,
        recipient: alicePoxAddr,
        maxFee: 1_000n,
      }),
      alice,
    ).value;
    simnet.mineEmptyBurnBlocks(5);
    const { burnHeight, burnHash } = getCurrentBurnInfo();
    const orphanedHash = randomBytes(32);
    const sweepTxid = randomBytes(32);
    // The sweep creates the signers' UTXO, and pays both requests.
    const height = BigInt(burnHeight);
    const sweepUtxo = { ...utxo, txid: sweepTxid, vout: 0n, height };
    const complete = (burnHash: Uint8Array) =>
      deposit.completeDepositWrapper({
        txid: utxo.txid,
        voutIndex: 0,
        amount: 50_000n,
        recipient: bob,
        burnHash,
        burnHeight,
        sweepTxid,
      });
    const accept = (burnHash: Uint8Array) =>
      withdrawal.acceptWithdrawalRequest({
        requestId,
        bitcoinTxid: sweepTxid,
        signerBitmap: 0n,
        outputIndex: 2n,
        fee: 500n,
        burnHash,
        burnHeight,
        sweepTxid,
      });

    txErr(complete(orphanedHash), deployer);
    txErr(accept(orphanedHash), deployer);
    expect(
      txErr(settlement.activate(sweepUtxo, orphanedHash), deployer).value,
    ).toEqual(errors.settlement.ERR_SWEEP_BLOCK);

    // So the signers can still complete the requests on the new fork.
    txOk(complete(burnHash), deployer);
    txOk(accept(burnHash), deployer);
    txOk(settlement.activate(sweepUtxo, burnHash), deployer);
    expect(roleHolders()).toEqual(settlementHolders);
  });

  test("changes nothing if a role cannot move", () => {
    // sbtc-bootstrap-signers no longer holds governance.
    txOk(
      signers.updateProtocolContractWrapper(
        governanceRole,
        settlement.identifier,
      ),
      deployer,
    );
    expect(txErr(settlement.activate(utxo, burnHash), deployer).value).toEqual(
      errors.registry.ERR_UNAUTHORIZED,
    );
    expect(rov(settlement.getSignersUtxo())).toBeNull();
    expect(roleHolders()).toEqual([
      settlement.identifier,
      deposit.identifier,
      withdrawal.identifier,
    ]);
  });
});

describe("set-signers-utxo", () => {
  test("only the signer principal can set it, after activation", () => {
    const utxo = { txid: randomBytes(32), vout: 0n, height: 1n, amount: 1n };
    expect(txErr(settlement.setSignersUtxo(utxo), deployer).value).toEqual(
      errors.settlement.ERR_NOT_INITIALIZED,
    );
    const stored = activate();
    expect(txErr(settlement.setSignersUtxo(utxo), alice).value).toEqual(
      errors.settlement.ERR_UNAUTHORIZED,
    );
    expect(signersUtxo()).toEqual(stored);
  });

  test("the signer principal can move past a sweep that cannot settle", () => {
    const utxo = setup();
    const data = newSettlement();
    const sweep = buildSweep(utxo, data, [], { signedAt: 129n });
    expect(settleSweep(sweep, data, 130).value).toEqual(true);

    // A transaction that spends the stored UTXO but cannot settle
    // confirms, and the signers point the contract at its output
    const recovered = {
      txid: randomBytes(32),
      vout: 0n,
      height: 140n,
      amount: 900_000n,
    };
    txOk(settlement.setSignersUtxo(recovered), deployer);
    expect(signersUtxo()).toEqual(recovered);
    // Later sweeps in the package of the one that could not settle can
    // still pay requests, so nothing more expires until one settles.
    expect(rov(settlement.getExpiryHeight())).toEqual(129n);

    const next = newSettlement({ deposits: [newDeposit()] });
    const nextSweep = buildSweep(recovered, next);
    expect(settleSweep(nextSweep, next, 141).value).toEqual(true);
    expect(balance(alice)).toEqual(100_000n);
  });
});

describe("token metadata governance", () => {
  test("only the current signer principal can update metadata after activation", () => {
    expect(txErr(settlement.setTokenName("new sBTC"), alice).value).toEqual(
      errors.settlement.ERR_UNAUTHORIZED,
    );
    // The token must also recognize the settlement contract as governance.
    expect(txErr(settlement.setTokenName("new sBTC"), deployer).value).toEqual(
      errors.registry.ERR_UNAUTHORIZED,
    );
    txOk(
      signers.updateProtocolContractWrapper(
        governanceRole,
        settlement.identifier,
      ),
      deployer,
    );

    expect(txErr(settlement.setTokenName("bad name"), alice).value).toEqual(
      errors.settlement.ERR_UNAUTHORIZED,
    );
    expect(
      txErr(
        token.protocolSetName({
          newName: "bad name",
          contractFlag: governanceRole,
        }),
        deployer,
      ).value,
    ).toEqual(errors.registry.ERR_UNAUTHORIZED);

    expect(txOk(settlement.setTokenName("new sBTC"), deployer).value).toBe(
      true,
    );
    expect(txOk(settlement.setTokenSymbol("NSBTC"), deployer).value).toBe(true);
    expect(
      txOk(settlement.setTokenUri("https://example.org/sbtc"), deployer).value,
    ).toBe(true);
    expect(rov(token.getName()).value).toEqual("new sBTC");
    expect(rov(token.getSymbol()).value).toEqual("NSBTC");
    expect(rov(token.getTokenUri()).value).toEqual("https://example.org/sbtc");

    expect(txOk(settlement.setTokenUri(null), deployer).value).toBe(true);
    expect(rov(token.getTokenUri()).value).toBeNull();
  });
});

describe("key sets", () => {
  test("numbers rotations and permits the same keys at different numbers", () => {
    const { burnHash } = getCurrentBurnInfo();
    const newKeys = randomPublicKeys(3).sort((a, b) =>
      hex.encode(a).localeCompare(hex.encode(b)),
    );
    const rotate = () => settlement.rotateKeys({ newKeys, threshold: 2n });

    expect(txErr(rotate(), bob).value).toEqual(
      errors.settlement.ERR_UNAUTHORIZED,
    );
    expect(rov(settlement.getKeySetCount())).toEqual(0n);
    expect(rov(settlement.getKeySet(0n))).toBeNull();
    txOk(
      signers.updateProtocolContractWrapper(
        governanceRole,
        settlement.identifier,
      ),
      deployer,
    );
    expect(rov(registry.getActiveProtocol(governanceRole))).toEqual(
      settlement.identifier,
    );
    expect(
      txErr(
        settlement.rotateKeys({
          newKeys,
          threshold: 1n,
        }),
        deployer,
      ).value,
    ).toEqual(errors.settlement.ERR_SIGNER_KEYS);

    const stxBalance = (principal: string) =>
      simnet.getAssetsMap().get("STX")?.get(principal) ?? 0n;
    const oldBalance = stxBalance(deployer);
    expect(oldBalance).toBeGreaterThan(0n);
    expect(txOk(rotate(), deployer).value).toBe(true);
    expect(rov(settlement.getKeySetCount())).toEqual(1n);
    expect(rov(settlement.getKeySet(1n))).toEqual({
      keys: newKeys,
      threshold: 2n,
    });
    expect(rov(registry.getCurrentSignerData()).currentSignerSet).toEqual(
      newKeys,
    );
    expect(rov(registry.getCurrentAggregatePubkey())).toEqual(
      concatBytes(new Uint8Array([0xff]), burnHash),
    );

    const currentSigner = rov(registry.getCurrentSignerPrincipal());
    expect(currentSigner).toEqual(constructMultisigAddress(newKeys, 2n));
    expect(stxBalance(deployer)).toBe(0n);
    expect(stxBalance(currentSigner)).toBe(oldBalance);
    expect(txErr(rotate(), currentSigner).value).toEqual(
      errors.registry.ERR_AGG_PUBKEY_REPLAY,
    );
    expect(rov(settlement.getKeySetCount())).toEqual(1n);

    simnet.mineEmptyBlocks(1);
    const nextHash = getCurrentBurnInfo().burnHash;
    expect(txOk(rotate(), currentSigner).value).toBe(true);
    expect(rov(settlement.getKeySetCount())).toEqual(2n);
    expect(stxBalance(currentSigner)).toBe(oldBalance);
    expect(rov(registry.getCurrentAggregatePubkey())).toEqual(
      concatBytes(new Uint8Array([0xff]), nextHash),
    );
    expect(rov(settlement.getKeySet(2n))).toEqual({
      keys: newKeys,
      threshold: 2n,
    });

    simnet.mineEmptyBlocks(1);
    const replacementKeys = randomPublicKeys(3).sort((a, b) =>
      hex.encode(a).localeCompare(hex.encode(b)),
    );
    expect(
      txOk(
        settlement.rotateKeys({
          newKeys: replacementKeys,
          threshold: 2n,
        }),
        currentSigner,
      ).value,
    ).toBe(true);
    expect(rov(settlement.getKeySetCount())).toEqual(3n);
    expect(rov(settlement.getKeySet(2n))).toEqual({
      keys: newKeys,
      threshold: 2n,
    });
    expect(rov(settlement.getKeySet(3n))).toEqual({
      keys: replacementKeys,
      threshold: 2n,
    });
    const replacementSigner = rov(registry.getCurrentSignerPrincipal());
    expect(replacementSigner).toEqual(
      constructMultisigAddress(replacementKeys, 2n),
    );
    expect(stxBalance(currentSigner)).toBe(0n);
    expect(stxBalance(replacementSigner)).toBe(oldBalance);
  });

  const scriptNumber = (n: number) =>
    n <= 16
      ? new Uint8Array([0x50 + n])
      : n < 128
        ? new Uint8Array([1, n])
        : new Uint8Array([2, 0x80, 0]);
  const principalFromScript = (keys: Uint8Array[], threshold: number) => {
    const script = concatBytes(
      scriptNumber(threshold),
      ...keys.map((key) => concatBytes(new Uint8Array([33]), key)),
      scriptNumber(keys.length),
      new Uint8Array([0xae]),
    );
    return c32address(0x15, hex.encode(bitcoinHash160(script)));
  };

  test.each([
    [16, 16],
    [17, 17],
    [127, 65],
    [128, 128],
  ])(
    "derives the wallet principal for %i keys and threshold %i",
    (count, threshold) => {
      const keys = randomPublicKeys(count).sort((a, b) =>
        hex.encode(a).localeCompare(hex.encode(b)),
      );
      txOk(
        signers.updateProtocolContractWrapper(
          governanceRole,
          settlement.identifier,
        ),
        deployer,
      );
      txOk(
        settlement.rotateKeys({
          newKeys: keys,
          threshold: BigInt(threshold),
        }),
        deployer,
      );
      expect(rov(registry.getCurrentSignerPrincipal())).toEqual(
        principalFromScript(keys, threshold),
      );
    },
  );

  test.each([
    [17, "SNA4M6FXZNYKFBV08Z7NGEBNDSAVC5RCAQ5A64KZ"],
    [128, "SN6X3HY1QXGRWQHQQ1N4RQP10RPZB0Z7X6CQWHH7"],
  ])("matches the Rust SignerWallet fixture for %i keys", (count, expected) => {
    const keys = Array.from({ length: count }, (_, index) =>
      secp256k1.getPublicKey(new Uint8Array(32).fill(index + 1), true),
    ).sort((a, b) => hex.encode(a).localeCompare(hex.encode(b)));
    txOk(
      signers.updateProtocolContractWrapper(
        governanceRole,
        settlement.identifier,
      ),
      deployer,
    );
    txOk(
      settlement.rotateKeys({
        newKeys: keys,
        threshold: BigInt(count),
      }),
      deployer,
    );
    expect(principalFromScript(keys, count)).toEqual(expected);
    expect(rov(registry.getCurrentSignerPrincipal())).toEqual(expected);
  });

  test("rejects unsorted and duplicate signer keys", () => {
    const keys = randomPublicKeys(3).sort((a, b) =>
      hex.encode(a).localeCompare(hex.encode(b)),
    );
    txOk(
      signers.updateProtocolContractWrapper(
        governanceRole,
        settlement.identifier,
      ),
      deployer,
    );
    const rotate = (newKeys: Uint8Array[]) =>
      settlement.rotateKeys({
        newKeys,
        threshold: 2n,
      });
    expect(txErr(rotate([...keys].reverse()), deployer).value).toEqual(
      errors.settlement.ERR_SIGNER_KEYS,
    );
    expect(
      txErr(rotate([keys[0]!, keys[0]!, keys[2]!]), deployer).value,
    ).toEqual(errors.settlement.ERR_SIGNER_KEYS);
    txOk(rotate(keys), deployer);
  });
});

describe("before activation", () => {
  test("settle fails before activation", () => {
    const data = newSettlement();
    const sweep = buildSweep({ txid: randomBytes(32), vout: 0n }, data);
    expect(settleSweep(sweep, data, 10).value).toEqual(
      errors.settlement.ERR_NOT_INITIALIZED,
    );
  });

  test("the signer principal can no longer mint after activation", () => {
    setup();
    simnet.mineEmptyBlocks(1);
    const burnHeight = simnet.burnBlockHeight - 1;
    const burnHash = rov(deposit.getBurnHeader(burnHeight));
    if (!burnHash) throw new Error("No burn header");
    expect(
      txErr(
        deposit.completeDepositWrapper({
          txid: randomBytes(32),
          voutIndex: 0,
          amount: 1000n,
          recipient: alice,
          burnHash,
          burnHeight,
          sweepTxid: randomBytes(32),
        }),
        deployer,
      ).value,
    ).toEqual(errors.registry.ERR_UNAUTHORIZED);
  });

  test("settle and reject fail once a role moves away", () => {
    const utxo = setup({ funded: 100_000n });
    const { id } = requestWithdrawal();
    // The settlement contract now holds governance and moves deposit back.
    txOk(
      settlement.updateProtocolContract(depositRole, deposit.identifier),
      deployer,
    );
    const data = newSettlement({ deposits: [newDeposit()] });
    expect(
      settleSweep(buildSweep(utxo, data), data, simnet.burnBlockHeight).value,
    ).toEqual(errors.settlement.ERR_NOT_ACTIVE);
    expect(signersUtxo()).toEqual(utxo);
    expect(txErr(settlement.reject(id), bob).value).toEqual(
      errors.settlement.ERR_NOT_ACTIVE,
    );
  });

  test("the role contracts only take calls from sbtc-settlement", () => {
    setup({ funded: 100_000n });
    const { id } = requestWithdrawal();
    const deposit = newDeposit();
    expect(
      txErr(
        settlementDeposit.completeDeposits({
          deposits: [deposit],
          inputs: [
            {
              txid: randomBytes(32),
              vout: 0n,
              scriptSig: new Uint8Array(),
              sequence: 0n,
            },
            {
              txid: deposit.txid,
              vout: 0n,
              scriptSig: new Uint8Array(),
              sequence: 0n,
            },
          ],
          fee: 100n,
          burnHash: randomBytes(32),
          burnHeight: 1n,
          sweepTxid: randomBytes(32),
        }),
        alice,
      ).value,
    ).toEqual(errors.settlementDeposit.ERR_INVALID_CALLER);
    expect(
      txErr(
        settlementWithdrawal.settleWithdrawals({
          requests: [id],
          outputs: [
            { value: 1n, script: new Uint8Array() },
            { value: 0n, script: new Uint8Array() },
            { value: 10_000n, script: aliceScript },
          ],
          sweepFee: 1n,
          burnHash: randomBytes(32),
          burnHeight: 1n,
          sweepTxid: randomBytes(32),
          expiryHeight: 0n,
        }),
        alice,
      ).value,
    ).toEqual(errors.settlementWithdrawal.ERR_INVALID_CALLER);
    expect(
      txErr(settlementWithdrawal.rejectWithdrawal(id, 1_000n), alice).value,
    ).toEqual(errors.settlementWithdrawal.ERR_INVALID_CALLER);
  });

  test("settle checks the header against the burn chain", () => {
    const utxo = setup();
    const data = newSettlement();
    const sweep = buildSweep(utxo, data);
    const { root, proof } = blockWith(sweep);
    const header = headerWith(root);
    simnet.mineEmptyBlocks(2);
    const height = simnet.burnBlockHeight - 1;
    expect(
      txErr(settlement.settle(header, height, sweep, proof, data), bob).value,
    ).toEqual(errors.bitcoin.ERR_HEADER_MISMATCH);
    expect(signersUtxo()).toEqual(utxo);
  });
});

describe("settling a sweep", () => {
  test("mints deposits and records them", () => {
    const utxo = setup();
    const deposits = [newDeposit(100_000n, alice), newDeposit(2_000n, bob)];
    const data = newSettlement({ deposits });
    // Each deposit pays half of the fee
    const sweep = buildSweep(utxo, data, [], { txFee: 3_000n });
    const burnHash = randomBytes(32);
    const receipt = settleSweep(sweep, data, 120, {
      burnHash,
      sender: charlie,
    });
    expect(receipt.value).toEqual(true);

    expect(balance(alice)).toEqual(98_500n);
    expect(balance(bob)).toEqual(500n);
    // The registry records the minted amount
    expect(rov(registry.getCompletedDeposit(deposits[0].txid, 0n))).toEqual({
      amount: 98_500n,
      recipient: alice,
      sweepTxid: txidOf(sweep),
      sweepBurnHash: burnHash,
      sweepBurnHeight: 120n,
    });
    // The settlement deposit contract adds the fee the deposit paid
    expect(
      rov(settlementDeposit.getCompletedDeposit(deposits[0].txid, 0n)),
    ).toEqual({
      amount: 98_500n,
      fee: 1_500n,
      recipient: alice,
      sweepTxid: txidOf(sweep),
      sweepBurnHash: burnHash,
      sweepBurnHeight: 120n,
    });
    expect(
      rov(settlementDeposit.getCompletedDeposit(deposits[1].txid, 0n))?.fee,
    ).toEqual(1_500n);
    expect(results(receipt.events, "settle-deposit")).toEqual(["ok", "ok"]);
    const [event] = printEvents(receipt.events).filter(
      (e) => e.topic === "settle-deposit",
    );
    expect(event).toMatchObject({
      amount: 100_000n,
      result: { isOk: true, value: 1_500n },
    });
  });

  test("skips completed deposits and those the fee leaves nothing", () => {
    const utxo = setup();
    const done = newDeposit(5_000n, alice);
    const first = newSettlement({ deposits: [done] });
    const firstSweep = buildSweep(utxo, first);
    expect(settleSweep(firstSweep, first, 120).value).toEqual(true);

    // Each of the four deposits is charged 100 sats
    const dust = newDeposit(100n, bob);
    const oneSat = newDeposit(101n, charlie);
    const good = newDeposit(7_000n, charlie);
    const second = newSettlement({ deposits: [done, dust, oneSat, good] });
    const secondSweep = buildSweep(signersUtxo(), second, [], { txFee: 400n });
    const receipt = settleSweep(secondSweep, second, 121);
    expect(receipt.value).toEqual(true);
    expect(results(receipt.events, "settle-deposit")).toEqual([
      errors.settlementDeposit.ERR_DEPOSIT_REPLAY,
      errors.settlementDeposit.ERR_FEE_EXCEEDS_AMOUNT,
      "ok",
      "ok",
    ]);
    expect(balance(alice)).toEqual(5_000n);
    expect(balance(bob)).toEqual(0n);
    // One sat is enough to mint
    expect(rov(registry.getCompletedDeposit(oneSat.txid, 0n))?.amount).toEqual(
      1n,
    );
    expect(balance(charlie)).toEqual(6_901n);
    expect(rov(registry.getDepositStatus(dust.txid, 0n))).toBeNull();
    expect(
      rov(settlementDeposit.getCompletedDeposit(dust.txid, 0n)),
    ).toBeNull();
    // The completed deposit still points at the first sweep
    expect(rov(registry.getCompletedDeposit(done.txid, 0n))?.sweepTxid).toEqual(
      txidOf(firstSweep),
    );
  });

  test("finishes a sweep that the original contracts partly completed", () => {
    // Both the deposits and the withdrawals are in one sweep, which
    // confirmed before activation. The original contracts completed the
    // first of each.
    const deposits = [newDeposit(5_000n, bob), newDeposit(7_000n, charlie)];
    const withdrawals: bigint[] = [];
    const utxo = setup({
      funded: 100_000n,
      beforeHandoff: () => {
        withdrawals.push(requestBeforeHandoff().id, requestBeforeHandoff().id);
        const { burnHeight, burnHash } = getCurrentBurnInfo();
        const sweepTxid = randomBytes(32);
        txOk(
          deposit.completeDepositWrapper({
            txid: deposits[0].txid,
            voutIndex: deposits[0].voutIndex,
            amount: deposits[0].amount,
            recipient: deposits[0].recipient,
            burnHash,
            burnHeight,
            sweepTxid,
          }),
          deployer,
        );
        txOk(
          withdrawal.acceptWithdrawalRequest({
            requestId: withdrawals[0],
            bitcoinTxid: randomBytes(32),
            signerBitmap: 0n,
            outputIndex: 2n,
            fee: 1_000n,
            burnHash,
            burnHeight,
            sweepTxid,
          }),
          deployer,
        );
      },
    });
    expect(balance(alice)).toEqual(78_000n);
    expect(lockedBalance(alice)).toEqual(11_000n);

    const data = newSettlement({ deposits, withdrawals });
    const output = { value: 10_000n, script: aliceScript };
    const sweep = buildSweep(utxo, data, [output, output]);
    // The sweep confirms after the block with the withdrawal requests.
    const receipt = settleSweep(sweep, data, simnet.burnBlockHeight + 1);
    expect(receipt.value).toEqual(true);
    expect(results(receipt.events, "settle-deposit")).toEqual([
      errors.settlementDeposit.ERR_DEPOSIT_REPLAY,
      "ok",
    ]);
    expect(results(receipt.events, "settle-withdrawal")).toEqual([
      errors.settlementWithdrawal.ERR_ALREADY_PROCESSED,
      "ok",
    ]);

    // Each request is completed once. The sweep paid no fee, so the second
    // withdrawal gets its whole max fee back.
    expect(balance(bob)).toEqual(5_000n);
    expect(balance(charlie)).toEqual(7_000n);
    expect(balance(alice)).toEqual(79_000n);
    expect(lockedBalance(alice)).toEqual(0n);
    expect(signersUtxo().txid).toEqual(txidOf(sweep));
  });

  test("skips a deposit that its input does not spend", () => {
    const utxo = setup();
    const deposits = [newDeposit(), newDeposit(), newDeposit()];
    const data = newSettlement({ deposits });
    const inputs = [
      { txid: utxo.txid, vout: utxo.vout },
      { txid: deposits[0].txid, vout: 0 },
      // The wrong vout
      { txid: deposits[1].txid, vout: 1 },
      // The wrong txid
      { txid: randomBytes(32), vout: 0 },
    ];
    const sweep = buildSweep(utxo, data, [], { inputs });
    const receipt = settleSweep(sweep, data, 120);
    expect(receipt.value).toEqual(true);
    expect(results(receipt.events, "settle-deposit")).toEqual([
      "ok",
      errors.settlementDeposit.ERR_DEPOSIT_OUTPOINT,
      errors.settlementDeposit.ERR_DEPOSIT_OUTPOINT,
    ]);
    expect(balance(alice)).toEqual(100_000n);
  });

  test("fails, changing nothing, when the sweep does not match", () => {
    const utxo = setup();
    const deposits = [newDeposit()];
    const data = newSettlement({ deposits });

    function expectFailure(
      sweep: Uint8Array,
      error: bigint,
      merkleRoot?: Uint8Array,
    ) {
      expect(settleSweep(sweep, data, 120, { merkleRoot }).value).toEqual(
        error,
      );
      expect(signersUtxo()).toEqual(utxo);
      expect(balance(alice)).toEqual(0n);
    }

    // Input 0 spends another outpoint
    expectFailure(
      buildSweep({ txid: randomBytes(32), vout: utxo.vout }, data),
      errors.settlement.ERR_SIGNERS_INPUT,
    );
    expectFailure(
      buildSweep({ txid: utxo.txid, vout: utxo.vout + 1n }, data),
      errors.settlement.ERR_SIGNERS_INPUT,
    );
    // The commitment is to other data
    expectFailure(
      buildSweep(utxo, data, [], {
        commitment: commitment({
          ...data,
          deposits: [{ ...deposits[0], amount: deposits[0].amount + 1n }],
        }),
      }),
      errors.settlement.ERR_COMMITMENT,
    );
    // An extra input
    expectFailure(
      buildSweep(utxo, data, [], {
        inputs: [
          { txid: utxo.txid, vout: utxo.vout },
          { txid: deposits[0].txid, vout: 0 },
          { txid: randomBytes(32), vout: 0 },
        ],
      }),
      errors.settlement.ERR_INPUT_COUNT,
    );
    // A missing input
    expectFailure(
      buildSweep(utxo, data, [], {
        inputs: [{ txid: utxo.txid, vout: utxo.vout }],
      }),
      errors.settlement.ERR_INPUT_COUNT,
    );
    // An extra output
    expectFailure(
      buildSweep(utxo, data, [{ value: 1000n, script: aliceScript }]),
      errors.settlement.ERR_OUTPUT_COUNT,
    );
    // No commitment output
    expectFailure(
      buildSweep(utxo, data, [], {
        outputs: [{ value: 1000n, script: signersScript() }],
      }),
      errors.settlement.ERR_OUTPUT_COUNT,
    );
    // The commitment has the wrong version byte, or the script is longer
    // than its push says
    const good = commitmentScript(commitment(data));
    for (const script of [
      Uint8Array.from(good).fill(0x02, 4, 5),
      concatBytes(good, new Uint8Array([0])),
    ]) {
      expectFailure(
        buildSweep(utxo, data, [], {
          outputs: [
            { value: 1000n, script: signersScript() },
            { value: 0n, script },
          ],
        }),
        errors.settlement.ERR_COMMITMENT,
      );
    }
    // A sweep that is not in the block
    expectFailure(
      buildSweep(utxo, data),
      errors.bitcoin.ERR_MERKLE_PROOF,
      randomBytes(32),
    );
  });

  test("stores the new UTXO and chains sweeps", () => {
    const utxo = setup();
    const first = newSettlement({ deposits: [newDeposit(1_000n)] });
    const firstSweep = buildSweep(utxo, first);
    const firstReceipt = settleSweep(firstSweep, first, 130);
    expect(firstReceipt.value).toEqual(true);

    const afterFirst = {
      txid: txidOf(firstSweep),
      vout: 0n,
      height: 130n,
      amount: initialAmount + 1_000n,
    };
    expect(signersUtxo()).toEqual(afterFirst);
    const [settleEvent] = printEvents(firstReceipt.events).filter(
      (e) => e.topic === "settle",
    );
    expect(settleEvent).toMatchObject({
      sweepTxid: afterFirst.txid,
      burnHeight: 130n,
      signersUtxo: afterFirst,
    });

    // The same sweep cannot be settled twice
    expect(settleSweep(firstSweep, first, 130).value).toEqual(
      errors.settlement.ERR_SIGNERS_INPUT,
    );

    // A sweep that spends the new UTXO, in the same block
    const second = newSettlement({ deposits: [newDeposit(2_000n)] });
    const secondSweep = buildSweep(afterFirst, second);
    expect(settleSweep(secondSweep, second, 130).value).toEqual(true);
    expect(signersUtxo()).toEqual({
      txid: txidOf(secondSweep),
      vout: 0n,
      height: 130n,
      amount: initialAmount + 3_000n,
    });
    expect(balance(alice)).toEqual(3_000n);
  });

  test("sbtc-settlement prints every settle event", () => {
    setup({ funded: 100_000n });
    const [paid, expired] = [requestWithdrawal(), requestWithdrawal()];
    const data = newSettlement({
      deposits: [newDeposit()],
      withdrawals: [paid.id],
    });
    // The sweep is signed after the deadline of both requests. The signers
    // would not sign it, but the contract settles whatever confirms.
    const sweep = buildSweep(
      signersUtxo(),
      data,
      [{ value: 10_000n, script: aliceScript }],
      { signedAt: paid.blockHeight + 25n },
    );
    const receipt = settleSweep(sweep, data, paid.blockHeight + 26n);
    expect(rov(registry.getWithdrawalRequest(expired.id))?.status).toEqual(
      false,
    );
    const topics = filterEvents(
      receipt.events,
      CoreNodeEventType.ContractEvent,
    ).flatMap((e) => {
      const { topic } = cvToValue<Event>(e.data.value, true);
      return topic.startsWith("settle")
        ? [[topic, e.data.contract_identifier]]
        : [];
    });
    expect(topics).toEqual(
      ["settle-deposit", "settle-withdrawal", "settle-reject", "settle"].map(
        (topic) => [topic, settlement.identifier],
      ),
    );
  });

  test("anyone can settle", () => {
    const utxo = setup();
    const data = newSettlement();
    expect(
      settleSweep(buildSweep(utxo, data), data, 120, { sender: charlie }).value,
    ).toEqual(true);
  });
});

describe("withdrawals", () => {
  test("accepts a withdrawal that the sweep pays", () => {
    setup({ funded: 100_000n });
    const request = requestWithdrawal(10_000n, 1_000n);
    expect(lockedBalance(alice)).toEqual(11_000n);
    expect(balance(alice)).toEqual(89_000n);
    expect(
      rov(settlementWithdrawal.getWithdrawalRequest(request.id))?.fee,
    ).toBeNull();

    const data = newSettlement({
      withdrawals: [request.id],
    });
    const sweep = buildSweep(
      signersUtxo(),
      data,
      [{ value: 10_000n, script: aliceScript }],
      { txFee: 400n },
    );
    const burnHash = randomBytes(32);
    const height = request.blockHeight + 1n;
    const receipt = settleSweep(sweep, data, height, { burnHash });
    expect(receipt.value).toEqual(true);
    expect(results(receipt.events, "settle-withdrawal")).toEqual(["ok"]);

    // The locked amount is burned and max-fee - fee minted back
    expect(lockedBalance(alice)).toEqual(0n);
    expect(balance(alice)).toEqual(89_600n);
    expect(rov(registry.getWithdrawalRequest(request.id))?.status).toEqual(
      true,
    );
    // The settlement withdrawal contract stores the fee the request paid
    expect(
      rov(settlementWithdrawal.getWithdrawalRequest(request.id)),
    ).toMatchObject({ status: true, fee: 400n });
    expect(rov(registry.getCompletedWithdrawalSweepData(request.id))).toEqual({
      sweepTxid: txidOf(sweep),
      sweepBurnHash: burnHash,
      sweepBurnHeight: height,
    });
    const [accept] = printEvents(receipt.events).filter(
      (e) => e.topic === "withdrawal-accept",
    );
    expect(accept).toMatchObject({
      requestId: request.id,
      bitcoinTxid: txidOf(sweep),
      outputIndex: 2n,
      signerBitmap: 0n,
      fee: 400n,
    });
  });

  test("withdrawals work end to end after a deposit", () => {
    const utxo = setup();
    const data = newSettlement({ deposits: [newDeposit(50_000n, alice)] });
    const height = BigInt(simnet.burnBlockHeight);
    expect(settleSweep(buildSweep(utxo, data), data, height).value).toEqual(
      true,
    );
    const request = requestWithdrawal(20_000n, 1_000n);
    const second = newSettlement({
      withdrawals: [request.id],
    });
    const sweep = buildSweep(
      signersUtxo(),
      second,
      [{ value: 20_000n, script: aliceScript }],
      { txFee: 500n },
    );
    expect(settleSweep(sweep, second, request.blockHeight + 1n).value).toEqual(
      true,
    );
    expect(balance(alice)).toEqual(29_500n);
    expect(rovOk(token.getTotalSupply())).toEqual(29_500n);
  });

  test("charges at most the request's max fee", () => {
    setup({ funded: 100_000n });
    const request = requestWithdrawal(10_000n, 1_000n);
    const data = newSettlement({ withdrawals: [request.id] });
    const sweep = buildSweep(
      signersUtxo(),
      data,
      [{ value: 10_000n, script: aliceScript }],
      { txFee: 1_500n },
    );
    const receipt = settleSweep(sweep, data, request.blockHeight + 1n);
    expect(receipt.value).toEqual(true);
    const [event] = printEvents(receipt.events).filter(
      (e) => e.topic === "settle-withdrawal",
    );
    expect(event.result).toEqual({ isOk: true, value: 1_000n });
    expect(
      rov(settlementWithdrawal.getWithdrawalRequest(request.id))?.fee,
    ).toEqual(1_000n);
    expect(balance(alice)).toEqual(89_000n);
  });

  test("splits the fee evenly across deposits and withdrawals", () => {
    setup({ funded: 100_000n });
    const request = requestWithdrawal(10_000n, 1_000n);
    const deposits = [newDeposit(50_000n, bob), newDeposit(60_000n, charlie)];
    const data = newSettlement({ deposits, withdrawals: [request.id] });
    // 1_000 sats over three requests is 334 each, rounded up
    const sweep = buildSweep(
      signersUtxo(),
      data,
      [{ value: 10_000n, script: aliceScript }],
      { txFee: 1_000n },
    );
    const receipt = settleSweep(sweep, data, request.blockHeight + 1n);
    expect(receipt.value).toEqual(true);
    expect(balance(bob)).toEqual(50_000n - 334n);
    expect(balance(charlie)).toEqual(60_000n - 334n);
    expect(
      rov(settlementWithdrawal.getWithdrawalRequest(request.id))?.fee,
    ).toEqual(334n);
    const [settleEvent] = printEvents(receipt.events).filter(
      (e) => e.topic === "settle",
    );
    expect(settleEvent).toMatchObject({ fee: 334n });
  });

  test("charges nothing when the data claims less than the outputs", () => {
    setup();
    const deposits = [newDeposit(50_000n, bob)];
    const data = newSettlement({ deposits });
    // Output 0 holds more than the inputs the data claims
    const sweep = buildSweep(signersUtxo(), data, [], { txFee: -10n });
    expect(settleSweep(sweep, data, 120).value).toEqual(true);
    expect(balance(bob)).toEqual(50_000n);
  });

  test("skips withdrawals that break the rules, without failing", () => {
    setup({ funded: 1_000_000n });
    const requests = Array.from({ length: 6 }, () =>
      requestWithdrawal(10_000n, 1_000n),
    );
    const requestHeight = requests[0].blockHeight;
    const missingId = 999n;
    const data = newSettlement({
      withdrawals: [
        // Pays the wrong script
        requests[0].id,
        // Pays the wrong amount
        requests[1].id,
        // The request does not exist
        missingId,
        // Valid
        requests[3].id,
        // Already accepted, earlier in this sweep
        requests[3].id,
      ],
    });
    const sweep = buildSweep(signersUtxo(), data, [
      {
        value: 10_000n,
        script: OutScript.encode({
          type: "wpkh",
          hash: alicePoxAddr.hashbytes,
        }),
      },
      { value: 9_999n, script: aliceScript },
      { value: 10_000n, script: aliceScript },
      { value: 10_000n, script: aliceScript },
      { value: 10_000n, script: aliceScript },
    ]);
    const receipt = settleSweep(sweep, data, requestHeight + 1n);
    expect(receipt.value).toEqual(true);
    expect(results(receipt.events, "settle-withdrawal")).toEqual([
      errors.settlementWithdrawal.ERR_WITHDRAWAL_RECIPIENT,
      errors.settlementWithdrawal.ERR_WITHDRAWAL_AMOUNT,
      errors.settlementWithdrawal.ERR_INVALID_REQUEST,
      "ok",
      errors.settlementWithdrawal.ERR_ALREADY_PROCESSED,
    ]);
    for (const request of [
      requests[0],
      requests[1],
      requests[2],
      requests[4],
      requests[5],
    ]) {
      expect(rov(registry.getWithdrawalRequest(request.id))?.status).toBeNull();
    }
    expect(rov(registry.getWithdrawalRequest(requests[3].id))?.status).toEqual(
      true,
    );
    // The sweep settled anyway
    expect(signersUtxo().txid).toEqual(txidOf(sweep));
  });

  test("skips a withdrawal the sweep confirmed before the request", () => {
    setup({ funded: 100_000n });
    const request = requestWithdrawal();
    const data = newSettlement({
      withdrawals: [request.id],
    });
    const sweep = buildSweep(signersUtxo(), data, [
      { value: 10_000n, script: aliceScript },
    ]);
    const receipt = settleSweep(sweep, data, request.blockHeight);
    expect(receipt.value).toEqual(true);
    expect(results(receipt.events, "settle-withdrawal")).toEqual([
      errors.settlementWithdrawal.ERR_WITHDRAWAL_NOT_AFTER_REQUEST,
    ]);
  });

  test("accepts until the spent UTXO confirmed at the deadline", () => {
    setup({ funded: 100_000n });
    const first = requestWithdrawal();
    const second = requestWithdrawal();
    const deadline = rov(
      settlementWithdrawal.getWithdrawalDeadline(first.blockHeight),
    );
    expect(deadline).toEqual(first.blockHeight + 24n);
    expect(second.blockHeight).toEqual(first.blockHeight);

    // A sweep signed at the deadline can still pay, even if it confirms
    // later
    const pay = newSettlement({
      withdrawals: [first.id],
    });
    const paySweep = buildSweep(
      signersUtxo(),
      pay,
      [{ value: 10_000n, script: aliceScript }],
      { signedAt: deadline },
    );
    const paid = settleSweep(paySweep, pay, deadline + 5n);
    expect(results(paid.events, "settle-withdrawal")).toEqual(["ok"]);
    expect(results(paid.events, "settle-reject")).toEqual([]);

    // A sweep signed after the deadline rejects the other request, so a
    // later sweep cannot pay it
    const empty = newSettlement();
    const rejecting = settleSweep(
      buildSweep(signersUtxo(), empty, [], { signedAt: deadline + 5n }),
      empty,
      deadline + 6n,
    );
    expect(results(rejecting.events, "settle-reject")).toEqual(["ok"]);
    const late = newSettlement({
      withdrawals: [second.id],
    });
    const lateSweep = buildSweep(signersUtxo(), late, [
      { value: 10_000n, script: aliceScript },
    ]);
    const skipped = settleSweep(lateSweep, late, deadline + 7n);
    expect(skipped.value).toEqual(true);
    expect(results(skipped.events, "settle-withdrawal")).toEqual([
      errors.settlementWithdrawal.ERR_ALREADY_PROCESSED,
    ]);
    expect(rov(registry.getWithdrawalRequest(second.id))?.status).toEqual(
      false,
    );
  });

  test("updates the withdrawal blocklist and records the checked Bitcoin height", () => {
    setup({ funded: 50_000n });
    const { burnHeight } = getCurrentBurnInfo();
    const otherRecipient = {
      version: new Uint8Array([6]),
      hashbytes: randomBytes(32),
    };
    const otherScript = scriptOf(otherRecipient);
    const update = (
      additions: Uint8Array[],
      removals: Uint8Array[],
      bitcoinHeight = burnHeight,
    ) =>
      settlementWithdrawal.updateBlockedRecipients({
        additions,
        removals,
        bitcoinHeight,
      });
    const request = () =>
      settlementWithdrawal.initiateWithdrawalRequest({
        amount: 10_000n,
        recipient: alicePoxAddr,
        maxFee: 1_000n,
      });

    expect(txErr(update([aliceScript], []), bob).value).toEqual(
      errors.settlementWithdrawal.ERR_BLOCKLIST_CALLER,
    );
    expect(
      txErr(update([aliceScript], [], burnHeight + 1), deployer).value,
    ).toEqual(errors.settlementWithdrawal.ERR_BLOCKLIST_HEIGHT);
    expect(rov(settlementWithdrawal.getBlocklistBitcoinHeight())).toEqual(0n);

    txOk(update([aliceScript, otherScript], []), deployer);
    expect(rov(settlementWithdrawal.getBlocklistBitcoinHeight())).toEqual(
      BigInt(burnHeight),
    );
    expect(rov(settlementWithdrawal.isBlockedRecipient(alicePoxAddr))).toBe(
      true,
    );
    expect(txErr(request(), alice).value).toEqual(
      errors.settlementWithdrawal.ERR_BLOCKED_RECIPIENT,
    );
    expect(balance(alice)).toEqual(50_000n);

    const firstPage = rovOk(settlementWithdrawal.getBlockedRecipients(null));
    expect(firstPage.scripts).toEqual([aliceScript, otherScript]);
    expect(firstPage.next).toBeNull();

    // Retried changes are harmless; removals run before additions.
    txOk(
      update([otherScript, otherScript], [aliceScript, otherScript]),
      deployer,
    );
    expect(rov(settlementWithdrawal.isBlockedRecipient(alicePoxAddr))).toBe(
      false,
    );
    expect(rov(settlementWithdrawal.isBlockedRecipient(otherRecipient))).toBe(
      true,
    );
    expect(
      rovOk(settlementWithdrawal.getBlockedRecipients(null)).scripts,
    ).toEqual([otherScript]);
    txOk(request(), alice);

    txOk(update([], [otherScript, otherScript]), deployer);
    expect(rov(settlementWithdrawal.isBlockedRecipient(otherRecipient))).toBe(
      false,
    );
    expect(
      rovOk(settlementWithdrawal.getBlockedRecipients(null)).scripts,
    ).toEqual([]);
    txOk(update([], []), deployer);
    expect(rov(settlementWithdrawal.getBlocklistBitcoinHeight())).toEqual(
      BigInt(burnHeight),
    );
  });

  test("splices head, middle, and tail while preserving pagination order", () => {
    setup();
    const { burnHeight } = getCurrentBurnInfo();
    const scripts = Array.from({ length: 205 }, (_, i) => {
      const hashbytes = new Uint8Array(32);
      hashbytes[0] = i & 255;
      hashbytes[1] = i >> 8;
      return scriptOf({ version: new Uint8Array([6]), hashbytes });
    });
    const update = (additions: Uint8Array[], removals: Uint8Array[]) =>
      settlementWithdrawal.updateBlockedRecipients({
        additions,
        removals,
        bitcoinHeight: burnHeight,
      });
    txOk(update(scripts, []), deployer);
    const collect = () => {
      const all: Uint8Array[] = [];
      let cursor: Uint8Array | null = null;
      do {
        const page: { scripts: Uint8Array[]; next: Uint8Array | null } = rovOk(
          settlementWithdrawal.getBlockedRecipients(cursor),
        );
        all.push(...page.scripts);
        cursor = page.next;
      } while (cursor !== null);
      return all;
    };
    expect(collect()).toEqual(scripts);

    txOk(update([], [scripts[0]!, scripts[100]!, scripts[204]!]), deployer);
    const expected = scripts.filter((_, i) => ![0, 100, 204].includes(i));
    expect(collect()).toEqual(expected);
    txOk(update([scripts[100]!], []), deployer);
    expect(collect()).toEqual([...expected, scripts[100]!]);
  });

  test("blocks every recipient version that has the same output script", () => {
    setup({ funded: 100_000n });
    const { burnHeight } = getCurrentBurnInfo();
    // P2SH, P2SH-P2WPKH and P2SH-P2WSH all pay `a9 14 <hash> 87`.
    const hashbytes = randomBytes(20);
    const versions = [1, 2, 3].map((version) => ({
      version: new Uint8Array([version]),
      hashbytes,
    }));
    const script = OutScript.encode({ type: "sh", hash: hashbytes });
    const update = (additions: Uint8Array[], removals: Uint8Array[]) =>
      settlementWithdrawal.updateBlockedRecipients({
        additions,
        removals,
        bitcoinHeight: burnHeight,
      });
    const request = (recipient: (typeof versions)[number]) =>
      settlementWithdrawal.initiateWithdrawalRequest({
        amount: 10_000n,
        recipient,
        maxFee: 1_000n,
      });

    txOk(update([script], []), deployer);
    for (const recipient of versions) {
      expect(scriptOf(recipient)).toEqual(script);
      expect(rov(settlementWithdrawal.isBlockedRecipient(recipient))).toBe(
        true,
      );
      expect(txErr(request(recipient), alice).value).toEqual(
        errors.settlementWithdrawal.ERR_BLOCKED_RECIPIENT,
      );
    }

    txOk(update([], [script]), deployer);
    for (const recipient of versions) {
      expect(rov(settlementWithdrawal.isBlockedRecipient(recipient))).toBe(
        false,
      );
      txOk(request(recipient), alice);
    }
  });

  test("stores a script that no recipient has without blocking anything", () => {
    setup({ funded: 50_000n });
    const { burnHeight } = getCurrentBurnInfo();
    const junk = randomBytes(34);
    txOk(
      settlementWithdrawal.updateBlockedRecipients({
        additions: [junk],
        removals: [],
        bitcoinHeight: burnHeight,
      }),
      deployer,
    );
    expect(
      rovOk(settlementWithdrawal.getBlockedRecipients(null)).scripts,
    ).toEqual([junk]);
    expect(rov(settlementWithdrawal.isBlockedRecipient(alicePoxAddr))).toBe(
      false,
    );
    txOk(
      settlementWithdrawal.initiateWithdrawalRequest({
        amount: 10_000n,
        recipient: alicePoxAddr,
        maxFee: 1_000n,
      }),
      alice,
    );
  });

  test("records a new Bitcoin height even when the blocklist is unchanged", () => {
    setup();
    const { burnHeight } = getCurrentBurnInfo();
    txOk(
      settlementWithdrawal.updateBlockedRecipients({
        additions: [aliceScript],
        removals: [],
        bitcoinHeight: burnHeight,
      }),
      deployer,
    );
    simnet.mineEmptyBlocks(1);
    const nextHeight = simnet.burnBlockHeight;
    txOk(
      settlementWithdrawal.updateBlockedRecipients({
        additions: [],
        removals: [],
        bitcoinHeight: nextHeight,
      }),
      deployer,
    );
    expect(rov(settlementWithdrawal.getBlocklistBitcoinHeight())).toEqual(
      BigInt(nextHeight),
    );
    expect(
      txErr(
        settlementWithdrawal.updateBlockedRecipients({
          additions: [],
          removals: [],
          bitcoinHeight: burnHeight,
        }),
        deployer,
      ).value,
    ).toEqual(errors.settlementWithdrawal.ERR_BLOCKLIST_HEIGHT);
    expect(rov(settlementWithdrawal.isBlockedRecipient(alicePoxAddr))).toBe(
      true,
    );
  });

  test("records the first request made after the first blocklist update", () => {
    setup({ funded: 50_000n });
    const request = () =>
      txOk(
        settlementWithdrawal.initiateWithdrawalRequest({
          amount: 10_000n,
          recipient: alicePoxAddr,
          maxFee: 1_000n,
        }),
        alice,
      ).value;

    // A request before the blocklist is set is not screened.
    request();
    expect(rov(settlementWithdrawal.getFirstScreenedRequest())).toBeNull();
    expect(
      txErr(
        settlementWithdrawal.updateBlockedRecipients({
          additions: [],
          removals: [],
          bitcoinHeight: 0n,
        }),
        deployer,
      ).value,
    ).toEqual(errors.settlementWithdrawal.ERR_BLOCKLIST_HEIGHT);

    const { burnHeight } = getCurrentBurnInfo();
    txOk(
      settlementWithdrawal.updateBlockedRecipients({
        additions: [],
        removals: [],
        bitcoinHeight: burnHeight,
      }),
      deployer,
    );
    expect(rov(settlementWithdrawal.getFirstScreenedRequest())).toBeNull();

    const first = request();
    const recorded = {
      requestId: first,
      bitcoinHeight: BigInt(simnet.burnBlockHeight),
    };
    expect(rov(settlementWithdrawal.getFirstScreenedRequest())).toEqual(
      recorded,
    );
    request();
    expect(rov(settlementWithdrawal.getFirstScreenedRequest())).toEqual(
      recorded,
    );
  });

  test("can load an OFAC-sized blocklist in one call", () => {
    setup();
    const { burnHeight } = getCurrentBurnInfo();
    const recipients = Array.from({ length: 535 }, (_, i) => {
      const hashbytes = new Uint8Array(32);
      hashbytes[0] = i & 255;
      hashbytes[1] = i >> 8;
      return { version: new Uint8Array([6]), hashbytes };
    });
    txOk(
      settlementWithdrawal.updateBlockedRecipients({
        additions: recipients.map(scriptOf),
        removals: [],
        bitcoinHeight: burnHeight,
      }),
      deployer,
    );
    expect(rov(settlementWithdrawal.isBlockedRecipient(recipients[0]!))).toBe(
      true,
    );
    expect(rov(settlementWithdrawal.isBlockedRecipient(recipients[534]!))).toBe(
      true,
    );
    expect(rov(settlementWithdrawal.getBlocklistBitcoinHeight())).toEqual(
      BigInt(burnHeight),
    );
  });

  test("users can request withdrawals with validated recipients", () => {
    setup({ funded: 100_000n });
    expect(
      txErr(
        settlementWithdrawal.initiateWithdrawalRequest({
          amount: 10_000n,
          recipient: {
            version: new Uint8Array([8]),
            hashbytes: randomBytes(32),
          },
          maxFee: 10n,
        }),
        alice,
      ).value,
    ).toEqual(errors.settlementWithdrawal.ERR_INVALID_ADDR_VERSION);
    expect(
      txErr(
        settlementWithdrawal.initiateWithdrawalRequest({
          amount: 545n,
          recipient: alicePoxAddr,
          maxFee: 10n,
        }),
        alice,
      ).value,
    ).toEqual(errors.settlementWithdrawal.ERR_DUST_LIMIT);
    // The old withdrawal contract no longer holds the role
    expect(
      txErr(
        withdrawal.initiateWithdrawalRequest({
          amount: 10_000n,
          recipient: alicePoxAddr,
          maxFee: 10n,
        }),
        alice,
      ).value,
    ).toEqual(errors.registry.ERR_UNAUTHORIZED);
  });
});

/** Request a withdrawal through sbtc-withdrawal, before activation */
function requestBeforeHandoff() {
  const id = txOk(
    withdrawal.initiateWithdrawalRequest({
      amount: 10_000n,
      recipient: alicePoxAddr,
      maxFee: 1_000n,
    }),
    alice,
  ).value;
  const request = rov(registry.getWithdrawalRequest(id));
  if (!request) throw new Error("Request not stored");
  return { id, ...request };
}

describe("reject", () => {
  test("rejects once a sweep signed after the deadline settles", () => {
    // settle rejects the requests made through sbtc-settlement-withdrawal,
    // so `reject` is for those made before activation.
    let request = { id: 0n, blockHeight: 0n };
    setup({
      funded: 100_000n,
      beforeHandoff: () => {
        request = requestBeforeHandoff();
      },
    });
    const deadline = request.blockHeight + 24n;

    expect(txErr(settlement.reject(request.id), charlie).value).toEqual(
      errors.settlementWithdrawal.ERR_NOT_EXPIRED,
    );

    const empty = newSettlement();
    settleSweep(
      buildSweep(signersUtxo(), empty, [], { signedAt: deadline }),
      empty,
      deadline + 1n,
    );
    expect(txErr(settlement.reject(request.id), charlie).value).toEqual(
      errors.settlementWithdrawal.ERR_NOT_EXPIRED,
    );

    const afterDeadline = settleSweep(
      buildSweep(signersUtxo(), empty, [], { signedAt: deadline + 1n }),
      empty,
      deadline + 2n,
    );
    expect(results(afterDeadline.events, "settle-reject")).toEqual([]);

    expect(lockedBalance(alice)).toEqual(11_000n);
    const receipt = txOk(settlement.reject(request.id), charlie);
    expect(receipt.value).toEqual(true);
    expect(lockedBalance(alice)).toEqual(0n);
    expect(balance(alice)).toEqual(100_000n);
    expect(rov(registry.getWithdrawalRequest(request.id))?.status).toEqual(
      false,
    );
    const [rejectEvent] = printEvents(receipt.events).filter(
      (e) => e.topic === "withdrawal-reject",
    );
    expect(rejectEvent).toMatchObject({
      requestId: request.id,
      signerBitmap: 0n,
    });

    // Only once
    expect(txErr(settlement.reject(request.id), charlie).value).toEqual(
      errors.settlementWithdrawal.ERR_ALREADY_PROCESSED,
    );
    // And a later sweep cannot pay it
    const pay = newSettlement({
      withdrawals: [request.id],
    });
    const paySweep = buildSweep(signersUtxo(), pay, [
      { value: 10_000n, script: aliceScript },
    ]);
    const paid = settleSweep(paySweep, pay, deadline + 3n);
    expect(results(paid.events, "settle-withdrawal")).toEqual([
      errors.settlementWithdrawal.ERR_ALREADY_PROCESSED,
    ]);
  });

  test("never rejects a paid request", () => {
    setup({ funded: 100_000n });
    const request = requestWithdrawal();
    const pay = newSettlement({
      withdrawals: [request.id],
    });
    const paySweep = buildSweep(signersUtxo(), pay, [
      { value: 10_000n, script: aliceScript },
    ]);
    settleSweep(paySweep, pay, request.blockHeight + 1n);
    const empty = newSettlement();
    settleSweep(
      buildSweep(signersUtxo(), empty, [], {
        signedAt: request.blockHeight + 99n,
      }),
      empty,
      request.blockHeight + 100n,
    );
    expect(txErr(settlement.reject(request.id), bob).value).toEqual(
      errors.settlementWithdrawal.ERR_ALREADY_PROCESSED,
    );
    expect(rov(registry.getWithdrawalRequest(request.id))?.status).toEqual(
      true,
    );
  });

  test("fails for unknown requests and before activation", () => {
    expect(txErr(settlement.reject(1n), bob).value).toEqual(
      errors.settlement.ERR_NOT_INITIALIZED,
    );
    setup();
    expect(txErr(settlement.reject(1n), bob).value).toEqual(
      errors.settlementWithdrawal.ERR_INVALID_REQUEST,
    );
  });
});

describe("expiry", () => {
  /** Settle a sweep signed at `signedAt` that pays `requests` */
  function settleSignedAt(
    signedAt: bigint,
    height: bigint,
    requests: { id: bigint }[] = [],
  ) {
    const data = newSettlement({ withdrawals: requests.map((r) => r.id) });
    const sweep = buildSweep(
      signersUtxo(),
      data,
      requests.map(() => ({ value: 10_000n, script: aliceScript })),
      { signedAt },
    );
    return settleSweep(sweep, data, height);
  }

  test("the expiry height is the locktime of the last settled sweep", () => {
    setup();
    expect(rov(settlement.getExpiryHeight())).toEqual(0n);
    settleSignedAt(500n, 505n);
    expect(rov(settlement.getExpiryHeight())).toEqual(500n);
    settleSignedAt(505n, 506n);
    expect(rov(settlement.getExpiryHeight())).toEqual(505n);
  });

  test("a payment accepts a pending request whatever the deadline", () => {
    // settle never rejects a request made before activation, so it is
    // still pending after a sweep signed past its deadline.
    let request = { id: 0n, blockHeight: 0n };
    setup({
      funded: 100_000n,
      beforeHandoff: () => {
        request = requestBeforeHandoff();
      },
    });
    const deadline = request.blockHeight + 24n;

    // The signers should not sign a payment of the request now, but once
    // they have, the request is accepted, not refunded.
    settleSignedAt(deadline + 1n, deadline + 2n);
    const late = settleSignedAt(deadline + 2n, deadline + 3n, [request]);
    expect(results(late.events, "settle-withdrawal")).toEqual(["ok"]);
    expect(results(late.events, "settle-reject")).toEqual([]);
    expect(lockedBalance(alice)).toEqual(0n);
    expect(rov(registry.getWithdrawalRequest(request.id))?.status).toEqual(
      true,
    );
  });

  // The signers sign a payment at the deadline that spends a confirmed
  // sweep. A reorg then drops that sweep, and it confirms again after the
  // deadline, however long that takes. The payment is still valid, so
  // settling the first sweep must not reject the request.
  for (const delay of [1n, 6n, 100n]) {
    test(`a reorg that delays a sweep ${delay} blocks rejects nothing it can pay`, () => {
      setup({ funded: 100_000n });
      const request = requestWithdrawal();
      const deadline = request.blockHeight + 24n;

      const first = settleSignedAt(deadline - 1n, deadline + delay);
      expect(results(first.events, "settle-reject")).toEqual([]);
      expect(txErr(settlement.reject(request.id), charlie).value).toEqual(
        errors.settlementWithdrawal.ERR_NOT_EXPIRED,
      );

      const second = settleSignedAt(deadline, deadline + delay + 1n, [request]);
      expect(results(second.events, "settle-withdrawal")).toEqual(["ok"]);
      expect(lockedBalance(alice)).toEqual(0n);
      // The sweep has no fee, so the max fee comes back
      expect(balance(alice)).toEqual(100_000n - 10_000n);
      expect(rov(registry.getWithdrawalRequest(request.id))?.status).toEqual(
        true,
      );
    });
  }

  test("a later sweep in the package pays a request after its deadline", () => {
    setup({ funded: 100_000n });
    const request = requestWithdrawal();
    const deadline = request.blockHeight + 24n;

    // Both sweeps are signed at the deadline and confirm after it.
    const first = settleSignedAt(deadline, deadline + 1n);
    expect(results(first.events, "settle-reject")).toEqual([]);
    const second = settleSignedAt(deadline, deadline + 2n, [request]);
    expect(results(second.events, "settle-withdrawal")).toEqual(["ok"]);
    expect(lockedBalance(alice)).toEqual(0n);
  });

  test("requests expire with a sweep signed after the deadline", () => {
    setup({ funded: 100_000n });
    const request = requestWithdrawal();
    const deadline = request.blockHeight + 24n;

    const last = settleSignedAt(deadline, deadline + 1n);
    expect(results(last.events, "settle-reject")).toEqual([]);
    const next = settleSignedAt(deadline + 1n, deadline + 2n);
    expect(
      printEvents(next.events).filter((e) => e.topic === "settle-reject"),
    ).toMatchObject([{ requestId: request.id }]);
    expect(lockedBalance(alice)).toEqual(0n);
    expect(balance(alice)).toEqual(100_000n);
  });
});

describe("rejecting during settlement", () => {
  function pendingIds() {
    const ids: bigint[] = [];
    let id = rov(settlementWithdrawal.getOldestPendingWithdrawal());
    while (id !== null) {
      ids.push(id);
      id = rov(settlementWithdrawal.getPendingRequest(id))?.next ?? null;
    }
    return ids;
  }

  test("pending requests form a list that accepting and rejecting shrink", () => {
    setup({ funded: 100_000n });
    const [a, b, c] = [
      requestWithdrawal(),
      requestWithdrawal(),
      requestWithdrawal(),
    ];
    expect(pendingIds()).toEqual([a.id, b.id, c.id]);

    // Accept the middle request
    const data = newSettlement({ withdrawals: [b.id] });
    const sweep = buildSweep(signersUtxo(), data, [
      { value: 10_000n, script: aliceScript },
    ]);
    expect(settleSweep(sweep, data, a.blockHeight + 1n).value).toEqual(true);
    expect(pendingIds()).toEqual([a.id, c.id]);
    expect(rov(settlementWithdrawal.getPendingRequest(b.id))).toBeNull();
    expect(rov(settlementWithdrawal.getPendingRequest(c.id))).toMatchObject({
      prev: a.id,
      next: null,
      amount: c.amount,
      maxFee: c.maxFee,
      sender: alice,
      script: aliceScript,
      blockHeight: c.blockHeight,
    });

    // Then the newest, then the oldest
    const more = newSettlement({ withdrawals: [c.id, a.id] });
    const moreSweep = buildSweep(signersUtxo(), more, [
      { value: 10_000n, script: aliceScript },
      { value: 10_000n, script: aliceScript },
    ]);
    expect(settleSweep(moreSweep, more, a.blockHeight + 2n).value).toEqual(
      true,
    );
    expect(pendingIds()).toEqual([]);
    expect(rov(settlementWithdrawal.getOldestPendingWithdrawal())).toBeNull();

    // New requests start a new list
    const d = requestWithdrawal();
    expect(pendingIds()).toEqual([d.id]);
  });

  test("rejects expired requests, oldest first, and stops at the first that is not", () => {
    setup({ funded: 100_000n });
    const old = [requestWithdrawal(), requestWithdrawal()];
    simnet.mineEmptyBurnBlocks(3);
    const newer = requestWithdrawal();
    expect(newer.blockHeight).toBeGreaterThan(old[0].blockHeight);
    const deadline = old[0].blockHeight + 24n;

    // Not yet expired
    const empty = newSettlement();
    const before = settleSweep(
      buildSweep(signersUtxo(), empty, [], { signedAt: deadline }),
      empty,
      deadline + 1n,
    );
    expect(results(before.events, "settle-reject")).toEqual([]);

    // The old requests expire with a sweep signed after their deadline
    const receipt = settleSweep(
      buildSweep(signersUtxo(), empty, [], { signedAt: deadline + 1n }),
      empty,
      deadline + 2n,
    );
    expect(receipt.value).toEqual(true);
    expect(results(receipt.events, "settle-reject")).toEqual(["ok", "ok"]);
    for (const request of old) {
      expect(rov(registry.getWithdrawalRequest(request.id))?.status).toEqual(
        false,
      );
    }
    expect(pendingIds()).toEqual([newer.id]);
    expect(lockedBalance(alice)).toEqual(11_000n);
    expect(balance(alice)).toEqual(89_000n);
  });

  test("a sweep that pays a request after its deadline does not reject it", () => {
    setup({ funded: 100_000n });
    const [paid, unpaid] = [requestWithdrawal(), requestWithdrawal()];
    const deadline = paid.blockHeight + 24n;
    const data = newSettlement({ withdrawals: [paid.id] });
    const sweep = buildSweep(
      signersUtxo(),
      data,
      [{ value: 10_000n, script: aliceScript }],
      { signedAt: deadline + 1n },
    );
    const receipt = settleSweep(sweep, data, deadline + 2n);
    expect(results(receipt.events, "settle-withdrawal")).toEqual(["ok"]);
    expect(results(receipt.events, "settle-reject")).toEqual(["ok"]);
    expect(rov(registry.getWithdrawalRequest(paid.id))?.status).toEqual(true);
    expect(rov(registry.getWithdrawalRequest(unpaid.id))?.status).toEqual(
      false,
    );
  });

  test("rejects at most 50 requests per sweep", () => {
    setup({ funded: 1_000_000n });
    const requests = Array.from({ length: 52 }, () => requestWithdrawal());
    const deadline = requests[0].blockHeight + 24n;
    const empty = newSettlement();
    const first = settleSweep(
      buildSweep(signersUtxo(), empty, [], { signedAt: deadline + 1n }),
      empty,
      deadline + 2n,
    );
    expect(results(first.events, "settle-reject")).toHaveLength(50);
    expect(pendingIds()).toEqual(requests.slice(50).map((r) => r.id));

    // The next sweep, or anyone, rejects the rest
    expect(txOk(settlement.reject(requests[51].id), charlie).value).toEqual(
      true,
    );
    expect(pendingIds()).toEqual([requests[50].id]);
    const second = settleSweep(
      buildSweep(signersUtxo(), empty, [], { signedAt: deadline + 2n }),
      empty,
      deadline + 3n,
    );
    expect(results(second.events, "settle-reject")).toEqual(["ok"]);
    expect(pendingIds()).toEqual([]);
  });
});

describe("withdrawal minimums", () => {
  const p2wpkh = { version: new Uint8Array([4]), hashbytes: randomBytes(20) };
  const p2sh = { version: new Uint8Array([1]), hashbytes: randomBytes(20) };
  const p2tr = { version: new Uint8Array([6]), hashbytes: randomBytes(32) };
  const p2mr = { version: new Uint8Array([7]), hashbytes: randomBytes(32) };
  const p2wsh = { version: new Uint8Array([5]), hashbytes: randomBytes(32) };

  function request(
    amount: bigint,
    recipient: { version: Uint8Array; hashbytes: Uint8Array },
    maxFee = 1_000n,
  ) {
    return callTx(
      settlementWithdrawal.initiateWithdrawalRequest({
        amount,
        recipient,
        maxFee,
      }),
      alice,
    ).value;
  }

  /** "ok" or the error code of a request */
  function requestResult(
    amount: bigint,
    recipient: { version: Uint8Array; hashbytes: Uint8Array },
    maxFee = 1_000n,
  ) {
    const result = request(amount, recipient, maxFee);
    return result.isOk ? "ok" : result.value;
  }

  test("the minimum amount is the dust limit of the output type", () => {
    setup({ funded: 100_000n });
    for (const [recipient, minimum] of [
      [alicePoxAddr, 546n],
      [p2sh, 540n],
      [p2wpkh, 294n],
      [p2wsh, 330n],
      [p2tr, 330n],
      [p2mr, 330n],
    ] as const) {
      expect(rov(settlementWithdrawal.getMinAmount(recipient.version))).toEqual(
        minimum,
      );
      expect(requestResult(minimum - 1n, recipient)).toEqual(
        errors.settlementWithdrawal.ERR_DUST_LIMIT,
      );
      expect(requestResult(minimum, recipient)).toEqual("ok");
    }
  });

  test("the minimum max fee starts at 1000 sats", () => {
    setup({ funded: 100_000n });
    expect(rov(settlementWithdrawal.getMinMaxFee())).toEqual(1_000n);
    expect(requestResult(10_000n, alicePoxAddr, 999n)).toEqual(
      errors.settlementWithdrawal.ERR_MAX_FEE_TOO_LOW,
    );
    expect(requestResult(10_000n, alicePoxAddr, 1_000n)).toEqual("ok");
  });

  test("the minimum max fee is the median of the last 11 sweep fees", () => {
    setup({ funded: 100_000n });
    // Each sweep settles one deposit, whose fee is the sweep's fee
    const fees = [100n, 200n, 300n, 400n, 500n, 600n];
    let height = 120n;
    for (const txFee of fees) {
      const data = newSettlement({ deposits: [newDeposit(10_000n, bob)] });
      const sweep = buildSweep(signersUtxo(), data, [], { txFee });
      expect(settleSweep(sweep, data, height++).value).toEqual(true);
    }
    // Five 1000s and six new fees: the median is the largest new one
    expect(rov(settlementWithdrawal.getRecentSweepFees())).toEqual([
      ...Array(5).fill(1_000n),
      ...fees,
    ]);
    expect(rov(settlementWithdrawal.getMinMaxFee())).toEqual(600n);
    expect(requestResult(10_000n, alicePoxAddr, 599n)).toEqual(
      errors.settlementWithdrawal.ERR_MAX_FEE_TOO_LOW,
    );
    expect(requestResult(10_000n, alicePoxAddr, 600n)).toEqual("ok");

    // A sweep with no requests records nothing
    const empty = newSettlement();
    settleSweep(buildSweep(signersUtxo(), empty), empty, height++);
    expect(rov(settlementWithdrawal.getRecentSweepFees())).toHaveLength(11);
    expect(rov(settlementWithdrawal.getMinMaxFee())).toEqual(600n);

    // Five more sweeps push out the 1000s
    for (const txFee of [50n, 50n, 50n, 50n, 50n]) {
      const data = newSettlement({ deposits: [newDeposit(10_000n, bob)] });
      const sweep = buildSweep(signersUtxo(), data, [], { txFee });
      settleSweep(sweep, data, height++);
    }
    expect(rov(settlementWithdrawal.getMinMaxFee())).toEqual(100n);
  });
});

describe("recipient scripts", () => {
  function recipient(version: number, hashbytes: Uint8Array) {
    return { version: new Uint8Array([version]), hashbytes };
  }

  test("builds the script for every address version", () => {
    const hash20 = randomBytes(20);
    const hash32 = randomBytes(32);
    // OutScript only takes taproot keys that are on the curve
    const outputKey = randomPublicKey().slice(1);
    expect(
      rov(settlementWithdrawal.recipientScript(recipient(0, hash20))),
    ).toEqual(OutScript.encode({ type: "pkh", hash: hash20 }));
    for (const version of [1, 2, 3]) {
      expect(
        rov(settlementWithdrawal.recipientScript(recipient(version, hash20))),
      ).toEqual(OutScript.encode({ type: "sh", hash: hash20 }));
    }
    expect(
      rov(settlementWithdrawal.recipientScript(recipient(4, hash20))),
    ).toEqual(OutScript.encode({ type: "wpkh", hash: hash20 }));
    expect(
      rov(settlementWithdrawal.recipientScript(recipient(5, hash32))),
    ).toEqual(OutScript.encode({ type: "wsh", hash: hash32 }));
    expect(
      rov(settlementWithdrawal.recipientScript(recipient(6, outputKey))),
    ).toEqual(OutScript.encode({ type: "tr", pubkey: outputKey }));
    expect(
      rov(settlementWithdrawal.recipientScript(recipient(7, hash32))),
    ).toEqual(concatBytes(new Uint8Array([0x52, 0x20]), hash32));
  });

  test("returns none for unknown versions and wrong lengths", () => {
    expect(
      rov(settlementWithdrawal.recipientScript(recipient(8, randomBytes(32)))),
    ).toBeNull();
    expect(
      rov(settlementWithdrawal.recipientScript(recipient(0, randomBytes(32)))),
    ).toBeNull();
    expect(
      rov(settlementWithdrawal.recipientScript(recipient(4, randomBytes(19)))),
    ).toBeNull();
    expect(
      rov(settlementWithdrawal.recipientScript(recipient(5, randomBytes(20)))),
    ).toBeNull();
    expect(
      rov(settlementWithdrawal.recipientScript(recipient(6, randomBytes(31)))),
    ).toBeNull();
    expect(
      rov(settlementWithdrawal.recipientScript(recipient(7, randomBytes(31)))),
    ).toBeNull();
  });
});

describe("costs", () => {
  function settleLargeSweep(
    depositCount: number,
    withdrawalCount: number,
    expiredCount = 0,
  ) {
    setup({ funded: 100_000_000n });
    const expired = Array.from({ length: expiredCount }, () =>
      requestWithdrawal(10_000n, 1_000n),
    );
    const requests = Array.from({ length: withdrawalCount }, () =>
      requestWithdrawal(10_000n, 1_000n),
    );
    const data = newSettlement({
      deposits: Array.from({ length: depositCount }, () =>
        newDeposit(10_000n, bob),
      ),
      withdrawals: requests.map((r) => r.id),
    });
    // Signed after the deadline, the sweep still pays the requests, since
    // accepting does not check it, and rejects the expired ones.
    const signedAt = requests[0].blockHeight + (expiredCount > 0 ? 25n : 0n);
    const sweep = buildSweep(
      signersUtxo(),
      data,
      requests.map(() => ({ value: 10_000n, script: aliceScript })),
      { signedAt },
    );
    const receipt = settleSweep(sweep, data, signedAt + 1n);
    expect(receipt.value).toEqual(true);
    expect(results(receipt.events, "settle-reject")).toHaveLength(
      expired.length,
    );
    expect(
      results(receipt.events, "settle-deposit").every((r) => r === "ok"),
    ).toBe(true);
    expect(
      results(receipt.events, "settle-withdrawal").every((r) => r === "ok"),
    ).toBe(true);
    expect(balance(bob)).toEqual(10_000n * BigInt(depositCount));
    return { receipt, size: sweep.length };
  }

  for (const [deposits, withdrawals, rejections] of [
    [25, 50, 0],
    [50, 100, 0],
    [50, 100, 50],
  ]) {
    test(`settles ${deposits} deposits and ${withdrawals} withdrawals, rejecting ${rejections}`, () => {
      const { receipt, size } = settleLargeSweep(
        deposits,
        withdrawals,
        rejections,
      );
      // Each settle must fit in one Stacks transaction. Run
      // `pnpm test:report` to see the costs in costs-reports.json.
      if (receipt.costs) {
        const { total, limit } = receipt.costs;
        for (const key of Object.keys(limit) as (keyof typeof limit)[]) {
          expect(total[key]).toBeLessThan(limit[key]);
        }
      }
      expect(size).toBeLessThan(32768);
    });
  }
});

describe("settlement serialization", () => {
  // The same settlement as `cross_check_serialization` in
  // sbtc/src/settlement.rs, which pins its serialization and commitment.
  test("matches the signers' serialization and commitment", () => {
    const address = "ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM";
    const data = Cl.tuple({
      deposits: Cl.list([
        Cl.tuple({
          txid: Cl.buffer(new Uint8Array(32).fill(1)),
          "vout-index": Cl.uint(2),
          amount: Cl.uint(100_000),
          recipient: Cl.standardPrincipal(address),
        }),
      ]),
      withdrawals: Cl.list([Cl.uint(5), Cl.uint(6)]),
    });
    const result = simnet.callReadOnlyFn(
      settlement.identifier,
      "settlement-commitment",
      [data],
      bob,
    ).result;
    const commitment = (result as { value: { value: string } }).value.value;
    expect(commitment).toBe(
      "5ddcdfa750ca5af1efbedcfb1c37edf663800eb2b6d1480cf95894002e4fcb8f",
    );
  });
});

describe("commitment scripts", () => {
  const value = randomBytes(32);
  function read(script: Uint8Array) {
    return rov(settlement.readCommitmentScript(script));
  }
  function isCommitment(script: Uint8Array, c = value) {
    const found = read(script);
    return found !== null && hex.encode(found) === hex.encode(c);
  }

  test("the withdrawal IDs may follow the commitment", () => {
    expect(isCommitment(commitmentScript(value))).toBe(true);
    // 40 bytes of IDs still fit a direct push
    const direct = commitmentScript(value, randomBytes(40));
    expect(direct[1]).toBe(75);
    expect(isCommitment(direct)).toBe(true);
    // 45 bytes of IDs take an OP_PUSHDATA1
    const pushdata1 = commitmentScript(value, randomBytes(45));
    expect(Array.from(pushdata1.slice(0, 3))).toEqual([0x6a, 0x4c, 80]);
    expect(isCommitment(pushdata1)).toBe(true);
  });

  test("the push must describe the script", () => {
    const script = commitmentScript(value, randomBytes(45));
    // A wrong commitment
    expect(isCommitment(script, randomBytes(32))).toBe(false);
    // An OP_PUSHDATA1 length that does not match
    expect(read(Uint8Array.from(script).fill(79, 2, 3))).toBeNull();
    // A direct push longer than 75 bytes is not a push
    const tooLong = concatBytes(new Uint8Array([0x6a, 80]), script.slice(3));
    expect(read(tooLong)).toBeNull();
    // Data too short to hold the commitment
    const short = concatBytes(
      new Uint8Array([0x6a, 34, 0x54, 0x32, 0x03]),
      value.slice(0, 31),
    );
    expect(read(short)).toBeNull();
    expect(read(new Uint8Array([0x6a, 3, 0x54, 0x32, 0x03]))).toBeNull();
    // Not an OP_RETURN
    expect(
      read(Uint8Array.from(commitmentScript(value)).fill(0x51, 0, 1)),
    ).toBeNull();
  });
});

describe("withdrawal requests without events", () => {
  test("get-withdrawal-request names the block that holds the request", () => {
    setup({ funded: 100_000n });
    const request = requestWithdrawal(10_000n, 1_000n);
    // The block that the call mined
    const stacksHeight = BigInt(simnet.blockHeight);

    // At the request's own block the block ID is not known yet
    const atTip = rov(settlementWithdrawal.getWithdrawalRequest(request.id));
    expect(atTip?.stacksBlockHeight).toEqual(stacksHeight);
    expect(atTip?.stacksBlockId).toBeNull();

    simnet.mineEmptyBlock();
    const read = rov(settlementWithdrawal.getWithdrawalRequest(request.id));
    const blockId = simnet.runSnippet(
      `(get-stacks-block-info? id-header-hash u${stacksHeight})`,
    );
    const burnHash = simnet.runSnippet(
      `(get-burn-block-info? header-hash u${request.blockHeight})`,
    );
    // runSnippet returns the serialized value
    expect(Cl.deserialize(blockId)).toEqual(
      Cl.some(Cl.buffer(read!.stacksBlockId!)),
    );
    expect(Cl.deserialize(burnHash)).toEqual(
      Cl.some(Cl.buffer(read!.bitcoinBlockHash!)),
    );
    expect(read).toMatchObject({
      requestId: request.id,
      amount: 10_000n,
      maxFee: 1_000n,
      sender: alice,
      recipient: alicePoxAddr,
      blockHeight: request.blockHeight,
      stacksBlockHeight: stacksHeight,
      bitcoinBlockHeight: request.blockHeight,
      status: null,
      fee: null,
    });
    expect(
      rov(settlementWithdrawal.getWithdrawalRequest(request.id + 1n)),
    ).toBeNull();
  });
});
