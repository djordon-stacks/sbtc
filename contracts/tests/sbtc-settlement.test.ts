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
import { OutScript } from "@scure/btc-signer";
import { Cl } from "@stacks/transactions";
import { describe, expect, test } from "vitest";
import {
  alice,
  blockWith,
  bob,
  BtcInput,
  BtcOutput,
  charlie,
  concatBytes,
  deployer,
  deposit,
  deposit2,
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
  sha256,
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
  actions: {
    setRoles: { role: Uint8Array; contract: string }[];
    tokenName: string | null;
    tokenSymbol: string | null;
    tokenUri: string | null;
    rotateKeys: {
      newKeys: Uint8Array[];
      newAggregatePubkey: Uint8Array;
      newSignatureThreshold: bigint;
    } | null;
  };
};

type Utxo = { txid: Uint8Array; vout: bigint; height: bigint; amount: bigint };

/** The amount of the signers' UTXO that `initialize` stores */
const initialAmount = 1_000_000n;

const governanceRole = new Uint8Array([0]);
const depositRole = new Uint8Array([1]);
const withdrawalRole = new Uint8Array([2]);

const alicePoxAddr = stxAddressToPoxAddress(alice);
const aliceScript = OutScript.encode({
  type: "pkh",
  hash: alicePoxAddr.hashbytes,
});

function newSettlement(fields: Partial<Settlement> = {}): Settlement {
  return {
    deposits: [],
    withdrawals: [],
    actions: {
      setRoles: [],
      tokenName: null,
      tokenSymbol: null,
      tokenUri: null,
      rotateKeys: null,
    },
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

/** A sweep's position in its package and the package's size */
type Package = { position: number; count: number };

/** A package of one sweep */
const single: Package = { position: 0, count: 1 };

/**
 * An OP_RETURN pushing
 * `<magic> 0x03 <position> <count> <commitment> <withdrawalIds>`, with
 * testnet magic bytes. Data longer than 75 bytes takes an OP_PUSHDATA1.
 */
function commitmentScript(
  commitment: Uint8Array,
  withdrawalIds: Uint8Array = new Uint8Array(),
  pkg: Package = single,
) {
  const data = concatBytes(
    new Uint8Array([0x54, 0x32, 0x03, pkg.position, pkg.count]),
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
  return rov(settlement.settlementCommitment(data));
}

/**
 * Build a sweep with the layout `settle` expects: input 0 spends `utxo`,
 * input i + 1 spends deposit i, output 0 is the new signers' UTXO, output
 * 1 commits to `data` at `package`, and output i + 2 is
 * `withdrawalOutputs[i]`. Output 0 holds what is left after the outputs
 * and `txFee`.
 */
function buildSweep(
  utxo: { txid: Uint8Array; vout: bigint; amount?: bigint },
  data: Settlement,
  withdrawalOutputs: BtcOutput[] = [],
  overrides: {
    commitment?: Uint8Array;
    inputs?: BtcInput[];
    outputs?: BtcOutput[];
    package?: Package;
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
      script: commitmentScript(
        overrides.commitment ?? commitment(data),
        new Uint8Array(),
        overrides.package,
      ),
    },
    ...withdrawalOutputs,
  ];
  return serializeTx({ inputs, outputs });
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

/** Initialize sbtc-settlement as the signer principal */
function initialize(height = BigInt(simnet.burnBlockHeight)) {
  const utxo = {
    txid: randomBytes(32),
    vout: 1n,
    height,
    amount: initialAmount,
  };
  txOk(settlement.initialize(utxo), deployer);
  return utxo;
}

/** Hand the deposit, withdrawal and governance roles to the new contracts */
function handOffRoles() {
  for (const [role, contract] of [
    [depositRole, settlementDeposit.identifier],
    [withdrawalRole, settlementWithdrawal.identifier],
    [governanceRole, settlement.identifier],
  ] as const) {
    txOk(
      signers.updateProtocolContractWrapper({
        contractType: role,
        contractAddress: contract,
      }),
      deployer,
    );
  }
}

/** Mint sBTC through the bootstrap signers, before the handoff */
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
 * Initialize sbtc-settlement and hand it the roles. `beforeHandoff` runs
 * while the original contracts still hold them.
 */
function setup({
  funded = 0n,
  beforeHandoff,
}: { funded?: bigint; beforeHandoff?: () => void } = {}) {
  if (funded > 0n) fund(alice, funded);
  beforeHandoff?.();
  const utxo = initialize();
  handOffRoles();
  return utxo;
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

describe("initialize", () => {
  test("only the signer principal can initialize", () => {
    const utxo = { txid: randomBytes(32), vout: 0n, height: 1n, amount: 1n };
    expect(txErr(settlement.initialize(utxo), alice).value).toEqual(
      errors.settlement.ERR_UNAUTHORIZED,
    );
    expect(rov(settlement.getSignersUtxo())).toBeNull();
  });

  test("initialize stores the UTXO, once", () => {
    const utxo = { txid: randomBytes(32), vout: 3n, height: 7n, amount: 5n };
    txOk(settlement.initialize(utxo), deployer);
    expect(signersUtxo()).toEqual(utxo);
    expect(txErr(settlement.initialize(utxo), deployer).value).toEqual(
      errors.settlement.ERR_ALREADY_INITIALIZED,
    );
  });
});

describe("before the handoff", () => {
  test("settle fails before initialize", () => {
    const data = newSettlement();
    const sweep = buildSweep({ txid: randomBytes(32), vout: 0n }, data);
    expect(settleSweep(sweep, data, 10).value).toEqual(
      errors.settlement.ERR_NOT_INITIALIZED,
    );
  });

  test("settle fails until sbtc-settlement holds the governance role", () => {
    const utxo = initialize();
    const data = newSettlement({ deposits: [newDeposit()] });
    const sweep = buildSweep(utxo, data);
    expect(settleSweep(sweep, data, 10).value).toEqual(
      errors.settlement.ERR_NOT_GOVERNANCE,
    );
    // The deposit and withdrawal roles alone are not enough
    txOk(
      signers.updateProtocolContractWrapper(
        depositRole,
        settlementDeposit.identifier,
      ),
      deployer,
    );
    txOk(
      signers.updateProtocolContractWrapper(
        withdrawalRole,
        settlementWithdrawal.identifier,
      ),
      deployer,
    );
    expect(settleSweep(sweep, data, 10).value).toEqual(
      errors.settlement.ERR_NOT_GOVERNANCE,
    );
    txOk(
      signers.updateProtocolContractWrapper(
        governanceRole,
        settlement.identifier,
      ),
      deployer,
    );
    expect(settleSweep(sweep, data, 10).value).toEqual(true);
  });

  test("the signer principal loses its authority after the handoff", () => {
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
    expect(
      txErr(
        signers.updateProtocolContractWrapper(
          governanceRole,
          signers.identifier,
        ),
        deployer,
      ).value,
    ).toEqual(errors.registry.ERR_UNAUTHORIZED);
  });

  test("the role contracts only take calls from governance", () => {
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
    expect(event).toMatchObject({ amount: 100_000n, fee: 1_500n });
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
    const sweep = buildSweep(signersUtxo(), data, [
      { value: 10_000n, script: aliceScript },
    ]);
    const receipt = settleSweep(sweep, data, paid.blockHeight + 24n);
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

    // Move the signers' UTXO to one block before the deadline
    const empty = newSettlement();
    expect(
      settleSweep(buildSweep(signersUtxo(), empty), empty, deadline - 1n).value,
    ).toEqual(true);

    // A sweep spending it can still pay, even if it confirms later
    const pay = newSettlement({
      withdrawals: [first.id],
    });
    const paySweep = buildSweep(signersUtxo(), pay, [
      { value: 10_000n, script: aliceScript },
    ]);
    const paid = settleSweep(paySweep, pay, deadline + 5n);
    expect(results(paid.events, "settle-withdrawal")).toEqual(["ok"]);

    // Now the signers' UTXO confirmed after the deadline
    const late = newSettlement({
      withdrawals: [second.id],
    });
    const lateSweep = buildSweep(signersUtxo(), late, [
      { value: 10_000n, script: aliceScript },
    ]);
    // The sweep that paid the first request rejected the second, so a
    // later sweep cannot pay it
    const skipped = settleSweep(lateSweep, late, deadline + 6n);
    expect(skipped.value).toEqual(true);
    expect(results(skipped.events, "settle-withdrawal")).toEqual([
      errors.settlementWithdrawal.ERR_ALREADY_PROCESSED,
    ]);
    expect(results(paid.events, "settle-reject")).toEqual(["ok"]);
    expect(rov(registry.getWithdrawalRequest(second.id))?.status).toEqual(
      false,
    );
  });

  test("users can request withdrawals with validated recipients", () => {
    setup({ funded: 100_000n });
    expect(
      txErr(
        settlementWithdrawal.initiateWithdrawalRequest({
          amount: 10_000n,
          recipient: {
            version: new Uint8Array([7]),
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

/** Request a withdrawal through sbtc-withdrawal, before the handoff */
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
  test("rejects once the signers' UTXO confirmed at the deadline", () => {
    // settle rejects the requests made through sbtc-settlement-withdrawal,
    // so `reject` is for those made before the handoff.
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
    settleSweep(buildSweep(signersUtxo(), empty), empty, deadline - 1n);
    expect(txErr(settlement.reject(request.id), charlie).value).toEqual(
      errors.settlementWithdrawal.ERR_NOT_EXPIRED,
    );

    const atDeadline = settleSweep(
      buildSweep(signersUtxo(), empty),
      empty,
      deadline,
    );
    expect(results(atDeadline.events, "settle-reject")).toEqual([]);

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
    const paid = settleSweep(paySweep, pay, deadline + 2n);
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
      buildSweep(signersUtxo(), empty),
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

  test("fails for unknown requests and before initialize", () => {
    expect(txErr(settlement.reject(1n), bob).value).toEqual(
      errors.settlement.ERR_NOT_INITIALIZED,
    );
    setup();
    expect(txErr(settlement.reject(1n), bob).value).toEqual(
      errors.settlementWithdrawal.ERR_INVALID_REQUEST,
    );
  });
});

describe("packages", () => {
  /** Settle a sweep at `pkg` that pays `requests` */
  function settleAt(
    pkg: Package,
    height: bigint,
    requests: { id: bigint }[] = [],
  ) {
    const data = newSettlement({ withdrawals: requests.map((r) => r.id) });
    const sweep = buildSweep(
      signersUtxo(),
      data,
      requests.map(() => ({ value: 10_000n, script: aliceScript })),
      { package: pkg },
    );
    return settleSweep(sweep, data, height);
  }

  test("a payment accepts a pending request whatever the deadline", () => {
    // settle never rejects a request made before the handoff, so it is
    // still pending after a package that ends past its deadline.
    let request = { id: 0n, blockHeight: 0n };
    setup({
      funded: 100_000n,
      beforeHandoff: () => {
        request = requestBeforeHandoff();
      },
    });
    const deadline = request.blockHeight + 24n;

    // A new package from a UTXO confirmed at the deadline should not pay
    // the request, but once it has, the request is accepted, not refunded.
    settleAt({ position: 0, count: 1 }, deadline);
    const late = settleAt({ position: 0, count: 1 }, deadline + 1n, [request]);
    expect(results(late.events, "settle-withdrawal")).toEqual(["ok"]);
    expect(results(late.events, "settle-reject")).toEqual([]);
    expect(lockedBalance(alice)).toEqual(0n);
    expect(rov(registry.getWithdrawalRequest(request.id))?.status).toEqual(
      true,
    );
  });

  test("a later sweep in the package pays a request after its deadline", () => {
    setup({ funded: 100_000n });
    const request = requestWithdrawal(10_000n, 1_000n);
    const deadline = request.blockHeight + 24n;

    // The first sweep confirms at the deadline. The second one, which
    // pays the request, spends its UTXO, so the request must stay
    // pending.
    const first = settleAt({ position: 0, count: 2 }, deadline);
    expect(first.value).toEqual(true);
    expect(results(first.events, "settle-reject")).toEqual([]);
    expect(rov(settlement.getExpiryHeight())).toBeLessThan(deadline);
    expect(txErr(settlement.reject(request.id), charlie).value).toEqual(
      errors.settlementWithdrawal.ERR_NOT_EXPIRED,
    );

    const second = settleAt({ position: 1, count: 2 }, deadline + 1n, [
      request,
    ]);
    expect(results(second.events, "settle-withdrawal")).toEqual(["ok"]);
    expect(lockedBalance(alice)).toEqual(0n);
    // The sweep has no fee, so the max fee comes back
    expect(balance(alice)).toEqual(100_000n - 10_000n);
    expect(rov(registry.getWithdrawalRequest(request.id))?.status).toEqual(
      true,
    );
  });

  test("requests expire after the last sweep of the package", () => {
    const utxo = setup({ funded: 100_000n });
    const request = requestWithdrawal(10_000n, 1_000n);
    const deadline = request.blockHeight + 24n;

    settleAt({ position: 0, count: 3 }, deadline);
    const middle = settleAt({ position: 1, count: 3 }, deadline + 1n);
    expect(results(middle.events, "settle-reject")).toEqual([]);
    expect(rov(settlement.getPackage())).toEqual({
      position: 1n,
      count: 3n,
      rootHeight: utxo.height,
    });

    const last = settleAt({ position: 2, count: 3 }, deadline + 2n);
    expect(rov(settlement.getExpiryHeight())).toEqual(deadline + 2n);
    expect(
      printEvents(last.events).filter((e) => e.topic === "settle-reject"),
    ).toMatchObject([{ requestId: request.id }]);
    expect(lockedBalance(alice)).toEqual(0n);
    expect(balance(alice)).toEqual(100_000n);
  });

  test("a new package ends the last one", () => {
    setup({ funded: 100_000n });
    const request = requestWithdrawal(10_000n, 1_000n);
    const deadline = request.blockHeight + 24n;

    // The rest of the first package conflicts with a new package that
    // spends the first sweep's UTXO, which confirmed at the deadline. So
    // the new package can't pay the request, and it is rejected.
    settleAt({ position: 0, count: 3 }, deadline);
    const next = settleAt({ position: 0, count: 2 }, deadline + 1n);
    expect(rov(settlement.getExpiryHeight())).toEqual(deadline);
    expect(results(next.events, "settle-reject")).toEqual(["ok"]);
    expect(balance(alice)).toEqual(100_000n);
  });

  test("the initial UTXO ends a package of one", () => {
    const utxo = setup();
    expect(rov(settlement.getPackage())).toEqual({
      position: 0n,
      count: 1n,
      rootHeight: utxo.height,
    });
    expect(rov(settlement.getExpiryHeight())).toEqual(utxo.height);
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
      buildSweep(signersUtxo(), empty),
      empty,
      deadline - 1n,
    );
    expect(results(before.events, "settle-reject")).toEqual([]);

    // The old requests expire with the new signers' UTXO
    const receipt = settleSweep(
      buildSweep(signersUtxo(), empty),
      empty,
      deadline,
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

  test("a sweep that pays a request at its deadline does not reject it", () => {
    setup({ funded: 100_000n });
    const [paid, unpaid] = [requestWithdrawal(), requestWithdrawal()];
    const deadline = paid.blockHeight + 24n;
    const data = newSettlement({ withdrawals: [paid.id] });
    const sweep = buildSweep(signersUtxo(), data, [
      { value: 10_000n, script: aliceScript },
    ]);
    const receipt = settleSweep(sweep, data, deadline);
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
      buildSweep(signersUtxo(), empty),
      empty,
      deadline,
    );
    expect(results(first.events, "settle-reject")).toHaveLength(50);
    expect(pendingIds()).toEqual(requests.slice(50).map((r) => r.id));

    // The next sweep, or anyone, rejects the rest
    expect(txOk(settlement.reject(requests[51].id), charlie).value).toEqual(
      true,
    );
    expect(pendingIds()).toEqual([requests[50].id]);
    const second = settleSweep(
      buildSweep(signersUtxo(), empty),
      empty,
      deadline + 1n,
    );
    expect(results(second.events, "settle-reject")).toEqual(["ok"]);
    expect(pendingIds()).toEqual([]);
  });
});

describe("withdrawal minimums", () => {
  const p2wpkh = { version: new Uint8Array([4]), hashbytes: randomBytes(20) };
  const p2sh = { version: new Uint8Array([1]), hashbytes: randomBytes(20) };
  const p2tr = { version: new Uint8Array([6]), hashbytes: randomBytes(32) };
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
  });

  test("returns none for unknown versions and wrong lengths", () => {
    expect(
      rov(settlementWithdrawal.recipientScript(recipient(7, randomBytes(32)))),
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
  });
});

describe("admin actions", () => {
  test("changes the token name, symbol and URI", () => {
    const utxo = setup();
    const data = newSettlement({
      actions: {
        setRoles: [],
        tokenName: "sBTC 2",
        tokenSymbol: "SBTC2",
        tokenUri: "https://example.com/sbtc.json",
        rotateKeys: null,
      },
    });
    expect(settleSweep(buildSweep(utxo, data), data, 120).value).toEqual(true);
    expect(rovOk(token.getName())).toEqual("sBTC 2");
    expect(rovOk(token.getSymbol())).toEqual("SBTC2");
    expect(rovOk(token.getTokenUri())).toEqual("https://example.com/sbtc.json");
  });

  test("can clear the token URI", () => {
    // Clarigen cannot express (some none), so build the settlement in
    // Clarity values directly.
    const utxo = setup();
    const data = Cl.tuple({
      deposits: Cl.list([]),
      withdrawals: Cl.list([]),
      actions: Cl.tuple({
        "set-roles": Cl.list([]),
        "token-name": Cl.none(),
        "token-symbol": Cl.none(),
        "token-uri": Cl.some(Cl.none()),
        "rotate-keys": Cl.none(),
      }),
    });
    const commitmentResult = simnet.callReadOnlyFn(
      settlement.identifier,
      "settlement-commitment",
      [data],
      bob,
    ).result;
    const dataCommitment = hex.decode(
      (commitmentResult as { value: string }).value,
    );
    // The commitment is the SHA-256 of the consensus serialization
    expect(dataCommitment).toEqual(sha256(hex.decode(Cl.serialize(data))));
    const tx = serializeTx({
      inputs: [{ txid: utxo.txid, vout: utxo.vout }],
      outputs: [
        { value: 1_000_000n, script: signersScript() },
        { value: 0n, script: commitmentScript(dataCommitment) },
      ],
    });
    const { root, proof } = blockWith(tx);
    const result = simnet.callPrivateFn(
      settlement.identifier,
      "settle-verified",
      [
        Cl.buffer(root),
        Cl.buffer(randomBytes(32)),
        Cl.uint(120),
        Cl.buffer(tx),
        Cl.tuple({
          "tx-index": Cl.uint(proof.txIndex),
          "tx-count": Cl.uint(proof.txCount),
          hashes: Cl.list(proof.hashes.map((h) => Cl.buffer(h))),
        }),
        data,
      ],
      bob,
    ).result;
    expect(result).toEqual(Cl.ok(Cl.bool(true)));
    expect(rovOk(token.getTokenUri())).toBeNull();
  });

  test("moves roles, governance last", () => {
    const utxo = setup();
    // Governance first in the list, but applied last
    const data = newSettlement({
      actions: {
        setRoles: [
          { role: governanceRole, contract: signers.identifier },
          { role: depositRole, contract: deposit2.identifier },
          { role: withdrawalRole, contract: withdrawal.identifier },
        ],
        tokenName: null,
        tokenSymbol: null,
        tokenUri: null,
        rotateKeys: null,
      },
    });
    const sweep = buildSweep(utxo, data);
    const receipt = settleSweep(sweep, data, 140);
    expect(receipt.value).toEqual(true);
    expect(
      printEvents(receipt.events)
        .filter((e) => e.topic === "settle-set-role")
        .map((e) => [
          (e as unknown as { contract: string }).contract,
          e.result?.isOk,
        ]),
    ).toEqual([
      [deposit2.identifier, true],
      [withdrawal.identifier, true],
      [signers.identifier, true],
    ]);
    expect(rov(registry.getActiveProtocol(governanceRole))).toEqual(
      signers.identifier,
    );
    expect(rov(registry.getActiveProtocol(depositRole))).toEqual(
      deposit2.identifier,
    );
    expect(rov(registry.getActiveProtocol(withdrawalRole))).toEqual(
      withdrawal.identifier,
    );

    // The successor takes over the state of the sweep that moved the role
    expect(signersUtxo()).toEqual({
      txid: txidOf(sweep),
      vout: 0n,
      height: 140n,
      amount: initialAmount,
    });

    // sbtc-settlement can no longer settle or reject
    const next = newSettlement();
    expect(
      settleSweep(buildSweep(signersUtxo(), next), next, 141).value,
    ).toEqual(errors.settlement.ERR_NOT_GOVERNANCE);
    expect(txErr(settlement.reject(1n), bob).value).toEqual(
      errors.settlement.ERR_NOT_GOVERNANCE,
    );

    // The old signer principal governs again, through sbtc-bootstrap-signers
    txOk(
      signers.updateProtocolContractWrapper(depositRole, deposit.identifier),
      deployer,
    );
  });

  test("moves only the deposit and withdrawal roles", () => {
    const utxo = setup();
    const data = newSettlement({
      actions: {
        setRoles: [
          { role: depositRole, contract: deposit2.identifier },
          { role: withdrawalRole, contract: withdrawal.identifier },
        ],
        tokenName: null,
        tokenSymbol: null,
        tokenUri: null,
        rotateKeys: null,
      },
    });
    expect(settleSweep(buildSweep(utxo, data), data, 140).value).toEqual(true);
    expect(rov(registry.getActiveProtocol(depositRole))).toEqual(
      deposit2.identifier,
    );
    expect(rov(registry.getActiveProtocol(governanceRole))).toEqual(
      settlement.identifier,
    );

    // Deposits now fail, and are skipped
    const next = newSettlement({ deposits: [newDeposit()] });
    const receipt = settleSweep(buildSweep(signersUtxo(), next), next, 141);
    expect(receipt.value).toEqual(true);
    expect(results(receipt.events, "settle-deposit")).toEqual([
      errors.registry.ERR_UNAUTHORIZED,
    ]);
  });

  function rotation(newKeys: Uint8Array[], threshold: bigint) {
    return newSettlement({
      actions: {
        setRoles: [],
        tokenName: null,
        tokenSymbol: null,
        tokenUri: null,
        rotateKeys: {
          newKeys,
          newAggregatePubkey: randomBytes(33),
          newSignatureThreshold: threshold,
        },
      },
    });
  }

  function stx(who: string) {
    return simnet.getAssetsMap().get("STX")?.get(who) ?? 0n;
  }

  test("rotates the signer set and moves the old principal's STX", () => {
    const utxo = setup();
    const newKeys = randomPublicKeys(3);
    const before = stx(deployer);
    const data = rotation(newKeys, 2n);
    const receipt = settleSweep(buildSweep(utxo, data), data, 120, {
      sender: deployer,
    });
    expect(receipt.value).toEqual(true);
    const [event] = printEvents(receipt.events).filter(
      (e) => e.topic === "settle-rotate-keys",
    ) as unknown as { newPrincipal: string; stx: bigint }[];
    const signerData = rov(registry.getCurrentSignerData());
    expect(signerData.currentSignerSet).toEqual(newKeys);
    expect(signerData.currentSignatureThreshold).toEqual(2n);
    expect(signerData.currentSignerPrincipal).toEqual(event.newPrincipal);
    expect(event.stx).toBeGreaterThan(0n);
    expect(stx(event.newPrincipal)).toEqual(event.stx);
    expect(stx(deployer)).toEqual(0n);
    expect(before).toBeGreaterThanOrEqual(event.stx);

    // A later sweep with the same rotation changes nothing
    const again = rotation(newKeys, 2n);
    const next = settleSweep(buildSweep(signersUtxo(), again), again, 121, {
      sender: event.newPrincipal,
    });
    expect(next.value).toEqual(true);
    expect(results(next.events, "settle-rotate-keys")).toEqual(["ok"]);
    expect(stx(event.newPrincipal)).toBeGreaterThanOrEqual(event.stx - 1_000_000n);
    expect(rov(registry.getCurrentSignerData()).currentSignerPrincipal).toEqual(
      event.newPrincipal,
    );
  });

  test("leaves STX alone when someone else settles", () => {
    const utxo = setup();
    const before = stx(deployer);
    const data = rotation(randomPublicKeys(3), 2n);
    const receipt = settleSweep(buildSweep(utxo, data), data, 120, {
      sender: bob,
    });
    expect(receipt.value).toEqual(true);
    const [event] = printEvents(receipt.events).filter(
      (e) => e.topic === "settle-rotate-keys",
    ) as unknown as { newPrincipal: string; stx: bigint }[];
    expect(event.stx).toEqual(0n);
    expect(stx(deployer)).toEqual(before);
    expect(rov(registry.getCurrentSignerData()).currentSignerPrincipal).toEqual(
      event.newPrincipal,
    );
  });

  test("skips a rotation the registry would refuse", () => {
    const utxo = setup();
    const signerData = rov(registry.getCurrentSignerData());
    const data = rotation(randomPublicKeys(4), 2n);
    const receipt = settleSweep(buildSweep(utxo, data), data, 120, {
      sender: deployer,
    });
    expect(receipt.value).toEqual(true);
    expect(rov(registry.getCurrentSignerData())).toEqual(signerData);
  });

  test("a second governance entry is skipped, not fatal", () => {
    const utxo = setup();
    const data = newSettlement({
      actions: {
        setRoles: [
          { role: governanceRole, contract: signers.identifier },
          { role: governanceRole, contract: deposit2.identifier },
        ],
        tokenName: null,
        tokenSymbol: null,
        tokenUri: null,
        rotateKeys: null,
      },
    });
    const receipt = settleSweep(buildSweep(utxo, data), data, 140);
    expect(receipt.value).toEqual(true);
    expect(results(receipt.events, "settle-set-role")).toEqual([
      "ok",
      errors.registry.ERR_UNAUTHORIZED,
    ]);
    expect(rov(registry.getActiveProtocol(governanceRole))).toEqual(
      signers.identifier,
    );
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
    const sweep = buildSweep(
      signersUtxo(),
      data,
      requests.map(() => ({ value: 10_000n, script: aliceScript })),
    );
    // At the deadline the sweep still pays the requests, since the UTXO it
    // spends confirmed earlier, and rejects the expired ones.
    const height =
      expiredCount > 0
        ? requests[0].blockHeight + 24n
        : requests[0].blockHeight + 1n;
    const receipt = settleSweep(sweep, data, height);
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
  // The same settlement as `cross_check_settlement` in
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
      actions: Cl.tuple({
        "set-roles": Cl.list([
          Cl.tuple({
            role: Cl.buffer(depositRole),
            contract: Cl.contractPrincipal(address, "sbtc-settlement-deposit"),
          }),
        ]),
        "token-name": Cl.some(Cl.stringAscii("sBTC")),
        "token-symbol": Cl.some(Cl.stringAscii("sBTC")),
        "token-uri": Cl.some(
          Cl.some(Cl.stringUtf8("https://example.com/sbtc.json")),
        ),
        // The public keys of secret keys of 32 bytes of 2 and of 3
        "rotate-keys": Cl.some(
          Cl.tuple({
            "new-keys": Cl.list([
              Cl.bufferFromHex(
                "024d4b6cd1361032ca9bd2aeb9d900aa4d45d9ead80ac9423374c451a7254d0766",
              ),
              Cl.bufferFromHex(
                "02531fe6068134503d2723133227c867ac8fa6c83c537e9a44c3c5bdbdcb1fe337",
              ),
            ]),
            "new-aggregate-pubkey": Cl.buffer(new Uint8Array(33).fill(4)),
            "new-signature-threshold": Cl.uint(2),
          }),
        ),
      }),
    });
    const result = simnet.callReadOnlyFn(
      settlement.identifier,
      "settlement-commitment",
      [data],
      bob,
    ).result;
    expect(hex.encode(hex.decode((result as { value: string }).value))).toBe(
      "cf46a8d2858f905cae8fa7687a86da1ee8fa1a3354ccd4eabb8174be6351318a",
    );
  });
});

describe("commitment scripts", () => {
  const value = randomBytes(32);
  function read(script: Uint8Array) {
    return rov(settlement.readCommitmentScript(script));
  }
  function isCommitment(script: Uint8Array, c = value) {
    const op = read(script);
    return op !== null && hex.encode(op.commitment) === hex.encode(c);
  }

  test("the package position and count precede the commitment", () => {
    expect(read(commitmentScript(value, new Uint8Array(), single))).toEqual({
      position: 0n,
      count: 1n,
      commitment: value,
    });
    expect(
      read(commitmentScript(value, randomBytes(3), { position: 4, count: 25 })),
    ).toEqual({ position: 4n, count: 25n, commitment: value });
  });

  test("the withdrawal IDs may follow the commitment", () => {
    expect(isCommitment(commitmentScript(value))).toBe(true);
    // 38 bytes of IDs still fit a direct push
    const direct = commitmentScript(value, randomBytes(38));
    expect(direct[1]).toBe(75);
    expect(isCommitment(direct)).toBe(true);
    // 43 bytes of IDs take an OP_PUSHDATA1
    const pushdata1 = commitmentScript(value, randomBytes(43));
    expect(Array.from(pushdata1.slice(0, 3))).toEqual([0x6a, 0x4c, 80]);
    expect(isCommitment(pushdata1)).toBe(true);
  });

  test("the push must describe the script", () => {
    const script = commitmentScript(value, randomBytes(43));
    // A wrong commitment
    expect(isCommitment(script, randomBytes(32))).toBe(false);
    // An OP_PUSHDATA1 length that does not match
    expect(read(Uint8Array.from(script).fill(79, 2, 3))).toBeNull();
    // A direct push longer than 75 bytes is not a push
    const tooLong = concatBytes(new Uint8Array([0x6a, 80]), script.slice(3));
    expect(read(tooLong)).toBeNull();
    // Data too short to hold the package and the commitment
    const short = concatBytes(
      new Uint8Array([0x6a, 36, 0x54, 0x32, 0x03, 0, 1]),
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
