import { rov, rovErr, rovOk } from "@clarigen/test";
import { hex } from "@scure/base";
import { describe, expect, test } from "vitest";
import {
  bitcoin,
  concatBytes,
  errors,
  merkleProof,
  randomBytes,
  reverseBytes,
  serializeTx,
  sha256d,
  txidOf,
  uintLE,
} from "./helpers";

// The genesis block's header and its only transaction.
const genesisHeader = hex.decode(
  "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
);
const genesisHash = hex.decode(
  "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
);
const genesisCoinbase = hex.decode(
  "01000000010000000000000000000000000000000000000000000000000000000000000000ffffffff4d04ffff001d0104455468652054696d65732030332f4a616e2f32303039204368616e63656c6c6f72206f6e206272696e6b206f66207365636f6e64206261696c6f757420666f722062616e6b73ffffffff0100f2052a01000000434104678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5fac00000000",
);
const genesisTxid = hex.decode(
  "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b",
);

describe("hashing", () => {
  test("reverse-buff32 reverses 32 bytes", () => {
    const input = randomBytes(32);
    expect(rov(bitcoin.reverseBuff32(input))).toEqual(reverseBytes(input));
  });

  test("double-sha256 hashes twice", () => {
    const input = randomBytes(100);
    expect(rov(bitcoin.doubleSha256(input))).toEqual(sha256d(input));
  });

  test("reversing the double SHA-256 gives the genesis coinbase txid", () => {
    const hash = rov(bitcoin.doubleSha256(genesisCoinbase));
    expect(rov(bitcoin.reverseBuff32(hash))).toEqual(genesisTxid);
    expect(txidOf(genesisCoinbase)).toEqual(genesisTxid);
  });
});

describe("headers", () => {
  test("get-header-hash matches the genesis block hash", () => {
    expect(rov(bitcoin.getHeaderHash(genesisHeader))).toEqual(genesisHash);
  });

  test("get-header-merkle-root reads bytes 36 to 68", () => {
    // The genesis block has one transaction, so its merkle root is that
    // transaction's txid in the order Bitcoin hashes it.
    expect(rovOk(bitcoin.getHeaderMerkleRoot(genesisHeader))).toEqual(
      reverseBytes(genesisTxid),
    );
    expect(
      rovErr(bitcoin.getHeaderMerkleRoot(genesisHeader.slice(0, 79))),
    ).toEqual(errors.bitcoin.ERR_HEADER_LENGTH);
  });

  test("verify-header rejects a header that is not the burn chain's", () => {
    simnet.mineEmptyBlocks(2);
    const height = simnet.burnBlockHeight - 1;
    expect(rovErr(bitcoin.verifyHeader(genesisHeader, height))).toEqual(
      errors.bitcoin.ERR_HEADER_MISMATCH,
    );
    expect(
      rovErr(bitcoin.verifyHeader(genesisHeader.slice(0, 79), height)),
    ).toEqual(errors.bitcoin.ERR_HEADER_LENGTH);
  });
});

describe("merkle proofs", () => {
  test("the genesis coinbase is in the genesis block", () => {
    const root = rovOk(bitcoin.getHeaderMerkleRoot(genesisHeader));
    expect(
      rovOk(
        bitcoin.verifyTxInclusion(root, genesisCoinbase, {
          txIndex: 0n,
          txCount: 1n,
          hashes: [],
        }),
      ),
    ).toEqual(genesisTxid);
  });

  test("proofs verify for every position in blocks of many sizes", () => {
    for (const size of [1, 2, 3, 4, 5, 7, 8, 9, 16, 17]) {
      const txs = Array.from({ length: size }, () =>
        serializeTx({
          inputs: [{ txid: randomBytes(32), vout: 0 }],
          outputs: [{ value: 1000, script: randomBytes(22) }],
        }),
      );
      const leaves = txs.map((tx) => sha256d(tx));
      for (let index = 0; index < size; index++) {
        const { root, proof } = merkleProof(leaves, index);
        expect(
          rovOk(bitcoin.verifyTxInclusion(root, txs[index], proof)),
        ).toEqual(txidOf(txs[index]));
      }
    }
  });

  test("verify-tx-inclusion returns the txid of a transaction in the block", () => {
    const tx = serializeTx({
      inputs: [{ txid: randomBytes(32), vout: 1 }],
      outputs: [{ value: 1000, script: randomBytes(22) }],
    });
    const leaves = Array.from({ length: 6 }, () => randomBytes(32));
    leaves[3] = sha256d(tx);
    const { root, proof } = merkleProof(leaves, 3);
    expect(rovOk(bitcoin.verifyTxInclusion(root, tx, proof))).toEqual(
      txidOf(tx),
    );

    // The wrong position fails
    expect(
      rovErr(bitcoin.verifyTxInclusion(root, tx, { ...proof, txIndex: 2n })),
    ).toEqual(errors.bitcoin.ERR_MERKLE_PROOF);
    // The wrong root fails
    expect(
      rovErr(bitcoin.verifyTxInclusion(randomBytes(32), tx, proof)),
    ).toEqual(errors.bitcoin.ERR_MERKLE_PROOF);
    // A transaction count that gives a deeper tree fails
    expect(
      rovErr(bitcoin.verifyTxInclusion(root, tx, { ...proof, txCount: 9n })),
    ).toEqual(errors.bitcoin.ERR_MERKLE_PROOF);
    // A position past the end of the block fails
    expect(
      rovErr(
        bitcoin.verifyTxInclusion(root, tx, { ...proof, txIndex: 3n + 8n }),
      ),
    ).toEqual(errors.bitcoin.ERR_MERKLE_PROOF);
  });

  test("the last transaction of an odd block cannot move into the padding", () => {
    // In a block of 3, the last leaf is hashed with a copy of itself. A
    // count of 4 would let it pass as leaf 3 too.
    const txs = Array.from({ length: 3 }, () =>
      serializeTx({
        inputs: [{ txid: randomBytes(32), vout: 0 }],
        outputs: [{ value: 1000, script: randomBytes(22) }],
      }),
    );
    const leaves = txs.map((tx) => sha256d(tx));
    const { root, proof } = merkleProof(leaves, 2);
    expect(rovOk(bitcoin.verifyTxInclusion(root, txs[2], proof))).toEqual(
      txidOf(txs[2]),
    );
    expect(
      rovErr(
        bitcoin.verifyTxInclusion(root, txs[2], {
          ...proof,
          txIndex: 3n,
          txCount: 4n,
        }),
      ),
    ).toEqual(errors.bitcoin.ERR_MERKLE_PROOF);
  });

  test("64-byte transactions are rejected", () => {
    // The concatenation of two leaves hashes to their parent, so without
    // the length check an inner node would pass as a transaction.
    const leaves = [randomBytes(32), randomBytes(32)];
    const { root } = merkleProof(leaves, 0);
    const innerNode = concatBytes(leaves[0], leaves[1]);
    expect(sha256d(innerNode)).toEqual(root);
    expect(
      rovErr(
        bitcoin.verifyTxInclusion(root, innerNode, {
          txIndex: 0n,
          txCount: 1n,
          hashes: [],
        }),
      ),
    ).toEqual(errors.bitcoin.ERR_TX_LENGTH);
  });
});

describe("varints", () => {
  function readVarint(bytes: string) {
    return bitcoin.readVarint(hex.decode(bytes), 0n);
  }

  test("reads each encoding size", () => {
    expect(rovOk(readVarint("00"))).toEqual({ value: 0n, cursor: 1n });
    expect(rovOk(readVarint("fc"))).toEqual({ value: 252n, cursor: 1n });
    expect(rovOk(readVarint("fdfd00"))).toEqual({ value: 253n, cursor: 3n });
    expect(rovOk(readVarint("fdffff"))).toEqual({ value: 0xffffn, cursor: 3n });
    expect(rovOk(readVarint("fe00000100"))).toEqual({
      value: 0x10000n,
      cursor: 5n,
    });
    expect(rovOk(readVarint("ff0000000001000000"))).toEqual({
      value: 0x100000000n,
      cursor: 9n,
    });
    expect(rovOk(readVarint("ffffffffffffffffff"))).toEqual({
      value: 0xffffffffffffffffn,
      cursor: 9n,
    });
  });

  test("reads at the cursor", () => {
    expect(rovOk(bitcoin.readVarint(hex.decode("0102fd0001"), 2n))).toEqual({
      value: 256n,
      cursor: 5n,
    });
  });

  test("rejects encodings longer than needed", () => {
    for (const bytes of [
      "fd0000",
      "fdfc00",
      "feffff0000",
      "ffffffffff00000000",
    ]) {
      expect(rovErr(readVarint(bytes))).toEqual(
        errors.bitcoin.ERR_VARINT_NOT_CANONICAL,
      );
    }
  });

  test("rejects truncated encodings", () => {
    for (const bytes of ["", "fd00", "fe000001", "ff00000000010000"]) {
      expect(rovErr(readVarint(bytes))).toEqual(
        errors.bitcoin.ERR_OUT_OF_BOUNDS,
      );
    }
  });
});

describe("parsing transactions", () => {
  test("parses every field", () => {
    const inputs = [
      { txid: randomBytes(32), vout: 7, sequence: 0xfffffffd },
      {
        txid: randomBytes(32),
        vout: 0x01020304,
        scriptSig: randomBytes(100),
        sequence: 1,
      },
    ];
    const outputs = [
      { value: 0n, script: randomBytes(37) },
      { value: 2_100_000_000_000_000n, script: randomBytes(128) },
      { value: 546n, script: new Uint8Array() },
    ];
    const tx = serializeTx({ version: 2, inputs, outputs, locktime: 840000 });
    expect(rovOk(bitcoin.parseTx(tx))).toEqual({
      version: 2n,
      ins: inputs.map((input) => ({
        txid: input.txid,
        vout: BigInt(input.vout),
        scriptSig: input.scriptSig ?? new Uint8Array(),
        sequence: BigInt(input.sequence),
      })),
      outs: outputs.map((output) => ({
        value: output.value,
        script: output.script,
      })),
      locktime: 840000n,
    });
  });

  test("parses the genesis coinbase", () => {
    const parsed = rovOk(bitcoin.parseTx(genesisCoinbase));
    expect(parsed.version).toEqual(1n);
    expect(parsed.ins.length).toEqual(1);
    expect(parsed.ins[0].txid).toEqual(new Uint8Array(32));
    expect(parsed.ins[0].vout).toEqual(0xffffffffn);
    // The only output pays 50 BTC to a 67-byte P2PK script that ends
    // right before the 4-byte locktime.
    const end = genesisCoinbase.length - 4;
    expect(parsed.outs).toEqual([
      { value: 5_000_000_000n, script: genesisCoinbase.slice(end - 67, end) },
    ]);
    expect(parsed.locktime).toEqual(0n);
  });

  test("parses the most inputs and outputs a sweep can have", () => {
    const tx = serializeTx({
      inputs: Array.from({ length: 51 }, (_, i) => ({
        txid: randomBytes(32),
        vout: i,
      })),
      outputs: Array.from({ length: 102 }, (_, i) => ({
        value: i,
        script: randomBytes(34),
      })),
    });
    const parsed = rovOk(bitcoin.parseTx(tx));
    expect(parsed.ins.length).toEqual(51);
    expect(parsed.outs.length).toEqual(102);
    expect(parsed.outs[101].value).toEqual(101n);
  });

  test("rejects too many inputs or outputs", () => {
    const input = { txid: randomBytes(32), vout: 0 };
    const output = { value: 1, script: randomBytes(22) };
    const manyInputs = serializeTx({
      inputs: Array.from({ length: 52 }, () => input),
      outputs: [output],
    });
    expect(rovErr(bitcoin.parseTx(manyInputs))).toEqual(
      errors.bitcoin.ERR_TOO_MANY_INPUTS,
    );
    const manyOutputs = serializeTx({
      inputs: [input],
      outputs: Array.from({ length: 103 }, () => output),
    });
    expect(rovErr(bitcoin.parseTx(manyOutputs))).toEqual(
      errors.bitcoin.ERR_TOO_MANY_OUTPUTS,
    );
  });

  test("rejects scripts longer than 128 bytes", () => {
    const tx = serializeTx({
      inputs: [{ txid: randomBytes(32), vout: 0 }],
      outputs: [{ value: 1, script: randomBytes(129) }],
    });
    expect(rovErr(bitcoin.parseTx(tx))).toEqual(
      errors.bitcoin.ERR_SCRIPT_TOO_LONG,
    );
  });

  test("rejects the witness serialization", () => {
    const input = randomBytes(32);
    const tx = concatBytes(
      uintLE(2, 4),
      hex.decode("0001"), // marker and flag
      hex.decode("01"),
      input,
      uintLE(0, 4),
      hex.decode("00"),
      uintLE(0xffffffff, 4),
      hex.decode("01"),
      uintLE(1000, 8),
      hex.decode("00"),
      hex.decode("00"), // empty witness
      uintLE(0, 4),
    );
    expect(rovErr(bitcoin.parseTx(tx))).toEqual(errors.bitcoin.ERR_WITNESS_TX);
  });

  test("rejects truncated transactions and trailing bytes", () => {
    const tx = serializeTx({
      inputs: [{ txid: randomBytes(32), vout: 0 }],
      outputs: [{ value: 1, script: randomBytes(22) }],
    });
    expect(rovErr(bitcoin.parseTx(tx.slice(0, tx.length - 1)))).toEqual(
      errors.bitcoin.ERR_OUT_OF_BOUNDS,
    );
    expect(rovErr(bitcoin.parseTx(concatBytes(tx, hex.decode("00"))))).toEqual(
      errors.bitcoin.ERR_TRAILING_BYTES,
    );
  });
});
