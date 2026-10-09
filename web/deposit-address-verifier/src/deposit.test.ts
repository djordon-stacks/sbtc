import { describe, expect, it } from "vitest";
import { bufferCV, listCV, tupleCV, uintCV } from "@stacks/transactions";
import {
  SBTC_DEPLOYERS,
  buildV2DepositScript,
  computeDepositAddress,
  findWalletValues,
  hexToBytes,
  normalizeXOnlyPublicKey,
  parseRegistrySignerData,
  selectDepositVersion,
  scriptToAsm,
} from "./deposit";

const KEY = "033920f589c2b367400732d2dd61d11b300ad95b2b1bbf008eabcf8cddfee0c12c";
const VECTOR_KEY = "026c44dfe47941b0271c642c549d9a763afce7c6b0495c72f1a32c2f09898ea3df";
const MAINNET_RECIPIENT = "SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4";
const BURN_RECIPIENT = "SP000000000000000000002Q6VF78";

describe("deposit address computation", () => {
  const validInput = {
    network: "mainnet" as const,
    version: "v1" as const,
    recipient: MAINNET_RECIPIENT,
    maxFee: 80_000,
    lockTime: 950,
    reclaimPublicKey: KEY,
    signersPublicKey: KEY,
  };

  it.each(["reclaimPublicKey", "signersPublicKey"] as const)(
    "rejects invalid curve points in %s",
    (field) => {
      for (const invalidKey of ["00".repeat(32), "ff".repeat(32), `02${"00".repeat(32)}`]) {
        expect(() => computeDepositAddress({ ...validInput, [field]: invalidKey })).toThrow(
          "valid secp256k1 public key",
        );
      }
    },
  );

  it.each([".", ".foo.bar", ".123", ".bad name", ".foo!", `.${"a".repeat(41)}`])(
    "rejects malformed contract suffix %s",
    (suffix) => {
      expect(() =>
        computeDepositAddress({ ...validInput, recipient: MAINNET_RECIPIENT + suffix }),
      ).toThrow("valid Stacks principal");
    },
  );

  it("accepts a valid contract principal and checks the address checksum", () => {
    expect(
      computeDepositAddress({ ...validInput, recipient: `${MAINNET_RECIPIENT}.my-contract_1` })
        .address,
    ).toMatch(/^bc1p/);
    expect(() =>
      computeDepositAddress({ ...validInput, recipient: `${MAINNET_RECIPIENT.slice(0, -1)}5` }),
    ).toThrow();
  });

  it("accepts compressed and x-only keys", () => {
    expect(normalizeXOnlyPublicKey(`0x${KEY}`)).toBe(KEY.slice(2));
    expect(normalizeXOnlyPublicKey(KEY.slice(2))).toBe(KEY.slice(2));
  });

  it("builds the same address from a public key and the resulting full script", () => {
    const standard = computeDepositAddress({
      network: "mainnet",
      version: "v1",
      recipient: MAINNET_RECIPIENT,
      maxFee: 80_000,
      lockTime: 950,
      reclaimPublicKey: KEY,
      signersPublicKey: KEY,
    });
    const advanced = computeDepositAddress({
      network: "mainnet",
      version: "v1",
      recipient: MAINNET_RECIPIENT,
      maxFee: 80_000,
      reclaimScript: standard.reclaimScript,
      signersPublicKey: KEY,
    });
    expect(advanced).toEqual(standard);
    expect(standard.address).toMatch(/^bc1p/);
    expect(scriptToAsm(standard.depositScript)).toMatch(/^OP_PUSHBYTES_\d+ /);
    expect(scriptToAsm(standard.depositScript)).toContain("OP_CHECKSIG");
    expect(scriptToAsm(standard.reclaimScript)).toBe(
      `OP_PUSHBYTES_2 b603 OP_CHECKSEQUENCEVERIFY OP_DROP\nOP_PUSHBYTES_32 ${KEY.slice(2)} OP_CHECKSIG`,
    );
  });

  it("renders push opcodes and minimally encoded script numbers", () => {
    expect(scriptToAsm("03ffff00b26a")).toBe(
      "OP_PUSHBYTES_3 ffff00 OP_CHECKSEQUENCEVERIFY OP_RETURN",
    );
  });

  it("selects a P2WPKH address rather than a Taproot address", () => {
    expect(
      findWalletValues(
        [
          { symbol: "BTC", address: `bc1p${"q".repeat(58)}`, publicKey: KEY },
          {
            symbol: "BTC",
            purpose: "payment",
            address: `bc1q${"q".repeat(38)}`,
            publicKey: KEY,
          },
          { symbol: "STX", address: MAINNET_RECIPIENT, publicKey: KEY },
        ],
        "mainnet",
      ),
    ).toEqual({ recipient: MAINNET_RECIPIENT, reclaimPublicKey: KEY.slice(2) });
  });

  it("rejects a recipient from the wrong network", () => {
    expect(() =>
      computeDepositAddress({
        network: "testnet",
        version: "v1",
        recipient: MAINNET_RECIPIENT,
        maxFee: 80_000,
        lockTime: 950,
        reclaimPublicKey: KEY,
        signersPublicKey: KEY,
      }),
    ).toThrow("Enter a testnet Stacks recipient.");
  });

  it("uses the current testnet sBTC deployer", () => {
    expect(SBTC_DEPLOYERS.testnet).toBe("SN3VMHXEN64ZZF71JQ5VESXDWTR301XTTXGF4J8F1");
  });

  it("constructs Stacks testnet deposits on Bitcoin regtest", () => {
    const result = computeDepositAddress({
      network: "testnet",
      version: "v1",
      recipient: SBTC_DEPLOYERS.testnet,
      maxFee: 80_000,
      lockTime: 950,
      reclaimPublicKey: KEY,
      signersPublicKey: KEY,
    });
    expect(result.address).toMatch(/^bcrt1p/);
  });

  it("constructs a version 2 deposit from registry signer keys", () => {
    const result = computeDepositAddress({
      network: "mainnet",
      version: "v2",
      recipient: BURN_RECIPIENT,
      maxFee: 80_000,
      lockTime: 950,
      reclaimPublicKey: VECTOR_KEY,
      signerPublicKeys: [VECTOR_KEY],
      signaturesRequired: 1,
    });

    expect(result.version).toBe("v2");
    expect(result.depositScript).toBe(
      "82012088a820bc94e3d783ea495b3e32378c650a0d3ebcf1db9289b9457d8fdd49e069e35392882067b65731c55d6561b0530377187f9147d6808dac379332eb8950420d7335abfcac519c",
    );
    expect(result.address).toBe("bc1prnf9r6c0y6emg36ks53yk8943c7esm2mdnsuz0y0eq95p8sk2aasf4waxx");
    expect(scriptToAsm(result.depositScript)).toBe(
      "OP_SIZE OP_PUSHBYTES_1 20 OP_EQUALVERIFY\n" +
        "OP_SHA256 OP_PUSHBYTES_32 bc94e3d783ea495b3e32378c650a0d3ebcf1db9289b9457d8fdd49e069e35392 OP_EQUALVERIFY\n" +
        "OP_PUSHBYTES_32 67b65731c55d6561b0530377187f9147d6808dac379332eb8950420d7335abfc OP_CHECKSIG\n" +
        "OP_1 OP_NUMEQUAL",
    );
    expect(result.signingKeyDescription).toMatch(/^1-of-1: [0-9a-f]{64}$/);
  });

  it("uses the double-SHA256 recipient and max-fee commitment", () => {
    const first = buildV2DepositScript({
      maxFee: 80_000,
      recipient: MAINNET_RECIPIENT,
      signerPublicKeys: [KEY],
      signaturesRequired: 1,
    });
    const second = buildV2DepositScript({
      maxFee: 80_001,
      recipient: MAINNET_RECIPIENT,
      signerPublicKeys: [KEY],
      signaturesRequired: 1,
    });
    expect(first.depositScript).not.toEqual(second.depositScript);
  });

  it("forces version 2 after the registry switches", () => {
    expect(selectDepositVersion("v1", "v1")).toBe("v1");
    expect(selectDepositVersion("v2", "v1")).toBe("v2");
    expect(selectDepositVersion("v1", "v2")).toBe("v2");
  });

  it("parses both registry key encodings with the signer set and threshold", () => {
    const signerSet = listCV([bufferCV(hexToBytes(KEY))]);
    const v1 = parseRegistrySignerData(
      tupleCV({
        "current-aggregate-pubkey": bufferCV(hexToBytes(KEY)),
        "current-signer-set": signerSet,
        "current-signature-threshold": uintCV(1),
      }),
    );
    expect(v1.registryVersion).toBe("v1");
    expect(v1.aggregatePublicKey).toBe(KEY.slice(2));

    const v2 = parseRegistrySignerData(
      tupleCV({
        "current-aggregate-pubkey": bufferCV(hexToBytes(`ff${"2a".repeat(32)}`)),
        "current-signer-set": signerSet,
        "current-signature-threshold": uintCV(1),
      }),
    );
    expect(v2.registryVersion).toBe("v2");
    expect(v2.aggregatePublicKey).toBeUndefined();
  });
});
