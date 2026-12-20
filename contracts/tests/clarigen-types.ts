import type {
  TypedAbiArg,
  TypedAbiFunction,
  TypedAbiMap,
  TypedAbiVariable,
  Response,
} from "@clarigen/core";

export const contracts = {
  sbtcBitcoin: {
    functions: {
      parseInput: {
        name: "parse-input",
        access: "private",
        args: [
          { name: "index_", type: "uint128" },
          {
            name: "state",
            type: {
              response: {
                ok: {
                  tuple: [
                    { name: "cursor", type: "uint128" },
                    {
                      name: "ins",
                      type: {
                        list: {
                          type: {
                            tuple: [
                              {
                                name: "script-sig",
                                type: { buffer: { length: 128 } },
                              },
                              { name: "sequence", type: "uint128" },
                              {
                                name: "txid",
                                type: { buffer: { length: 32 } },
                              },
                              { name: "vout", type: "uint128" },
                            ],
                          },
                          length: 51,
                        },
                      },
                    },
                    { name: "tx", type: { buffer: { length: 32768 } } },
                  ],
                },
                error: "uint128",
              },
            },
          },
        ],
        outputs: {
          type: {
            response: {
              ok: {
                tuple: [
                  { name: "cursor", type: "uint128" },
                  {
                    name: "ins",
                    type: {
                      list: {
                        type: {
                          tuple: [
                            {
                              name: "script-sig",
                              type: { buffer: { length: 128 } },
                            },
                            { name: "sequence", type: "uint128" },
                            { name: "txid", type: { buffer: { length: 32 } } },
                            { name: "vout", type: "uint128" },
                          ],
                        },
                        length: 51,
                      },
                    },
                  },
                  { name: "tx", type: { buffer: { length: 32768 } } },
                ],
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<
        [
          index_: TypedAbiArg<number | bigint, "index_">,
          state: TypedAbiArg<
            Response<
              {
                cursor: number | bigint;
                ins: {
                  scriptSig: Uint8Array;
                  sequence: number | bigint;
                  txid: Uint8Array;
                  vout: number | bigint;
                }[];
                tx: Uint8Array;
              },
              number | bigint
            >,
            "state"
          >,
        ],
        Response<
          {
            cursor: bigint;
            ins: {
              scriptSig: Uint8Array;
              sequence: bigint;
              txid: Uint8Array;
              vout: bigint;
            }[];
            tx: Uint8Array;
          },
          bigint
        >
      >,
      parseOutput: {
        name: "parse-output",
        access: "private",
        args: [
          { name: "index_", type: "uint128" },
          {
            name: "state",
            type: {
              response: {
                ok: {
                  tuple: [
                    { name: "cursor", type: "uint128" },
                    {
                      name: "outs",
                      type: {
                        list: {
                          type: {
                            tuple: [
                              {
                                name: "script",
                                type: { buffer: { length: 128 } },
                              },
                              { name: "value", type: "uint128" },
                            ],
                          },
                          length: 102,
                        },
                      },
                    },
                    { name: "tx", type: { buffer: { length: 32768 } } },
                  ],
                },
                error: "uint128",
              },
            },
          },
        ],
        outputs: {
          type: {
            response: {
              ok: {
                tuple: [
                  { name: "cursor", type: "uint128" },
                  {
                    name: "outs",
                    type: {
                      list: {
                        type: {
                          tuple: [
                            {
                              name: "script",
                              type: { buffer: { length: 128 } },
                            },
                            { name: "value", type: "uint128" },
                          ],
                        },
                        length: 102,
                      },
                    },
                  },
                  { name: "tx", type: { buffer: { length: 32768 } } },
                ],
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<
        [
          index_: TypedAbiArg<number | bigint, "index_">,
          state: TypedAbiArg<
            Response<
              {
                cursor: number | bigint;
                outs: {
                  script: Uint8Array;
                  value: number | bigint;
                }[];
                tx: Uint8Array;
              },
              number | bigint
            >,
            "state"
          >,
        ],
        Response<
          {
            cursor: bigint;
            outs: {
              script: Uint8Array;
              value: bigint;
            }[];
            tx: Uint8Array;
          },
          bigint
        >
      >,
      reverseBuff32Iter: {
        name: "reverse-buff32-iter",
        access: "private",
        args: [
          { name: "byte", type: { buffer: { length: 1 } } },
          { name: "reversed", type: { buffer: { length: 32 } } },
        ],
        outputs: { type: { buffer: { length: 32 } } },
      } as TypedAbiFunction<
        [
          byte: TypedAbiArg<Uint8Array, "byte">,
          reversed: TypedAbiArg<Uint8Array, "reversed">,
        ],
        Uint8Array
      >,
      doubleSha256: {
        name: "double-sha256",
        access: "read_only",
        args: [{ name: "data", type: { buffer: { length: 32768 } } }],
        outputs: { type: { buffer: { length: 32 } } },
      } as TypedAbiFunction<
        [data: TypedAbiArg<Uint8Array, "data">],
        Uint8Array
      >,
      getHeaderHash: {
        name: "get-header-hash",
        access: "read_only",
        args: [{ name: "header", type: { buffer: { length: 80 } } }],
        outputs: { type: { buffer: { length: 32 } } },
      } as TypedAbiFunction<
        [header: TypedAbiArg<Uint8Array, "header">],
        Uint8Array
      >,
      getHeaderMerkleRoot: {
        name: "get-header-merkle-root",
        access: "read_only",
        args: [{ name: "header", type: { buffer: { length: 80 } } }],
        outputs: {
          type: {
            response: { ok: { buffer: { length: 32 } }, error: "uint128" },
          },
        },
      } as TypedAbiFunction<
        [header: TypedAbiArg<Uint8Array, "header">],
        Response<Uint8Array, bigint>
      >,
      parseTx: {
        name: "parse-tx",
        access: "read_only",
        args: [{ name: "tx", type: { buffer: { length: 32768 } } }],
        outputs: {
          type: {
            response: {
              ok: {
                tuple: [
                  {
                    name: "ins",
                    type: {
                      list: {
                        type: {
                          tuple: [
                            {
                              name: "script-sig",
                              type: { buffer: { length: 128 } },
                            },
                            { name: "sequence", type: "uint128" },
                            { name: "txid", type: { buffer: { length: 32 } } },
                            { name: "vout", type: "uint128" },
                          ],
                        },
                        length: 51,
                      },
                    },
                  },
                  { name: "locktime", type: "uint128" },
                  {
                    name: "outs",
                    type: {
                      list: {
                        type: {
                          tuple: [
                            {
                              name: "script",
                              type: { buffer: { length: 128 } },
                            },
                            { name: "value", type: "uint128" },
                          ],
                        },
                        length: 102,
                      },
                    },
                  },
                  { name: "version", type: "uint128" },
                ],
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<
        [tx: TypedAbiArg<Uint8Array, "tx">],
        Response<
          {
            ins: {
              scriptSig: Uint8Array;
              sequence: bigint;
              txid: Uint8Array;
              vout: bigint;
            }[];
            locktime: bigint;
            outs: {
              script: Uint8Array;
              value: bigint;
            }[];
            version: bigint;
          },
          bigint
        >
      >,
      readHash: {
        name: "read-hash",
        access: "read_only",
        args: [
          { name: "tx", type: { buffer: { length: 32768 } } },
          { name: "cursor", type: "uint128" },
        ],
        outputs: {
          type: {
            response: {
              ok: {
                tuple: [
                  { name: "cursor", type: "uint128" },
                  { name: "value", type: { buffer: { length: 32 } } },
                ],
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<
        [
          tx: TypedAbiArg<Uint8Array, "tx">,
          cursor: TypedAbiArg<number | bigint, "cursor">,
        ],
        Response<
          {
            cursor: bigint;
            value: Uint8Array;
          },
          bigint
        >
      >,
      readScript: {
        name: "read-script",
        access: "read_only",
        args: [
          { name: "tx", type: { buffer: { length: 32768 } } },
          { name: "cursor", type: "uint128" },
        ],
        outputs: {
          type: {
            response: {
              ok: {
                tuple: [
                  { name: "cursor", type: "uint128" },
                  { name: "value", type: { buffer: { length: 128 } } },
                ],
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<
        [
          tx: TypedAbiArg<Uint8Array, "tx">,
          cursor: TypedAbiArg<number | bigint, "cursor">,
        ],
        Response<
          {
            cursor: bigint;
            value: Uint8Array;
          },
          bigint
        >
      >,
      readUintLe: {
        name: "read-uint-le",
        access: "read_only",
        args: [
          { name: "tx", type: { buffer: { length: 32768 } } },
          { name: "cursor", type: "uint128" },
          { name: "size", type: "uint128" },
        ],
        outputs: {
          type: {
            response: {
              ok: {
                tuple: [
                  { name: "cursor", type: "uint128" },
                  { name: "value", type: "uint128" },
                ],
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<
        [
          tx: TypedAbiArg<Uint8Array, "tx">,
          cursor: TypedAbiArg<number | bigint, "cursor">,
          size: TypedAbiArg<number | bigint, "size">,
        ],
        Response<
          {
            cursor: bigint;
            value: bigint;
          },
          bigint
        >
      >,
      readVarint: {
        name: "read-varint",
        access: "read_only",
        args: [
          { name: "tx", type: { buffer: { length: 32768 } } },
          { name: "cursor", type: "uint128" },
        ],
        outputs: {
          type: {
            response: {
              ok: {
                tuple: [
                  { name: "cursor", type: "uint128" },
                  { name: "value", type: "uint128" },
                ],
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<
        [
          tx: TypedAbiArg<Uint8Array, "tx">,
          cursor: TypedAbiArg<number | bigint, "cursor">,
        ],
        Response<
          {
            cursor: bigint;
            value: bigint;
          },
          bigint
        >
      >,
      reverseBuff32: {
        name: "reverse-buff32",
        access: "read_only",
        args: [{ name: "input", type: { buffer: { length: 32 } } }],
        outputs: { type: { buffer: { length: 32 } } },
      } as TypedAbiFunction<
        [input: TypedAbiArg<Uint8Array, "input">],
        Uint8Array
      >,
      verifyHeader: {
        name: "verify-header",
        access: "read_only",
        args: [
          { name: "header", type: { buffer: { length: 80 } } },
          { name: "height", type: "uint128" },
        ],
        outputs: {
          type: {
            response: { ok: { buffer: { length: 32 } }, error: "uint128" },
          },
        },
      } as TypedAbiFunction<
        [
          header: TypedAbiArg<Uint8Array, "header">,
          height: TypedAbiArg<number | bigint, "height">,
        ],
        Response<Uint8Array, bigint>
      >,
      verifyTxInclusion: {
        name: "verify-tx-inclusion",
        access: "read_only",
        args: [
          { name: "merkle-root", type: { buffer: { length: 32 } } },
          { name: "tx", type: { buffer: { length: 32768 } } },
          {
            name: "proof",
            type: {
              tuple: [
                {
                  name: "hashes",
                  type: {
                    list: { type: { buffer: { length: 32 } }, length: 24 },
                  },
                },
                { name: "tx-count", type: "uint128" },
                { name: "tx-index", type: "uint128" },
              ],
            },
          },
        ],
        outputs: {
          type: {
            response: { ok: { buffer: { length: 32 } }, error: "uint128" },
          },
        },
      } as TypedAbiFunction<
        [
          merkleRoot: TypedAbiArg<Uint8Array, "merkleRoot">,
          tx: TypedAbiArg<Uint8Array, "tx">,
          proof: TypedAbiArg<
            {
              hashes: Uint8Array[];
              txCount: number | bigint;
              txIndex: number | bigint;
            },
            "proof"
          >,
        ],
        Response<Uint8Array, bigint>
      >,
    },
    maps: {},
    variables: {
      ERR_HEADER_LENGTH: {
        name: "ERR_HEADER_LENGTH",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_HEADER_MISMATCH: {
        name: "ERR_HEADER_MISMATCH",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_MERKLE_PROOF: {
        name: "ERR_MERKLE_PROOF",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_OUT_OF_BOUNDS: {
        name: "ERR_OUT_OF_BOUNDS",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_SCRIPT_TOO_LONG: {
        name: "ERR_SCRIPT_TOO_LONG",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_TOO_MANY_INPUTS: {
        name: "ERR_TOO_MANY_INPUTS",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_TOO_MANY_OUTPUTS: {
        name: "ERR_TOO_MANY_OUTPUTS",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_TRAILING_BYTES: {
        name: "ERR_TRAILING_BYTES",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_TX_LENGTH: {
        name: "ERR_TX_LENGTH",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_VARINT_NOT_CANONICAL: {
        name: "ERR_VARINT_NOT_CANONICAL",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_WITNESS_TX: {
        name: "ERR_WITNESS_TX",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      INPUT_INDEXES: {
        name: "INPUT_INDEXES",
        type: {
          list: {
            type: "uint128",
            length: 51,
          },
        },
        access: "constant",
      } as TypedAbiVariable<bigint[]>,
      MAX_SCRIPT_LENGTH: {
        name: "MAX_SCRIPT_LENGTH",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      OUTPUT_INDEXES: {
        name: "OUTPUT_INDEXES",
        type: {
          list: {
            type: "uint128",
            length: 102,
          },
        },
        access: "constant",
      } as TypedAbiVariable<bigint[]>,
    },
    constants: {
      ERR_HEADER_LENGTH: {
        isOk: false,
        value: 608n,
      },
      ERR_HEADER_MISMATCH: {
        isOk: false,
        value: 609n,
      },
      ERR_MERKLE_PROOF: {
        isOk: false,
        value: 610n,
      },
      ERR_OUT_OF_BOUNDS: {
        isOk: false,
        value: 600n,
      },
      ERR_SCRIPT_TOO_LONG: {
        isOk: false,
        value: 605n,
      },
      ERR_TOO_MANY_INPUTS: {
        isOk: false,
        value: 603n,
      },
      ERR_TOO_MANY_OUTPUTS: {
        isOk: false,
        value: 604n,
      },
      ERR_TRAILING_BYTES: {
        isOk: false,
        value: 606n,
      },
      ERR_TX_LENGTH: {
        isOk: false,
        value: 607n,
      },
      ERR_VARINT_NOT_CANONICAL: {
        isOk: false,
        value: 601n,
      },
      ERR_WITNESS_TX: {
        isOk: false,
        value: 602n,
      },
      INPUT_INDEXES: [
        0n,
        1n,
        2n,
        3n,
        4n,
        5n,
        6n,
        7n,
        8n,
        9n,
        10n,
        11n,
        12n,
        13n,
        14n,
        15n,
        16n,
        17n,
        18n,
        19n,
        20n,
        21n,
        22n,
        23n,
        24n,
        25n,
        26n,
        27n,
        28n,
        29n,
        30n,
        31n,
        32n,
        33n,
        34n,
        35n,
        36n,
        37n,
        38n,
        39n,
        40n,
        41n,
        42n,
        43n,
        44n,
        45n,
        46n,
        47n,
        48n,
        49n,
        50n,
      ],
      MAX_SCRIPT_LENGTH: 128n,
      OUTPUT_INDEXES: [
        0n,
        1n,
        2n,
        3n,
        4n,
        5n,
        6n,
        7n,
        8n,
        9n,
        10n,
        11n,
        12n,
        13n,
        14n,
        15n,
        16n,
        17n,
        18n,
        19n,
        20n,
        21n,
        22n,
        23n,
        24n,
        25n,
        26n,
        27n,
        28n,
        29n,
        30n,
        31n,
        32n,
        33n,
        34n,
        35n,
        36n,
        37n,
        38n,
        39n,
        40n,
        41n,
        42n,
        43n,
        44n,
        45n,
        46n,
        47n,
        48n,
        49n,
        50n,
        51n,
        52n,
        53n,
        54n,
        55n,
        56n,
        57n,
        58n,
        59n,
        60n,
        61n,
        62n,
        63n,
        64n,
        65n,
        66n,
        67n,
        68n,
        69n,
        70n,
        71n,
        72n,
        73n,
        74n,
        75n,
        76n,
        77n,
        78n,
        79n,
        80n,
        81n,
        82n,
        83n,
        84n,
        85n,
        86n,
        87n,
        88n,
        89n,
        90n,
        91n,
        92n,
        93n,
        94n,
        95n,
        96n,
        97n,
        98n,
        99n,
        100n,
        101n,
      ],
    },
    non_fungible_tokens: [],
    fungible_tokens: [],
    epoch: "Epoch40",
    clarity_version: "Clarity6",
    contractName: "sbtc-bitcoin",
  },
  sbtcBootstrapSigners: {
    functions: {
      signerKeyLengthCheck: {
        name: "signer-key-length-check",
        access: "private",
        args: [
          { name: "current-key", type: { buffer: { length: 33 } } },
          {
            name: "helper-response",
            type: { response: { ok: "uint128", error: "uint128" } },
          },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          currentKey: TypedAbiArg<Uint8Array, "currentKey">,
          helperResponse: TypedAbiArg<
            Response<number | bigint, number | bigint>,
            "helperResponse"
          >,
        ],
        Response<bigint, bigint>
      >,
      rotateKeysWrapper: {
        name: "rotate-keys-wrapper",
        access: "public",
        args: [
          {
            name: "new-keys",
            type: { list: { type: { buffer: { length: 33 } }, length: 128 } },
          },
          { name: "new-aggregate-pubkey", type: { buffer: { length: 33 } } },
          { name: "new-signature-threshold", type: "uint128" },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          newKeys: TypedAbiArg<Uint8Array[], "newKeys">,
          newAggregatePubkey: TypedAbiArg<Uint8Array, "newAggregatePubkey">,
          newSignatureThreshold: TypedAbiArg<
            number | bigint,
            "newSignatureThreshold"
          >,
        ],
        Response<boolean, bigint>
      >,
      updateProtocolContractWrapper: {
        name: "update-protocol-contract-wrapper",
        access: "public",
        args: [
          { name: "contract-type", type: { buffer: { length: 1 } } },
          { name: "contract-address", type: "principal" },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          contractType: TypedAbiArg<Uint8Array, "contractType">,
          contractAddress: TypedAbiArg<string, "contractAddress">,
        ],
        Response<boolean, bigint>
      >,
      bytesLen: {
        name: "bytes-len",
        access: "read_only",
        args: [{ name: "bytes", type: { buffer: { length: 33 } } }],
        outputs: { type: { buffer: { length: 1 } } },
      } as TypedAbiFunction<
        [bytes: TypedAbiArg<Uint8Array, "bytes">],
        Uint8Array
      >,
      concatPubkeysFold: {
        name: "concat-pubkeys-fold",
        access: "read_only",
        args: [
          { name: "pubkey", type: { buffer: { length: 33 } } },
          { name: "iterator", type: { buffer: { length: 4352 } } },
        ],
        outputs: { type: { buffer: { length: 4352 } } },
      } as TypedAbiFunction<
        [
          pubkey: TypedAbiArg<Uint8Array, "pubkey">,
          iterator: TypedAbiArg<Uint8Array, "iterator">,
        ],
        Uint8Array
      >,
      pubkeysToBytes: {
        name: "pubkeys-to-bytes",
        access: "read_only",
        args: [
          {
            name: "pubkeys",
            type: { list: { type: { buffer: { length: 33 } }, length: 128 } },
          },
        ],
        outputs: { type: { buffer: { length: 4352 } } },
      } as TypedAbiFunction<
        [pubkeys: TypedAbiArg<Uint8Array[], "pubkeys">],
        Uint8Array
      >,
      pubkeysToHash: {
        name: "pubkeys-to-hash",
        access: "read_only",
        args: [
          {
            name: "pubkeys",
            type: { list: { type: { buffer: { length: 33 } }, length: 128 } },
          },
          { name: "m", type: "uint128" },
        ],
        outputs: { type: { buffer: { length: 20 } } },
      } as TypedAbiFunction<
        [
          pubkeys: TypedAbiArg<Uint8Array[], "pubkeys">,
          m: TypedAbiArg<number | bigint, "m">,
        ],
        Uint8Array
      >,
      pubkeysToPrincipal: {
        name: "pubkeys-to-principal",
        access: "read_only",
        args: [
          {
            name: "pubkeys",
            type: { list: { type: { buffer: { length: 33 } }, length: 128 } },
          },
          { name: "m", type: "uint128" },
        ],
        outputs: { type: "principal" },
      } as TypedAbiFunction<
        [
          pubkeys: TypedAbiArg<Uint8Array[], "pubkeys">,
          m: TypedAbiArg<number | bigint, "m">,
        ],
        string
      >,
      pubkeysToSpendScript: {
        name: "pubkeys-to-spend-script",
        access: "read_only",
        args: [
          {
            name: "pubkeys",
            type: { list: { type: { buffer: { length: 33 } }, length: 128 } },
          },
          { name: "m", type: "uint128" },
        ],
        outputs: { type: { buffer: { length: 4355 } } },
      } as TypedAbiFunction<
        [
          pubkeys: TypedAbiArg<Uint8Array[], "pubkeys">,
          m: TypedAbiArg<number | bigint, "m">,
        ],
        Uint8Array
      >,
      uintToByte: {
        name: "uint-to-byte",
        access: "read_only",
        args: [{ name: "n", type: "uint128" }],
        outputs: { type: { buffer: { length: 1 } } },
      } as TypedAbiFunction<[n: TypedAbiArg<number | bigint, "n">], Uint8Array>,
    },
    maps: {},
    variables: {
      BUFF_TO_BYTE: {
        name: "BUFF_TO_BYTE",
        type: {
          list: {
            type: {
              buffer: {
                length: 1,
              },
            },
            length: 256,
          },
        },
        access: "constant",
      } as TypedAbiVariable<Uint8Array[]>,
      ERR_INVALID_CALLER: {
        name: "ERR_INVALID_CALLER",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_KEY_SIZE: {
        name: "ERR_KEY_SIZE",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_KEY_SIZE_PREFIX: {
        name: "ERR_KEY_SIZE_PREFIX",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      ERR_SIGNATURE_THRESHOLD: {
        name: "ERR_SIGNATURE_THRESHOLD",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      keySize: {
        name: "key-size",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
    },
    constants: {
      BUFF_TO_BYTE: [
        Uint8Array.from([0]),
        Uint8Array.from([1]),
        Uint8Array.from([2]),
        Uint8Array.from([3]),
        Uint8Array.from([4]),
        Uint8Array.from([5]),
        Uint8Array.from([6]),
        Uint8Array.from([7]),
        Uint8Array.from([8]),
        Uint8Array.from([9]),
        Uint8Array.from([10]),
        Uint8Array.from([11]),
        Uint8Array.from([12]),
        Uint8Array.from([13]),
        Uint8Array.from([14]),
        Uint8Array.from([15]),
        Uint8Array.from([16]),
        Uint8Array.from([17]),
        Uint8Array.from([18]),
        Uint8Array.from([19]),
        Uint8Array.from([20]),
        Uint8Array.from([21]),
        Uint8Array.from([22]),
        Uint8Array.from([23]),
        Uint8Array.from([24]),
        Uint8Array.from([25]),
        Uint8Array.from([26]),
        Uint8Array.from([27]),
        Uint8Array.from([28]),
        Uint8Array.from([29]),
        Uint8Array.from([30]),
        Uint8Array.from([31]),
        Uint8Array.from([32]),
        Uint8Array.from([33]),
        Uint8Array.from([34]),
        Uint8Array.from([35]),
        Uint8Array.from([36]),
        Uint8Array.from([37]),
        Uint8Array.from([38]),
        Uint8Array.from([39]),
        Uint8Array.from([40]),
        Uint8Array.from([41]),
        Uint8Array.from([42]),
        Uint8Array.from([43]),
        Uint8Array.from([44]),
        Uint8Array.from([45]),
        Uint8Array.from([46]),
        Uint8Array.from([47]),
        Uint8Array.from([48]),
        Uint8Array.from([49]),
        Uint8Array.from([50]),
        Uint8Array.from([51]),
        Uint8Array.from([52]),
        Uint8Array.from([53]),
        Uint8Array.from([54]),
        Uint8Array.from([55]),
        Uint8Array.from([56]),
        Uint8Array.from([57]),
        Uint8Array.from([58]),
        Uint8Array.from([59]),
        Uint8Array.from([60]),
        Uint8Array.from([61]),
        Uint8Array.from([62]),
        Uint8Array.from([63]),
        Uint8Array.from([64]),
        Uint8Array.from([65]),
        Uint8Array.from([66]),
        Uint8Array.from([67]),
        Uint8Array.from([68]),
        Uint8Array.from([69]),
        Uint8Array.from([70]),
        Uint8Array.from([71]),
        Uint8Array.from([72]),
        Uint8Array.from([73]),
        Uint8Array.from([74]),
        Uint8Array.from([75]),
        Uint8Array.from([76]),
        Uint8Array.from([77]),
        Uint8Array.from([78]),
        Uint8Array.from([79]),
        Uint8Array.from([80]),
        Uint8Array.from([81]),
        Uint8Array.from([82]),
        Uint8Array.from([83]),
        Uint8Array.from([84]),
        Uint8Array.from([85]),
        Uint8Array.from([86]),
        Uint8Array.from([87]),
        Uint8Array.from([88]),
        Uint8Array.from([89]),
        Uint8Array.from([90]),
        Uint8Array.from([91]),
        Uint8Array.from([92]),
        Uint8Array.from([93]),
        Uint8Array.from([94]),
        Uint8Array.from([95]),
        Uint8Array.from([96]),
        Uint8Array.from([97]),
        Uint8Array.from([98]),
        Uint8Array.from([99]),
        Uint8Array.from([100]),
        Uint8Array.from([101]),
        Uint8Array.from([102]),
        Uint8Array.from([103]),
        Uint8Array.from([104]),
        Uint8Array.from([105]),
        Uint8Array.from([106]),
        Uint8Array.from([107]),
        Uint8Array.from([108]),
        Uint8Array.from([109]),
        Uint8Array.from([110]),
        Uint8Array.from([111]),
        Uint8Array.from([112]),
        Uint8Array.from([113]),
        Uint8Array.from([114]),
        Uint8Array.from([115]),
        Uint8Array.from([116]),
        Uint8Array.from([117]),
        Uint8Array.from([118]),
        Uint8Array.from([119]),
        Uint8Array.from([120]),
        Uint8Array.from([121]),
        Uint8Array.from([122]),
        Uint8Array.from([123]),
        Uint8Array.from([124]),
        Uint8Array.from([125]),
        Uint8Array.from([126]),
        Uint8Array.from([127]),
        Uint8Array.from([128]),
        Uint8Array.from([129]),
        Uint8Array.from([130]),
        Uint8Array.from([131]),
        Uint8Array.from([132]),
        Uint8Array.from([133]),
        Uint8Array.from([134]),
        Uint8Array.from([135]),
        Uint8Array.from([136]),
        Uint8Array.from([137]),
        Uint8Array.from([138]),
        Uint8Array.from([139]),
        Uint8Array.from([140]),
        Uint8Array.from([141]),
        Uint8Array.from([142]),
        Uint8Array.from([143]),
        Uint8Array.from([144]),
        Uint8Array.from([145]),
        Uint8Array.from([146]),
        Uint8Array.from([147]),
        Uint8Array.from([148]),
        Uint8Array.from([149]),
        Uint8Array.from([150]),
        Uint8Array.from([151]),
        Uint8Array.from([152]),
        Uint8Array.from([153]),
        Uint8Array.from([154]),
        Uint8Array.from([155]),
        Uint8Array.from([156]),
        Uint8Array.from([157]),
        Uint8Array.from([158]),
        Uint8Array.from([159]),
        Uint8Array.from([160]),
        Uint8Array.from([161]),
        Uint8Array.from([162]),
        Uint8Array.from([163]),
        Uint8Array.from([164]),
        Uint8Array.from([165]),
        Uint8Array.from([166]),
        Uint8Array.from([167]),
        Uint8Array.from([168]),
        Uint8Array.from([169]),
        Uint8Array.from([170]),
        Uint8Array.from([171]),
        Uint8Array.from([172]),
        Uint8Array.from([173]),
        Uint8Array.from([174]),
        Uint8Array.from([175]),
        Uint8Array.from([176]),
        Uint8Array.from([177]),
        Uint8Array.from([178]),
        Uint8Array.from([179]),
        Uint8Array.from([180]),
        Uint8Array.from([181]),
        Uint8Array.from([182]),
        Uint8Array.from([183]),
        Uint8Array.from([184]),
        Uint8Array.from([185]),
        Uint8Array.from([186]),
        Uint8Array.from([187]),
        Uint8Array.from([188]),
        Uint8Array.from([189]),
        Uint8Array.from([190]),
        Uint8Array.from([191]),
        Uint8Array.from([192]),
        Uint8Array.from([193]),
        Uint8Array.from([194]),
        Uint8Array.from([195]),
        Uint8Array.from([196]),
        Uint8Array.from([197]),
        Uint8Array.from([198]),
        Uint8Array.from([199]),
        Uint8Array.from([200]),
        Uint8Array.from([201]),
        Uint8Array.from([202]),
        Uint8Array.from([203]),
        Uint8Array.from([204]),
        Uint8Array.from([205]),
        Uint8Array.from([206]),
        Uint8Array.from([207]),
        Uint8Array.from([208]),
        Uint8Array.from([209]),
        Uint8Array.from([210]),
        Uint8Array.from([211]),
        Uint8Array.from([212]),
        Uint8Array.from([213]),
        Uint8Array.from([214]),
        Uint8Array.from([215]),
        Uint8Array.from([216]),
        Uint8Array.from([217]),
        Uint8Array.from([218]),
        Uint8Array.from([219]),
        Uint8Array.from([220]),
        Uint8Array.from([221]),
        Uint8Array.from([222]),
        Uint8Array.from([223]),
        Uint8Array.from([224]),
        Uint8Array.from([225]),
        Uint8Array.from([226]),
        Uint8Array.from([227]),
        Uint8Array.from([228]),
        Uint8Array.from([229]),
        Uint8Array.from([230]),
        Uint8Array.from([231]),
        Uint8Array.from([232]),
        Uint8Array.from([233]),
        Uint8Array.from([234]),
        Uint8Array.from([235]),
        Uint8Array.from([236]),
        Uint8Array.from([237]),
        Uint8Array.from([238]),
        Uint8Array.from([239]),
        Uint8Array.from([240]),
        Uint8Array.from([241]),
        Uint8Array.from([242]),
        Uint8Array.from([243]),
        Uint8Array.from([244]),
        Uint8Array.from([245]),
        Uint8Array.from([246]),
        Uint8Array.from([247]),
        Uint8Array.from([248]),
        Uint8Array.from([249]),
        Uint8Array.from([250]),
        Uint8Array.from([251]),
        Uint8Array.from([252]),
        Uint8Array.from([253]),
        Uint8Array.from([254]),
        Uint8Array.from([255]),
      ],
      ERR_INVALID_CALLER: {
        isOk: false,
        value: 201n,
      },
      ERR_KEY_SIZE: {
        isOk: false,
        value: 200n,
      },
      ERR_KEY_SIZE_PREFIX: 200n,
      ERR_SIGNATURE_THRESHOLD: {
        isOk: false,
        value: 202n,
      },
      keySize: 33n,
    },
    non_fungible_tokens: [],
    fungible_tokens: [],
    epoch: "Epoch30",
    clarity_version: "Clarity3",
    contractName: "sbtc-bootstrap-signers",
  },
  sbtcDeposit: {
    functions: {
      completeIndividualDepositsHelper: {
        name: "complete-individual-deposits-helper",
        access: "private",
        args: [
          {
            name: "deposit",
            type: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "burn-hash", type: { buffer: { length: 32 } } },
                { name: "burn-height", type: "uint128" },
                { name: "recipient", type: "principal" },
                { name: "sweep-txid", type: { buffer: { length: 32 } } },
                { name: "txid", type: { buffer: { length: 32 } } },
                { name: "vout-index", type: "uint128" },
              ],
            },
          },
          {
            name: "helper-response",
            type: { response: { ok: "uint128", error: "uint128" } },
          },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          deposit: TypedAbiArg<
            {
              amount: number | bigint;
              burnHash: Uint8Array;
              burnHeight: number | bigint;
              recipient: string;
              sweepTxid: Uint8Array;
              txid: Uint8Array;
              voutIndex: number | bigint;
            },
            "deposit"
          >,
          helperResponse: TypedAbiArg<
            Response<number | bigint, number | bigint>,
            "helperResponse"
          >,
        ],
        Response<bigint, bigint>
      >,
      completeDepositWrapper: {
        name: "complete-deposit-wrapper",
        access: "public",
        args: [
          { name: "txid", type: { buffer: { length: 32 } } },
          { name: "vout-index", type: "uint128" },
          { name: "amount", type: "uint128" },
          { name: "recipient", type: "principal" },
          { name: "burn-hash", type: { buffer: { length: 32 } } },
          { name: "burn-height", type: "uint128" },
          { name: "sweep-txid", type: { buffer: { length: 32 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          txid: TypedAbiArg<Uint8Array, "txid">,
          voutIndex: TypedAbiArg<number | bigint, "voutIndex">,
          amount: TypedAbiArg<number | bigint, "amount">,
          recipient: TypedAbiArg<string, "recipient">,
          burnHash: TypedAbiArg<Uint8Array, "burnHash">,
          burnHeight: TypedAbiArg<number | bigint, "burnHeight">,
          sweepTxid: TypedAbiArg<Uint8Array, "sweepTxid">,
        ],
        Response<boolean, bigint>
      >,
      completeDepositsWrapper: {
        name: "complete-deposits-wrapper",
        access: "public",
        args: [
          {
            name: "deposits",
            type: {
              list: {
                type: {
                  tuple: [
                    { name: "amount", type: "uint128" },
                    { name: "burn-hash", type: { buffer: { length: 32 } } },
                    { name: "burn-height", type: "uint128" },
                    { name: "recipient", type: "principal" },
                    { name: "sweep-txid", type: { buffer: { length: 32 } } },
                    { name: "txid", type: { buffer: { length: 32 } } },
                    { name: "vout-index", type: "uint128" },
                  ],
                },
                length: 500,
              },
            },
          },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          deposits: TypedAbiArg<
            {
              amount: number | bigint;
              burnHash: Uint8Array;
              burnHeight: number | bigint;
              recipient: string;
              sweepTxid: Uint8Array;
              txid: Uint8Array;
              voutIndex: number | bigint;
            }[],
            "deposits"
          >,
        ],
        Response<bigint, bigint>
      >,
      getBurnHeader: {
        name: "get-burn-header",
        access: "read_only",
        args: [{ name: "height", type: "uint128" }],
        outputs: { type: { optional: { buffer: { length: 32 } } } },
      } as TypedAbiFunction<
        [height: TypedAbiArg<number | bigint, "height">],
        Uint8Array | null
      >,
    },
    maps: {},
    variables: {
      ERR_DEPOSIT: {
        name: "ERR_DEPOSIT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_DEPOSIT_INDEX_PREFIX: {
        name: "ERR_DEPOSIT_INDEX_PREFIX",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      ERR_DEPOSIT_REPLAY: {
        name: "ERR_DEPOSIT_REPLAY",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_BURN_HASH: {
        name: "ERR_INVALID_BURN_HASH",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_CALLER: {
        name: "ERR_INVALID_CALLER",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_LOWER_THAN_DUST: {
        name: "ERR_LOWER_THAN_DUST",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_TXID_LEN: {
        name: "ERR_TXID_LEN",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      depositRole: {
        name: "deposit-role",
        type: {
          buffer: {
            length: 1,
          },
        },
        access: "constant",
      } as TypedAbiVariable<Uint8Array>,
      dustLimit: {
        name: "dust-limit",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      txidLength: {
        name: "txid-length",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
    },
    constants: {
      ERR_DEPOSIT: {
        isOk: false,
        value: 303n,
      },
      ERR_DEPOSIT_INDEX_PREFIX: 303n,
      ERR_DEPOSIT_REPLAY: {
        isOk: false,
        value: 301n,
      },
      ERR_INVALID_BURN_HASH: {
        isOk: false,
        value: 305n,
      },
      ERR_INVALID_CALLER: {
        isOk: false,
        value: 304n,
      },
      ERR_LOWER_THAN_DUST: {
        isOk: false,
        value: 302n,
      },
      ERR_TXID_LEN: {
        isOk: false,
        value: 300n,
      },
      depositRole: Uint8Array.from([1]),
      dustLimit: 546n,
      txidLength: 32n,
    },
    non_fungible_tokens: [],
    fungible_tokens: [],
    epoch: "Epoch30",
    clarity_version: "Clarity3",
    contractName: "sbtc-deposit",
  },
  sbtcDepositUpdateTest: {
    functions: {
      completeIndividualDepositsHelper: {
        name: "complete-individual-deposits-helper",
        access: "private",
        args: [
          {
            name: "deposit",
            type: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "burn-hash", type: { buffer: { length: 32 } } },
                { name: "burn-height", type: "uint128" },
                { name: "recipient", type: "principal" },
                { name: "sweep-txid", type: { buffer: { length: 32 } } },
                { name: "txid", type: { buffer: { length: 32 } } },
                { name: "vout-index", type: "uint128" },
              ],
            },
          },
          {
            name: "helper-response",
            type: { response: { ok: "uint128", error: "uint128" } },
          },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          deposit: TypedAbiArg<
            {
              amount: number | bigint;
              burnHash: Uint8Array;
              burnHeight: number | bigint;
              recipient: string;
              sweepTxid: Uint8Array;
              txid: Uint8Array;
              voutIndex: number | bigint;
            },
            "deposit"
          >,
          helperResponse: TypedAbiArg<
            Response<number | bigint, number | bigint>,
            "helperResponse"
          >,
        ],
        Response<bigint, bigint>
      >,
      completeDepositWrapper: {
        name: "complete-deposit-wrapper",
        access: "public",
        args: [
          { name: "txid", type: { buffer: { length: 32 } } },
          { name: "vout-index", type: "uint128" },
          { name: "amount", type: "uint128" },
          { name: "recipient", type: "principal" },
          { name: "burn-hash", type: { buffer: { length: 32 } } },
          { name: "burn-height", type: "uint128" },
          { name: "sweep-txid", type: { buffer: { length: 32 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          txid: TypedAbiArg<Uint8Array, "txid">,
          voutIndex: TypedAbiArg<number | bigint, "voutIndex">,
          amount: TypedAbiArg<number | bigint, "amount">,
          recipient: TypedAbiArg<string, "recipient">,
          burnHash: TypedAbiArg<Uint8Array, "burnHash">,
          burnHeight: TypedAbiArg<number | bigint, "burnHeight">,
          sweepTxid: TypedAbiArg<Uint8Array, "sweepTxid">,
        ],
        Response<boolean, bigint>
      >,
      completeDepositsWrapper: {
        name: "complete-deposits-wrapper",
        access: "public",
        args: [
          {
            name: "deposits",
            type: {
              list: {
                type: {
                  tuple: [
                    { name: "amount", type: "uint128" },
                    { name: "burn-hash", type: { buffer: { length: 32 } } },
                    { name: "burn-height", type: "uint128" },
                    { name: "recipient", type: "principal" },
                    { name: "sweep-txid", type: { buffer: { length: 32 } } },
                    { name: "txid", type: { buffer: { length: 32 } } },
                    { name: "vout-index", type: "uint128" },
                  ],
                },
                length: 500,
              },
            },
          },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          deposits: TypedAbiArg<
            {
              amount: number | bigint;
              burnHash: Uint8Array;
              burnHeight: number | bigint;
              recipient: string;
              sweepTxid: Uint8Array;
              txid: Uint8Array;
              voutIndex: number | bigint;
            }[],
            "deposits"
          >,
        ],
        Response<bigint, bigint>
      >,
      getBurnHeader: {
        name: "get-burn-header",
        access: "read_only",
        args: [{ name: "height", type: "uint128" }],
        outputs: { type: { optional: { buffer: { length: 32 } } } },
      } as TypedAbiFunction<
        [height: TypedAbiArg<number | bigint, "height">],
        Uint8Array | null
      >,
    },
    maps: {},
    variables: {
      ERR_DEPOSIT: {
        name: "ERR_DEPOSIT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_DEPOSIT_INDEX_PREFIX: {
        name: "ERR_DEPOSIT_INDEX_PREFIX",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      ERR_DEPOSIT_REPLAY: {
        name: "ERR_DEPOSIT_REPLAY",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_BURN_HASH: {
        name: "ERR_INVALID_BURN_HASH",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_CALLER: {
        name: "ERR_INVALID_CALLER",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_LOWER_THAN_DUST: {
        name: "ERR_LOWER_THAN_DUST",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_TXID_LEN: {
        name: "ERR_TXID_LEN",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      depositRole: {
        name: "deposit-role",
        type: {
          buffer: {
            length: 1,
          },
        },
        access: "constant",
      } as TypedAbiVariable<Uint8Array>,
      dustLimit: {
        name: "dust-limit",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      txidLength: {
        name: "txid-length",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
    },
    constants: {
      ERR_DEPOSIT: {
        isOk: false,
        value: 303n,
      },
      ERR_DEPOSIT_INDEX_PREFIX: 303n,
      ERR_DEPOSIT_REPLAY: {
        isOk: false,
        value: 301n,
      },
      ERR_INVALID_BURN_HASH: {
        isOk: false,
        value: 305n,
      },
      ERR_INVALID_CALLER: {
        isOk: false,
        value: 304n,
      },
      ERR_LOWER_THAN_DUST: {
        isOk: false,
        value: 302n,
      },
      ERR_TXID_LEN: {
        isOk: false,
        value: 300n,
      },
      depositRole: Uint8Array.from([1]),
      dustLimit: 546n,
      txidLength: 32n,
    },
    non_fungible_tokens: [],
    fungible_tokens: [],
    epoch: "Epoch30",
    clarity_version: "Clarity3",
    contractName: "sbtc-deposit-update-test",
  },
  sbtcRegistry: {
    functions: {
      incrementLastWithdrawalRequestId: {
        name: "increment-last-withdrawal-request-id",
        access: "private",
        args: [],
        outputs: { type: "uint128" },
      } as TypedAbiFunction<[], bigint>,
      completeDeposit: {
        name: "complete-deposit",
        access: "public",
        args: [
          { name: "txid", type: { buffer: { length: 32 } } },
          { name: "vout-index", type: "uint128" },
          { name: "amount", type: "uint128" },
          { name: "recipient", type: "principal" },
          { name: "burn-hash", type: { buffer: { length: 32 } } },
          { name: "burn-height", type: "uint128" },
          { name: "sweep-txid", type: { buffer: { length: 32 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          txid: TypedAbiArg<Uint8Array, "txid">,
          voutIndex: TypedAbiArg<number | bigint, "voutIndex">,
          amount: TypedAbiArg<number | bigint, "amount">,
          recipient: TypedAbiArg<string, "recipient">,
          burnHash: TypedAbiArg<Uint8Array, "burnHash">,
          burnHeight: TypedAbiArg<number | bigint, "burnHeight">,
          sweepTxid: TypedAbiArg<Uint8Array, "sweepTxid">,
        ],
        Response<boolean, bigint>
      >,
      completeWithdrawalAccept: {
        name: "complete-withdrawal-accept",
        access: "public",
        args: [
          { name: "request-id", type: "uint128" },
          { name: "bitcoin-txid", type: { buffer: { length: 32 } } },
          { name: "output-index", type: "uint128" },
          { name: "signer-bitmap", type: "uint128" },
          { name: "fee", type: "uint128" },
          { name: "burn-hash", type: { buffer: { length: 32 } } },
          { name: "burn-height", type: "uint128" },
          { name: "sweep-txid", type: { buffer: { length: 32 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          requestId: TypedAbiArg<number | bigint, "requestId">,
          bitcoinTxid: TypedAbiArg<Uint8Array, "bitcoinTxid">,
          outputIndex: TypedAbiArg<number | bigint, "outputIndex">,
          signerBitmap: TypedAbiArg<number | bigint, "signerBitmap">,
          fee: TypedAbiArg<number | bigint, "fee">,
          burnHash: TypedAbiArg<Uint8Array, "burnHash">,
          burnHeight: TypedAbiArg<number | bigint, "burnHeight">,
          sweepTxid: TypedAbiArg<Uint8Array, "sweepTxid">,
        ],
        Response<boolean, bigint>
      >,
      completeWithdrawalReject: {
        name: "complete-withdrawal-reject",
        access: "public",
        args: [
          { name: "request-id", type: "uint128" },
          { name: "signer-bitmap", type: "uint128" },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          requestId: TypedAbiArg<number | bigint, "requestId">,
          signerBitmap: TypedAbiArg<number | bigint, "signerBitmap">,
        ],
        Response<boolean, bigint>
      >,
      createWithdrawalRequest: {
        name: "create-withdrawal-request",
        access: "public",
        args: [
          { name: "amount", type: "uint128" },
          { name: "max-fee", type: "uint128" },
          { name: "sender", type: "principal" },
          {
            name: "recipient",
            type: {
              tuple: [
                { name: "hashbytes", type: { buffer: { length: 32 } } },
                { name: "version", type: { buffer: { length: 1 } } },
              ],
            },
          },
          { name: "height", type: "uint128" },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          amount: TypedAbiArg<number | bigint, "amount">,
          maxFee: TypedAbiArg<number | bigint, "maxFee">,
          sender: TypedAbiArg<string, "sender">,
          recipient: TypedAbiArg<
            {
              hashbytes: Uint8Array;
              version: Uint8Array;
            },
            "recipient"
          >,
          height: TypedAbiArg<number | bigint, "height">,
        ],
        Response<bigint, bigint>
      >,
      rotateKeys: {
        name: "rotate-keys",
        access: "public",
        args: [
          {
            name: "new-keys",
            type: { list: { type: { buffer: { length: 33 } }, length: 128 } },
          },
          { name: "new-address", type: "principal" },
          { name: "new-aggregate-pubkey", type: { buffer: { length: 33 } } },
          { name: "new-signature-threshold", type: "uint128" },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          newKeys: TypedAbiArg<Uint8Array[], "newKeys">,
          newAddress: TypedAbiArg<string, "newAddress">,
          newAggregatePubkey: TypedAbiArg<Uint8Array, "newAggregatePubkey">,
          newSignatureThreshold: TypedAbiArg<
            number | bigint,
            "newSignatureThreshold"
          >,
        ],
        Response<boolean, bigint>
      >,
      updateProtocolContract: {
        name: "update-protocol-contract",
        access: "public",
        args: [
          { name: "contract-type", type: { buffer: { length: 1 } } },
          { name: "new-contract", type: "principal" },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          contractType: TypedAbiArg<Uint8Array, "contractType">,
          newContract: TypedAbiArg<string, "newContract">,
        ],
        Response<boolean, bigint>
      >,
      getActiveProtocol: {
        name: "get-active-protocol",
        access: "read_only",
        args: [{ name: "contract-flag", type: { buffer: { length: 1 } } }],
        outputs: { type: { optional: "principal" } },
      } as TypedAbiFunction<
        [contractFlag: TypedAbiArg<Uint8Array, "contractFlag">],
        string | null
      >,
      getCompletedDeposit: {
        name: "get-completed-deposit",
        access: "read_only",
        args: [
          { name: "txid", type: { buffer: { length: 32 } } },
          { name: "vout-index", type: "uint128" },
        ],
        outputs: {
          type: {
            optional: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "recipient", type: "principal" },
                { name: "sweep-burn-hash", type: { buffer: { length: 32 } } },
                { name: "sweep-burn-height", type: "uint128" },
                { name: "sweep-txid", type: { buffer: { length: 32 } } },
              ],
            },
          },
        },
      } as TypedAbiFunction<
        [
          txid: TypedAbiArg<Uint8Array, "txid">,
          voutIndex: TypedAbiArg<number | bigint, "voutIndex">,
        ],
        {
          amount: bigint;
          recipient: string;
          sweepBurnHash: Uint8Array;
          sweepBurnHeight: bigint;
          sweepTxid: Uint8Array;
        } | null
      >,
      getCompletedWithdrawalSweepData: {
        name: "get-completed-withdrawal-sweep-data",
        access: "read_only",
        args: [{ name: "id", type: "uint128" }],
        outputs: {
          type: {
            optional: {
              tuple: [
                { name: "sweep-burn-hash", type: { buffer: { length: 32 } } },
                { name: "sweep-burn-height", type: "uint128" },
                { name: "sweep-txid", type: { buffer: { length: 32 } } },
              ],
            },
          },
        },
      } as TypedAbiFunction<
        [id: TypedAbiArg<number | bigint, "id">],
        {
          sweepBurnHash: Uint8Array;
          sweepBurnHeight: bigint;
          sweepTxid: Uint8Array;
        } | null
      >,
      getCurrentAggregatePubkey: {
        name: "get-current-aggregate-pubkey",
        access: "read_only",
        args: [],
        outputs: { type: { buffer: { length: 33 } } },
      } as TypedAbiFunction<[], Uint8Array>,
      getCurrentSignerData: {
        name: "get-current-signer-data",
        access: "read_only",
        args: [],
        outputs: {
          type: {
            tuple: [
              {
                name: "current-aggregate-pubkey",
                type: { buffer: { length: 33 } },
              },
              { name: "current-signature-threshold", type: "uint128" },
              { name: "current-signer-principal", type: "principal" },
              {
                name: "current-signer-set",
                type: {
                  list: { type: { buffer: { length: 33 } }, length: 128 },
                },
              },
            ],
          },
        },
      } as TypedAbiFunction<
        [],
        {
          currentAggregatePubkey: Uint8Array;
          currentSignatureThreshold: bigint;
          currentSignerPrincipal: string;
          currentSignerSet: Uint8Array[];
        }
      >,
      getCurrentSignerPrincipal: {
        name: "get-current-signer-principal",
        access: "read_only",
        args: [],
        outputs: { type: "principal" },
      } as TypedAbiFunction<[], string>,
      getCurrentSignerSet: {
        name: "get-current-signer-set",
        access: "read_only",
        args: [],
        outputs: {
          type: { list: { type: { buffer: { length: 33 } }, length: 128 } },
        },
      } as TypedAbiFunction<[], Uint8Array[]>,
      getDepositStatus: {
        name: "get-deposit-status",
        access: "read_only",
        args: [
          { name: "txid", type: { buffer: { length: 32 } } },
          { name: "vout-index", type: "uint128" },
        ],
        outputs: { type: { optional: "bool" } },
      } as TypedAbiFunction<
        [
          txid: TypedAbiArg<Uint8Array, "txid">,
          voutIndex: TypedAbiArg<number | bigint, "voutIndex">,
        ],
        boolean | null
      >,
      getWithdrawalRequest: {
        name: "get-withdrawal-request",
        access: "read_only",
        args: [{ name: "id", type: "uint128" }],
        outputs: {
          type: {
            optional: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "block-height", type: "uint128" },
                { name: "max-fee", type: "uint128" },
                {
                  name: "recipient",
                  type: {
                    tuple: [
                      { name: "hashbytes", type: { buffer: { length: 32 } } },
                      { name: "version", type: { buffer: { length: 1 } } },
                    ],
                  },
                },
                { name: "sender", type: "principal" },
                { name: "status", type: { optional: "bool" } },
              ],
            },
          },
        },
      } as TypedAbiFunction<
        [id: TypedAbiArg<number | bigint, "id">],
        {
          amount: bigint;
          blockHeight: bigint;
          maxFee: bigint;
          recipient: {
            hashbytes: Uint8Array;
            version: Uint8Array;
          };
          sender: string;
          status: boolean | null;
        } | null
      >,
      isProtocolCaller: {
        name: "is-protocol-caller",
        access: "read_only",
        args: [
          { name: "contract-flag", type: { buffer: { length: 1 } } },
          { name: "contract", type: "principal" },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          contractFlag: TypedAbiArg<Uint8Array, "contractFlag">,
          contract: TypedAbiArg<string, "contract">,
        ],
        Response<boolean, bigint>
      >,
    },
    maps: {
      activeProtocolContracts: {
        name: "active-protocol-contracts",
        key: { buffer: { length: 1 } },
        value: "principal",
      } as TypedAbiMap<Uint8Array, string>,
      activeProtocolRoles: {
        name: "active-protocol-roles",
        key: "principal",
        value: { buffer: { length: 1 } },
      } as TypedAbiMap<string, Uint8Array>,
      aggregatePubkeys: {
        name: "aggregate-pubkeys",
        key: { buffer: { length: 33 } },
        value: "bool",
      } as TypedAbiMap<Uint8Array, boolean>,
      completedDeposits: {
        name: "completed-deposits",
        key: {
          tuple: [
            { name: "txid", type: { buffer: { length: 32 } } },
            { name: "vout-index", type: "uint128" },
          ],
        },
        value: {
          tuple: [
            { name: "amount", type: "uint128" },
            { name: "recipient", type: "principal" },
            { name: "sweep-burn-hash", type: { buffer: { length: 32 } } },
            { name: "sweep-burn-height", type: "uint128" },
            { name: "sweep-txid", type: { buffer: { length: 32 } } },
          ],
        },
      } as TypedAbiMap<
        {
          txid: Uint8Array;
          voutIndex: number | bigint;
        },
        {
          amount: bigint;
          recipient: string;
          sweepBurnHash: Uint8Array;
          sweepBurnHeight: bigint;
          sweepTxid: Uint8Array;
        }
      >,
      completedWithdrawalSweep: {
        name: "completed-withdrawal-sweep",
        key: "uint128",
        value: {
          tuple: [
            { name: "sweep-burn-hash", type: { buffer: { length: 32 } } },
            { name: "sweep-burn-height", type: "uint128" },
            { name: "sweep-txid", type: { buffer: { length: 32 } } },
          ],
        },
      } as TypedAbiMap<
        number | bigint,
        {
          sweepBurnHash: Uint8Array;
          sweepBurnHeight: bigint;
          sweepTxid: Uint8Array;
        }
      >,
      depositStatus: {
        name: "deposit-status",
        key: {
          tuple: [
            { name: "txid", type: { buffer: { length: 32 } } },
            { name: "vout-index", type: "uint128" },
          ],
        },
        value: "bool",
      } as TypedAbiMap<
        {
          txid: Uint8Array;
          voutIndex: number | bigint;
        },
        boolean
      >,
      withdrawalRequests: {
        name: "withdrawal-requests",
        key: "uint128",
        value: {
          tuple: [
            { name: "amount", type: "uint128" },
            { name: "block-height", type: "uint128" },
            { name: "max-fee", type: "uint128" },
            {
              name: "recipient",
              type: {
                tuple: [
                  { name: "hashbytes", type: { buffer: { length: 32 } } },
                  { name: "version", type: { buffer: { length: 1 } } },
                ],
              },
            },
            { name: "sender", type: "principal" },
          ],
        },
      } as TypedAbiMap<
        number | bigint,
        {
          amount: bigint;
          blockHeight: bigint;
          maxFee: bigint;
          recipient: {
            hashbytes: Uint8Array;
            version: Uint8Array;
          };
          sender: string;
        }
      >,
      withdrawalStatus: {
        name: "withdrawal-status",
        key: "uint128",
        value: "bool",
      } as TypedAbiMap<number | bigint, boolean>,
    },
    variables: {
      ERR_AGG_PUBKEY_REPLAY: {
        name: "ERR_AGG_PUBKEY_REPLAY",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_REQUEST_ID: {
        name: "ERR_INVALID_REQUEST_ID",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_UNAUTHORIZED: {
        name: "ERR_UNAUTHORIZED",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      depositRole: {
        name: "deposit-role",
        type: {
          buffer: {
            length: 1,
          },
        },
        access: "constant",
      } as TypedAbiVariable<Uint8Array>,
      governanceRole: {
        name: "governance-role",
        type: {
          buffer: {
            length: 1,
          },
        },
        access: "constant",
      } as TypedAbiVariable<Uint8Array>,
      withdrawalRole: {
        name: "withdrawal-role",
        type: {
          buffer: {
            length: 1,
          },
        },
        access: "constant",
      } as TypedAbiVariable<Uint8Array>,
      currentAggregatePubkey: {
        name: "current-aggregate-pubkey",
        type: {
          buffer: {
            length: 33,
          },
        },
        access: "variable",
      } as TypedAbiVariable<Uint8Array>,
      currentSignatureThreshold: {
        name: "current-signature-threshold",
        type: "uint128",
        access: "variable",
      } as TypedAbiVariable<bigint>,
      currentSignerPrincipal: {
        name: "current-signer-principal",
        type: "principal",
        access: "variable",
      } as TypedAbiVariable<string>,
      currentSignerSet: {
        name: "current-signer-set",
        type: {
          list: {
            type: {
              buffer: {
                length: 33,
              },
            },
            length: 128,
          },
        },
        access: "variable",
      } as TypedAbiVariable<Uint8Array[]>,
      lastWithdrawalRequestId: {
        name: "last-withdrawal-request-id",
        type: "uint128",
        access: "variable",
      } as TypedAbiVariable<bigint>,
    },
    constants: {
      ERR_AGG_PUBKEY_REPLAY: {
        isOk: false,
        value: 402n,
      },
      ERR_INVALID_REQUEST_ID: {
        isOk: false,
        value: 401n,
      },
      ERR_UNAUTHORIZED: {
        isOk: false,
        value: 400n,
      },
      currentAggregatePubkey: Uint8Array.from([0]),
      currentSignatureThreshold: 0n,
      currentSignerPrincipal: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039",
      currentSignerSet: [],
      depositRole: Uint8Array.from([1]),
      governanceRole: Uint8Array.from([0]),
      lastWithdrawalRequestId: 0n,
      withdrawalRole: Uint8Array.from([2]),
    },
    non_fungible_tokens: [],
    fungible_tokens: [],
    epoch: "Epoch30",
    clarity_version: "Clarity3",
    contractName: "sbtc-registry",
  },
  sbtcSettlement: {
    functions: {
      addDepositAmount: {
        name: "add-deposit-amount",
        access: "private",
        args: [
          {
            name: "deposit",
            type: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "recipient", type: "principal" },
                { name: "txid", type: { buffer: { length: 32 } } },
                { name: "vout-index", type: "uint128" },
              ],
            },
          },
          { name: "total", type: "uint128" },
        ],
        outputs: { type: "uint128" },
      } as TypedAbiFunction<
        [
          deposit: TypedAbiArg<
            {
              amount: number | bigint;
              recipient: string;
              txid: Uint8Array;
              voutIndex: number | bigint;
            },
            "deposit"
          >,
          total: TypedAbiArg<number | bigint, "total">,
        ],
        bigint
      >,
      addOutputValue: {
        name: "add-output-value",
        access: "private",
        args: [
          {
            name: "output",
            type: {
              tuple: [
                { name: "script", type: { buffer: { length: 128 } } },
                { name: "value", type: "uint128" },
              ],
            },
          },
          { name: "total", type: "uint128" },
        ],
        outputs: { type: "uint128" },
      } as TypedAbiFunction<
        [
          output: TypedAbiArg<
            {
              script: Uint8Array;
              value: number | bigint;
            },
            "output"
          >,
          total: TypedAbiArg<number | bigint, "total">,
        ],
        bigint
      >,
      appendSignerKey: {
        name: "append-signer-key",
        access: "private",
        args: [
          { name: "key", type: { buffer: { length: 33 } } },
          {
            name: "state",
            type: {
              response: {
                ok: {
                  tuple: [
                    { name: "bytes", type: { buffer: { length: 4352 } } },
                    {
                      name: "previous",
                      type: { optional: { buffer: { length: 33 } } },
                    },
                  ],
                },
                error: "uint128",
              },
            },
          },
        ],
        outputs: {
          type: {
            response: {
              ok: {
                tuple: [
                  { name: "bytes", type: { buffer: { length: 4352 } } },
                  {
                    name: "previous",
                    type: { optional: { buffer: { length: 33 } } },
                  },
                ],
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<
        [
          key: TypedAbiArg<Uint8Array, "key">,
          state: TypedAbiArg<
            Response<
              {
                bytes: Uint8Array;
                previous: Uint8Array | null;
              },
              number | bigint
            >,
            "state"
          >,
        ],
        Response<
          {
            bytes: Uint8Array;
            previous: Uint8Array | null;
          },
          bigint
        >
      >,
      expiryHeight: {
        name: "expiry-height",
        access: "private",
        args: [
          {
            name: "sweep-package",
            type: {
              tuple: [
                { name: "count", type: "uint128" },
                { name: "position", type: "uint128" },
                { name: "root-height", type: "uint128" },
              ],
            },
          },
          { name: "utxo-height", type: "uint128" },
        ],
        outputs: { type: "uint128" },
      } as TypedAbiFunction<
        [
          sweepPackage: TypedAbiArg<
            {
              count: number | bigint;
              position: number | bigint;
              rootHeight: number | bigint;
            },
            "sweepPackage"
          >,
          utxoHeight: TypedAbiArg<number | bigint, "utxoHeight">,
        ],
        bigint
      >,
      printDeposit: {
        name: "print-deposit",
        access: "private",
        args: [
          {
            name: "deposit",
            type: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "recipient", type: "principal" },
                { name: "txid", type: { buffer: { length: 32 } } },
                { name: "vout-index", type: "uint128" },
              ],
            },
          },
          {
            name: "result",
            type: { response: { ok: "uint128", error: "uint128" } },
          },
          { name: "index", type: "uint128" },
        ],
        outputs: {
          type: {
            tuple: [
              { name: "amount", type: "uint128" },
              { name: "index", type: "uint128" },
              { name: "recipient", type: "principal" },
              {
                name: "result",
                type: { response: { ok: "uint128", error: "uint128" } },
              },
              { name: "topic", type: { "string-ascii": { length: 14 } } },
              { name: "txid", type: { buffer: { length: 32 } } },
              { name: "vout-index", type: "uint128" },
            ],
          },
        },
      } as TypedAbiFunction<
        [
          deposit: TypedAbiArg<
            {
              amount: number | bigint;
              recipient: string;
              txid: Uint8Array;
              voutIndex: number | bigint;
            },
            "deposit"
          >,
          result: TypedAbiArg<
            Response<number | bigint, number | bigint>,
            "result"
          >,
          index: TypedAbiArg<number | bigint, "index">,
        ],
        {
          amount: bigint;
          index: bigint;
          recipient: string;
          result: Response<bigint, bigint>;
          topic: string;
          txid: Uint8Array;
          voutIndex: bigint;
        }
      >,
      printReject: {
        name: "print-reject",
        access: "private",
        args: [
          {
            name: "rejection",
            type: {
              tuple: [
                { name: "request-id", type: "uint128" },
                {
                  name: "result",
                  type: { response: { ok: "bool", error: "uint128" } },
                },
              ],
            },
          },
        ],
        outputs: {
          type: {
            tuple: [
              { name: "request-id", type: "uint128" },
              {
                name: "result",
                type: { response: { ok: "bool", error: "uint128" } },
              },
              { name: "topic", type: { "string-ascii": { length: 13 } } },
            ],
          },
        },
      } as TypedAbiFunction<
        [
          rejection: TypedAbiArg<
            {
              requestId: number | bigint;
              result: Response<boolean, number | bigint>;
            },
            "rejection"
          >,
        ],
        {
          requestId: bigint;
          result: Response<boolean, bigint>;
          topic: string;
        }
      >,
      printWithdrawal: {
        name: "print-withdrawal",
        access: "private",
        args: [
          { name: "request-id", type: "uint128" },
          {
            name: "result",
            type: { response: { ok: "uint128", error: "uint128" } },
          },
          { name: "index", type: "uint128" },
        ],
        outputs: {
          type: {
            tuple: [
              { name: "index", type: "uint128" },
              { name: "request-id", type: "uint128" },
              {
                name: "result",
                type: { response: { ok: "uint128", error: "uint128" } },
              },
              { name: "topic", type: { "string-ascii": { length: 17 } } },
            ],
          },
        },
      } as TypedAbiFunction<
        [
          requestId: TypedAbiArg<number | bigint, "requestId">,
          result: TypedAbiArg<
            Response<number | bigint, number | bigint>,
            "result"
          >,
          index: TypedAbiArg<number | bigint, "index">,
        ],
        {
          index: bigint;
          requestId: bigint;
          result: Response<bigint, bigint>;
          topic: string;
        }
      >,
      requestFee: {
        name: "request-fee",
        access: "private",
        args: [
          { name: "inputs", type: "uint128" },
          { name: "outputs", type: "uint128" },
          { name: "request-count", type: "uint128" },
        ],
        outputs: { type: "uint128" },
      } as TypedAbiFunction<
        [
          inputs: TypedAbiArg<number | bigint, "inputs">,
          outputs: TypedAbiArg<number | bigint, "outputs">,
          requestCount: TypedAbiArg<number | bigint, "requestCount">,
        ],
        bigint
      >,
      scriptNumber: {
        name: "script-number",
        access: "private",
        args: [{ name: "n", type: "uint128" }],
        outputs: {
          type: {
            response: { ok: { buffer: { length: 3 } }, error: "uint128" },
          },
        },
      } as TypedAbiFunction<
        [n: TypedAbiArg<number | bigint, "n">],
        Response<Uint8Array, bigint>
      >,
      settleVerified: {
        name: "settle-verified",
        access: "private",
        args: [
          { name: "merkle-root", type: { buffer: { length: 32 } } },
          { name: "burn-hash", type: { buffer: { length: 32 } } },
          { name: "height", type: "uint128" },
          { name: "tx", type: { buffer: { length: 32768 } } },
          {
            name: "proof",
            type: {
              tuple: [
                {
                  name: "hashes",
                  type: {
                    list: { type: { buffer: { length: 32 } }, length: 24 },
                  },
                },
                { name: "tx-count", type: "uint128" },
                { name: "tx-index", type: "uint128" },
              ],
            },
          },
          {
            name: "settlement",
            type: {
              tuple: [
                {
                  name: "deposits",
                  type: {
                    list: {
                      type: {
                        tuple: [
                          { name: "amount", type: "uint128" },
                          { name: "recipient", type: "principal" },
                          { name: "txid", type: { buffer: { length: 32 } } },
                          { name: "vout-index", type: "uint128" },
                        ],
                      },
                      length: 50,
                    },
                  },
                },
                {
                  name: "withdrawals",
                  type: { list: { type: "uint128", length: 100 } },
                },
              ],
            },
          },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          merkleRoot: TypedAbiArg<Uint8Array, "merkleRoot">,
          burnHash: TypedAbiArg<Uint8Array, "burnHash">,
          height: TypedAbiArg<number | bigint, "height">,
          tx: TypedAbiArg<Uint8Array, "tx">,
          proof: TypedAbiArg<
            {
              hashes: Uint8Array[];
              txCount: number | bigint;
              txIndex: number | bigint;
            },
            "proof"
          >,
          settlement: TypedAbiArg<
            {
              deposits: {
                amount: number | bigint;
                recipient: string;
                txid: Uint8Array;
                voutIndex: number | bigint;
              }[];
              withdrawals: number | bigint[];
            },
            "settlement"
          >,
        ],
        Response<boolean, bigint>
      >,
      signerKeysToPrincipal: {
        name: "signer-keys-to-principal",
        access: "private",
        args: [
          {
            name: "keys",
            type: { list: { type: { buffer: { length: 33 } }, length: 128 } },
          },
          { name: "threshold", type: "uint128" },
        ],
        outputs: { type: { response: { ok: "principal", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          keys: TypedAbiArg<Uint8Array[], "keys">,
          threshold: TypedAbiArg<number | bigint, "threshold">,
        ],
        Response<string, bigint>
      >,
      reject: {
        name: "reject",
        access: "public",
        args: [{ name: "request-id", type: "uint128" }],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [requestId: TypedAbiArg<number | bigint, "requestId">],
        Response<boolean, bigint>
      >,
      rotateKeys: {
        name: "rotate-keys",
        access: "public",
        args: [
          {
            name: "new-keys",
            type: { list: { type: { buffer: { length: 33 } }, length: 128 } },
          },
          { name: "threshold", type: "uint128" },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          newKeys: TypedAbiArg<Uint8Array[], "newKeys">,
          threshold: TypedAbiArg<number | bigint, "threshold">,
        ],
        Response<boolean, bigint>
      >,
      setSignersUtxo: {
        name: "set-signers-utxo",
        access: "public",
        args: [
          {
            name: "utxo",
            type: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "height", type: "uint128" },
                { name: "txid", type: { buffer: { length: 32 } } },
                { name: "vout", type: "uint128" },
              ],
            },
          },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          utxo: TypedAbiArg<
            {
              amount: number | bigint;
              height: number | bigint;
              txid: Uint8Array;
              vout: number | bigint;
            },
            "utxo"
          >,
        ],
        Response<boolean, bigint>
      >,
      setTokenName: {
        name: "set-token-name",
        access: "public",
        args: [{ name: "new-name", type: { "string-ascii": { length: 32 } } }],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [newName: TypedAbiArg<string, "newName">],
        Response<boolean, bigint>
      >,
      setTokenSymbol: {
        name: "set-token-symbol",
        access: "public",
        args: [
          { name: "new-symbol", type: { "string-ascii": { length: 10 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [newSymbol: TypedAbiArg<string, "newSymbol">],
        Response<boolean, bigint>
      >,
      setTokenUri: {
        name: "set-token-uri",
        access: "public",
        args: [
          {
            name: "new-uri",
            type: { optional: { "string-utf8": { length: 256 } } },
          },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [newUri: TypedAbiArg<string | null, "newUri">],
        Response<boolean, bigint>
      >,
      settle: {
        name: "settle",
        access: "public",
        args: [
          { name: "header", type: { buffer: { length: 80 } } },
          { name: "height", type: "uint128" },
          { name: "tx", type: { buffer: { length: 32768 } } },
          {
            name: "proof",
            type: {
              tuple: [
                {
                  name: "hashes",
                  type: {
                    list: { type: { buffer: { length: 32 } }, length: 24 },
                  },
                },
                { name: "tx-count", type: "uint128" },
                { name: "tx-index", type: "uint128" },
              ],
            },
          },
          {
            name: "settlement",
            type: {
              tuple: [
                {
                  name: "deposits",
                  type: {
                    list: {
                      type: {
                        tuple: [
                          { name: "amount", type: "uint128" },
                          { name: "recipient", type: "principal" },
                          { name: "txid", type: { buffer: { length: 32 } } },
                          { name: "vout-index", type: "uint128" },
                        ],
                      },
                      length: 50,
                    },
                  },
                },
                {
                  name: "withdrawals",
                  type: { list: { type: "uint128", length: 100 } },
                },
              ],
            },
          },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          header: TypedAbiArg<Uint8Array, "header">,
          height: TypedAbiArg<number | bigint, "height">,
          tx: TypedAbiArg<Uint8Array, "tx">,
          proof: TypedAbiArg<
            {
              hashes: Uint8Array[];
              txCount: number | bigint;
              txIndex: number | bigint;
            },
            "proof"
          >,
          settlement: TypedAbiArg<
            {
              deposits: {
                amount: number | bigint;
                recipient: string;
                txid: Uint8Array;
                voutIndex: number | bigint;
              }[];
              withdrawals: number | bigint[];
            },
            "settlement"
          >,
        ],
        Response<boolean, bigint>
      >,
      updateProtocolContract: {
        name: "update-protocol-contract",
        access: "public",
        args: [
          { name: "contract-type", type: { buffer: { length: 1 } } },
          { name: "contract-address", type: "principal" },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          contractType: TypedAbiArg<Uint8Array, "contractType">,
          contractAddress: TypedAbiArg<string, "contractAddress">,
        ],
        Response<boolean, bigint>
      >,
      getExpiryHeight: {
        name: "get-expiry-height",
        access: "read_only",
        args: [],
        outputs: { type: { optional: "uint128" } },
      } as TypedAbiFunction<[], bigint | null>,
      getKeySet: {
        name: "get-key-set",
        access: "read_only",
        args: [{ name: "id", type: "uint128" }],
        outputs: {
          type: {
            optional: {
              tuple: [
                {
                  name: "keys",
                  type: {
                    list: { type: { buffer: { length: 33 } }, length: 128 },
                  },
                },
                { name: "threshold", type: "uint128" },
              ],
            },
          },
        },
      } as TypedAbiFunction<
        [id: TypedAbiArg<number | bigint, "id">],
        {
          keys: Uint8Array[];
          threshold: bigint;
        } | null
      >,
      getKeySetCount: {
        name: "get-key-set-count",
        access: "read_only",
        args: [],
        outputs: { type: "uint128" },
      } as TypedAbiFunction<[], bigint>,
      getPackage: {
        name: "get-package",
        access: "read_only",
        args: [],
        outputs: {
          type: {
            tuple: [
              { name: "count", type: "uint128" },
              { name: "position", type: "uint128" },
              { name: "root-height", type: "uint128" },
            ],
          },
        },
      } as TypedAbiFunction<
        [],
        {
          count: bigint;
          position: bigint;
          rootHeight: bigint;
        }
      >,
      getSignersUtxo: {
        name: "get-signers-utxo",
        access: "read_only",
        args: [],
        outputs: {
          type: {
            optional: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "height", type: "uint128" },
                { name: "txid", type: { buffer: { length: 32 } } },
                { name: "vout", type: "uint128" },
              ],
            },
          },
        },
      } as TypedAbiFunction<
        [],
        {
          amount: bigint;
          height: bigint;
          txid: Uint8Array;
          vout: bigint;
        } | null
      >,
      isActive: {
        name: "is-active",
        access: "read_only",
        args: [],
        outputs: { type: "bool" },
      } as TypedAbiFunction<[], boolean>,
      readCommitmentScript: {
        name: "read-commitment-script",
        access: "read_only",
        args: [{ name: "script", type: { buffer: { length: 128 } } }],
        outputs: {
          type: {
            optional: {
              tuple: [
                { name: "commitment", type: { buffer: { length: 128 } } },
                { name: "count", type: "uint128" },
                { name: "position", type: "uint128" },
              ],
            },
          },
        },
      } as TypedAbiFunction<
        [script: TypedAbiArg<Uint8Array, "script">],
        {
          commitment: Uint8Array;
          count: bigint;
          position: bigint;
        } | null
      >,
      settlementCommitment: {
        name: "settlement-commitment",
        access: "read_only",
        args: [
          {
            name: "settlement",
            type: {
              tuple: [
                {
                  name: "deposits",
                  type: {
                    list: {
                      type: {
                        tuple: [
                          { name: "amount", type: "uint128" },
                          { name: "recipient", type: "principal" },
                          { name: "txid", type: { buffer: { length: 32 } } },
                          { name: "vout-index", type: "uint128" },
                        ],
                      },
                      length: 50,
                    },
                  },
                },
                {
                  name: "withdrawals",
                  type: { list: { type: "uint128", length: 100 } },
                },
              ],
            },
          },
        ],
        outputs: { type: { optional: { buffer: { length: 32 } } } },
      } as TypedAbiFunction<
        [
          settlement: TypedAbiArg<
            {
              deposits: {
                amount: number | bigint;
                recipient: string;
                txid: Uint8Array;
                voutIndex: number | bigint;
              }[];
              withdrawals: number | bigint[];
            },
            "settlement"
          >,
        ],
        Uint8Array | null
      >,
    },
    maps: {
      keySets: {
        name: "key-sets",
        key: "uint128",
        value: {
          tuple: [
            {
              name: "keys",
              type: { list: { type: { buffer: { length: 33 } }, length: 128 } },
            },
            { name: "threshold", type: "uint128" },
          ],
        },
      } as TypedAbiMap<
        number | bigint,
        {
          keys: Uint8Array[];
          threshold: bigint;
        }
      >,
    },
    variables: {
      COMMITMENT_VERSION: {
        name: "COMMITMENT_VERSION",
        type: {
          buffer: {
            length: 1,
          },
        },
        access: "constant",
      } as TypedAbiVariable<Uint8Array>,
      DEPOSIT_ROLE: {
        name: "DEPOSIT_ROLE",
        type: {
          buffer: {
            length: 1,
          },
        },
        access: "constant",
      } as TypedAbiVariable<Uint8Array>,
      ERR_BURN_HASH: {
        name: "ERR_BURN_HASH",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_COMMITMENT: {
        name: "ERR_COMMITMENT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INPUT_COUNT: {
        name: "ERR_INPUT_COUNT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_NOT_ACTIVE: {
        name: "ERR_NOT_ACTIVE",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_NOT_INITIALIZED: {
        name: "ERR_NOT_INITIALIZED",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_OUTPUT_COUNT: {
        name: "ERR_OUTPUT_COUNT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_SIGNERS_INPUT: {
        name: "ERR_SIGNERS_INPUT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_SIGNER_KEYS: {
        name: "ERR_SIGNER_KEYS",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_UNAUTHORIZED: {
        name: "ERR_UNAUTHORIZED",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      INDEXES: {
        name: "INDEXES",
        type: {
          list: {
            type: "uint128",
            length: 100,
          },
        },
        access: "constant",
      } as TypedAbiVariable<bigint[]>,
      SMALL_SCRIPT_NUMBERS: {
        name: "SMALL_SCRIPT_NUMBERS",
        type: {
          list: {
            type: {
              buffer: {
                length: 1,
              },
            },
            length: 17,
          },
        },
        access: "constant",
      } as TypedAbiVariable<Uint8Array[]>,
      WITHDRAWAL_ROLE: {
        name: "WITHDRAWAL_ROLE",
        type: {
          buffer: {
            length: 1,
          },
        },
        access: "constant",
      } as TypedAbiVariable<Uint8Array>,
      keySetCount: {
        name: "key-set-count",
        type: "uint128",
        access: "variable",
      } as TypedAbiVariable<bigint>,
      lastPackage: {
        name: "last-package",
        type: {
          tuple: [
            {
              name: "count",
              type: "uint128",
            },
            {
              name: "position",
              type: "uint128",
            },
            {
              name: "root-height",
              type: "uint128",
            },
          ],
        },
        access: "variable",
      } as TypedAbiVariable<{
        count: bigint;
        position: bigint;
        rootHeight: bigint;
      }>,
      signersUtxo: {
        name: "signers-utxo",
        type: {
          optional: {
            tuple: [
              {
                name: "amount",
                type: "uint128",
              },
              {
                name: "height",
                type: "uint128",
              },
              {
                name: "txid",
                type: {
                  buffer: {
                    length: 32,
                  },
                },
              },
              {
                name: "vout",
                type: "uint128",
              },
            ],
          },
        },
        access: "variable",
      } as TypedAbiVariable<{
        amount: bigint;
        height: bigint;
        txid: Uint8Array;
        vout: bigint;
      } | null>,
    },
    constants: {
      COMMITMENT_VERSION: Uint8Array.from([3]),
      DEPOSIT_ROLE: Uint8Array.from([1]),
      ERR_BURN_HASH: {
        isOk: false,
        value: 707n,
      },
      ERR_COMMITMENT: {
        isOk: false,
        value: 706n,
      },
      ERR_INPUT_COUNT: {
        isOk: false,
        value: 704n,
      },
      ERR_NOT_ACTIVE: {
        isOk: false,
        value: 702n,
      },
      ERR_NOT_INITIALIZED: {
        isOk: false,
        value: 701n,
      },
      ERR_OUTPUT_COUNT: {
        isOk: false,
        value: 705n,
      },
      ERR_SIGNERS_INPUT: {
        isOk: false,
        value: 703n,
      },
      ERR_SIGNER_KEYS: {
        isOk: false,
        value: 708n,
      },
      ERR_UNAUTHORIZED: {
        isOk: false,
        value: 700n,
      },
      INDEXES: [
        0n,
        1n,
        2n,
        3n,
        4n,
        5n,
        6n,
        7n,
        8n,
        9n,
        10n,
        11n,
        12n,
        13n,
        14n,
        15n,
        16n,
        17n,
        18n,
        19n,
        20n,
        21n,
        22n,
        23n,
        24n,
        25n,
        26n,
        27n,
        28n,
        29n,
        30n,
        31n,
        32n,
        33n,
        34n,
        35n,
        36n,
        37n,
        38n,
        39n,
        40n,
        41n,
        42n,
        43n,
        44n,
        45n,
        46n,
        47n,
        48n,
        49n,
        50n,
        51n,
        52n,
        53n,
        54n,
        55n,
        56n,
        57n,
        58n,
        59n,
        60n,
        61n,
        62n,
        63n,
        64n,
        65n,
        66n,
        67n,
        68n,
        69n,
        70n,
        71n,
        72n,
        73n,
        74n,
        75n,
        76n,
        77n,
        78n,
        79n,
        80n,
        81n,
        82n,
        83n,
        84n,
        85n,
        86n,
        87n,
        88n,
        89n,
        90n,
        91n,
        92n,
        93n,
        94n,
        95n,
        96n,
        97n,
        98n,
        99n,
      ],
      SMALL_SCRIPT_NUMBERS: [
        Uint8Array.from([0]),
        Uint8Array.from([81]),
        Uint8Array.from([82]),
        Uint8Array.from([83]),
        Uint8Array.from([84]),
        Uint8Array.from([85]),
        Uint8Array.from([86]),
        Uint8Array.from([87]),
        Uint8Array.from([88]),
        Uint8Array.from([89]),
        Uint8Array.from([90]),
        Uint8Array.from([91]),
        Uint8Array.from([92]),
        Uint8Array.from([93]),
        Uint8Array.from([94]),
        Uint8Array.from([95]),
        Uint8Array.from([96]),
      ],
      WITHDRAWAL_ROLE: Uint8Array.from([2]),
      keySetCount: 0n,
      lastPackage: {
        count: 1n,
        position: 0n,
        rootHeight: 0n,
      },
      signersUtxo: null,
    },
    non_fungible_tokens: [],
    fungible_tokens: [],
    epoch: "Epoch40",
    clarity_version: "Clarity6",
    contractName: "sbtc-settlement",
  },
  sbtcSettlementDeposit: {
    functions: {
      completeDeposit: {
        name: "complete-deposit",
        access: "private",
        args: [
          {
            name: "deposit",
            type: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "recipient", type: "principal" },
                { name: "txid", type: { buffer: { length: 32 } } },
                { name: "vout-index", type: "uint128" },
              ],
            },
          },
          {
            name: "context",
            type: {
              tuple: [
                { name: "burn-hash", type: { buffer: { length: 32 } } },
                { name: "burn-height", type: "uint128" },
                { name: "fee", type: "uint128" },
                { name: "index", type: "uint128" },
                {
                  name: "inputs",
                  type: {
                    list: {
                      type: {
                        tuple: [
                          {
                            name: "script-sig",
                            type: { buffer: { length: 128 } },
                          },
                          { name: "sequence", type: "uint128" },
                          { name: "txid", type: { buffer: { length: 32 } } },
                          { name: "vout", type: "uint128" },
                        ],
                      },
                      length: 51,
                    },
                  },
                },
                {
                  name: "mints",
                  type: {
                    list: {
                      type: {
                        tuple: [
                          { name: "amount", type: "uint128" },
                          { name: "recipient", type: "principal" },
                        ],
                      },
                      length: 50,
                    },
                  },
                },
                {
                  name: "results",
                  type: {
                    list: {
                      type: { response: { ok: "uint128", error: "uint128" } },
                      length: 50,
                    },
                  },
                },
                { name: "sweep-txid", type: { buffer: { length: 32 } } },
              ],
            },
          },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          deposit: TypedAbiArg<
            {
              amount: number | bigint;
              recipient: string;
              txid: Uint8Array;
              voutIndex: number | bigint;
            },
            "deposit"
          >,
          context: TypedAbiArg<
            {
              burnHash: Uint8Array;
              burnHeight: number | bigint;
              fee: number | bigint;
              index: number | bigint;
              inputs: {
                scriptSig: Uint8Array;
                sequence: number | bigint;
                txid: Uint8Array;
                vout: number | bigint;
              }[];
              mints: {
                amount: number | bigint;
                recipient: string;
              }[];
              results: Response<number | bigint, number | bigint>[];
              sweepTxid: Uint8Array;
            },
            "context"
          >,
        ],
        Response<bigint, bigint>
      >,
      mint: {
        name: "mint",
        access: "private",
        args: [
          {
            name: "mints",
            type: {
              list: {
                type: {
                  tuple: [
                    { name: "amount", type: "uint128" },
                    { name: "recipient", type: "principal" },
                  ],
                },
                length: 50,
              },
            },
          },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          mints: TypedAbiArg<
            {
              amount: number | bigint;
              recipient: string;
            }[],
            "mints"
          >,
        ],
        Response<boolean, bigint>
      >,
      settleDeposit: {
        name: "settle-deposit",
        access: "private",
        args: [
          {
            name: "deposit",
            type: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "recipient", type: "principal" },
                { name: "txid", type: { buffer: { length: 32 } } },
                { name: "vout-index", type: "uint128" },
              ],
            },
          },
          {
            name: "context",
            type: {
              tuple: [
                { name: "burn-hash", type: { buffer: { length: 32 } } },
                { name: "burn-height", type: "uint128" },
                { name: "fee", type: "uint128" },
                { name: "index", type: "uint128" },
                {
                  name: "inputs",
                  type: {
                    list: {
                      type: {
                        tuple: [
                          {
                            name: "script-sig",
                            type: { buffer: { length: 128 } },
                          },
                          { name: "sequence", type: "uint128" },
                          { name: "txid", type: { buffer: { length: 32 } } },
                          { name: "vout", type: "uint128" },
                        ],
                      },
                      length: 51,
                    },
                  },
                },
                {
                  name: "mints",
                  type: {
                    list: {
                      type: {
                        tuple: [
                          { name: "amount", type: "uint128" },
                          { name: "recipient", type: "principal" },
                        ],
                      },
                      length: 50,
                    },
                  },
                },
                {
                  name: "results",
                  type: {
                    list: {
                      type: { response: { ok: "uint128", error: "uint128" } },
                      length: 50,
                    },
                  },
                },
                { name: "sweep-txid", type: { buffer: { length: 32 } } },
              ],
            },
          },
        ],
        outputs: {
          type: {
            tuple: [
              { name: "burn-hash", type: { buffer: { length: 32 } } },
              { name: "burn-height", type: "uint128" },
              { name: "fee", type: "uint128" },
              { name: "index", type: "uint128" },
              {
                name: "inputs",
                type: {
                  list: {
                    type: {
                      tuple: [
                        {
                          name: "script-sig",
                          type: { buffer: { length: 128 } },
                        },
                        { name: "sequence", type: "uint128" },
                        { name: "txid", type: { buffer: { length: 32 } } },
                        { name: "vout", type: "uint128" },
                      ],
                    },
                    length: 51,
                  },
                },
              },
              {
                name: "mints",
                type: {
                  list: {
                    type: {
                      tuple: [
                        { name: "amount", type: "uint128" },
                        { name: "recipient", type: "principal" },
                      ],
                    },
                    length: 50,
                  },
                },
              },
              {
                name: "results",
                type: {
                  list: {
                    type: { response: { ok: "uint128", error: "uint128" } },
                    length: 50,
                  },
                },
              },
              { name: "sweep-txid", type: { buffer: { length: 32 } } },
            ],
          },
        },
      } as TypedAbiFunction<
        [
          deposit: TypedAbiArg<
            {
              amount: number | bigint;
              recipient: string;
              txid: Uint8Array;
              voutIndex: number | bigint;
            },
            "deposit"
          >,
          context: TypedAbiArg<
            {
              burnHash: Uint8Array;
              burnHeight: number | bigint;
              fee: number | bigint;
              index: number | bigint;
              inputs: {
                scriptSig: Uint8Array;
                sequence: number | bigint;
                txid: Uint8Array;
                vout: number | bigint;
              }[];
              mints: {
                amount: number | bigint;
                recipient: string;
              }[];
              results: Response<number | bigint, number | bigint>[];
              sweepTxid: Uint8Array;
            },
            "context"
          >,
        ],
        {
          burnHash: Uint8Array;
          burnHeight: bigint;
          fee: bigint;
          index: bigint;
          inputs: {
            scriptSig: Uint8Array;
            sequence: bigint;
            txid: Uint8Array;
            vout: bigint;
          }[];
          mints: {
            amount: bigint;
            recipient: string;
          }[];
          results: Response<bigint, bigint>[];
          sweepTxid: Uint8Array;
        }
      >,
      completeDeposits: {
        name: "complete-deposits",
        access: "public",
        args: [
          {
            name: "deposits",
            type: {
              list: {
                type: {
                  tuple: [
                    { name: "amount", type: "uint128" },
                    { name: "recipient", type: "principal" },
                    { name: "txid", type: { buffer: { length: 32 } } },
                    { name: "vout-index", type: "uint128" },
                  ],
                },
                length: 50,
              },
            },
          },
          {
            name: "inputs",
            type: {
              list: {
                type: {
                  tuple: [
                    { name: "script-sig", type: { buffer: { length: 128 } } },
                    { name: "sequence", type: "uint128" },
                    { name: "txid", type: { buffer: { length: 32 } } },
                    { name: "vout", type: "uint128" },
                  ],
                },
                length: 51,
              },
            },
          },
          { name: "fee", type: "uint128" },
          { name: "burn-hash", type: { buffer: { length: 32 } } },
          { name: "burn-height", type: "uint128" },
          { name: "sweep-txid", type: { buffer: { length: 32 } } },
        ],
        outputs: {
          type: {
            response: {
              ok: {
                list: {
                  type: { response: { ok: "uint128", error: "uint128" } },
                  length: 50,
                },
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<
        [
          deposits: TypedAbiArg<
            {
              amount: number | bigint;
              recipient: string;
              txid: Uint8Array;
              voutIndex: number | bigint;
            }[],
            "deposits"
          >,
          inputs: TypedAbiArg<
            {
              scriptSig: Uint8Array;
              sequence: number | bigint;
              txid: Uint8Array;
              vout: number | bigint;
            }[],
            "inputs"
          >,
          fee: TypedAbiArg<number | bigint, "fee">,
          burnHash: TypedAbiArg<Uint8Array, "burnHash">,
          burnHeight: TypedAbiArg<number | bigint, "burnHeight">,
          sweepTxid: TypedAbiArg<Uint8Array, "sweepTxid">,
        ],
        Response<Response<bigint, bigint>[], bigint>
      >,
      getCompletedDeposit: {
        name: "get-completed-deposit",
        access: "read_only",
        args: [
          { name: "txid", type: { buffer: { length: 32 } } },
          { name: "vout-index", type: "uint128" },
        ],
        outputs: {
          type: {
            optional: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "fee", type: { optional: "uint128" } },
                { name: "recipient", type: "principal" },
                { name: "sweep-burn-hash", type: { buffer: { length: 32 } } },
                { name: "sweep-burn-height", type: "uint128" },
                { name: "sweep-txid", type: { buffer: { length: 32 } } },
              ],
            },
          },
        },
      } as TypedAbiFunction<
        [
          txid: TypedAbiArg<Uint8Array, "txid">,
          voutIndex: TypedAbiArg<number | bigint, "voutIndex">,
        ],
        {
          amount: bigint;
          fee: bigint | null;
          recipient: string;
          sweepBurnHash: Uint8Array;
          sweepBurnHeight: bigint;
          sweepTxid: Uint8Array;
        } | null
      >,
    },
    maps: {
      depositFees: {
        name: "deposit-fees",
        key: {
          tuple: [
            { name: "txid", type: { buffer: { length: 32 } } },
            { name: "vout-index", type: "uint128" },
          ],
        },
        value: "uint128",
      } as TypedAbiMap<
        {
          txid: Uint8Array;
          voutIndex: number | bigint;
        },
        bigint
      >,
    },
    variables: {
      DEPOSIT_ROLE: {
        name: "DEPOSIT_ROLE",
        type: {
          buffer: {
            length: 1,
          },
        },
        access: "constant",
      } as TypedAbiVariable<Uint8Array>,
      ERR_DEPOSIT_OUTPOINT: {
        name: "ERR_DEPOSIT_OUTPOINT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_DEPOSIT_REPLAY: {
        name: "ERR_DEPOSIT_REPLAY",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_FEE_EXCEEDS_AMOUNT: {
        name: "ERR_FEE_EXCEEDS_AMOUNT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_CALLER: {
        name: "ERR_INVALID_CALLER",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
    },
    constants: {
      DEPOSIT_ROLE: Uint8Array.from([1]),
      ERR_DEPOSIT_OUTPOINT: {
        isOk: false,
        value: 306n,
      },
      ERR_DEPOSIT_REPLAY: {
        isOk: false,
        value: 301n,
      },
      ERR_FEE_EXCEEDS_AMOUNT: {
        isOk: false,
        value: 302n,
      },
      ERR_INVALID_CALLER: {
        isOk: false,
        value: 304n,
      },
    },
    non_fungible_tokens: [],
    fungible_tokens: [],
    epoch: "Epoch40",
    clarity_version: "Clarity6",
    contractName: "sbtc-settlement-deposit",
  },
  sbtcSettlementWithdrawal: {
    functions: {
      acceptWithdrawal: {
        name: "accept-withdrawal",
        access: "private",
        args: [
          { name: "request-id", type: "uint128" },
          {
            name: "context",
            type: {
              tuple: [
                { name: "burn-hash", type: { buffer: { length: 32 } } },
                { name: "burn-height", type: "uint128" },
                { name: "fee", type: "uint128" },
                { name: "index", type: "uint128" },
                {
                  name: "outputs",
                  type: {
                    list: {
                      type: {
                        tuple: [
                          { name: "script", type: { buffer: { length: 128 } } },
                          { name: "value", type: "uint128" },
                        ],
                      },
                      length: 102,
                    },
                  },
                },
                {
                  name: "refunds",
                  type: {
                    list: {
                      type: {
                        tuple: [
                          { name: "amount", type: "uint128" },
                          { name: "recipient", type: "principal" },
                        ],
                      },
                      length: 100,
                    },
                  },
                },
                {
                  name: "results",
                  type: {
                    list: {
                      type: { response: { ok: "uint128", error: "uint128" } },
                      length: 100,
                    },
                  },
                },
                { name: "sweep-txid", type: { buffer: { length: 32 } } },
              ],
            },
          },
        ],
        outputs: {
          type: {
            response: {
              ok: {
                tuple: [
                  { name: "fee", type: "uint128" },
                  {
                    name: "refund",
                    type: {
                      tuple: [
                        { name: "amount", type: "uint128" },
                        { name: "recipient", type: "principal" },
                      ],
                    },
                  },
                ],
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<
        [
          requestId: TypedAbiArg<number | bigint, "requestId">,
          context: TypedAbiArg<
            {
              burnHash: Uint8Array;
              burnHeight: number | bigint;
              fee: number | bigint;
              index: number | bigint;
              outputs: {
                script: Uint8Array;
                value: number | bigint;
              }[];
              refunds: {
                amount: number | bigint;
                recipient: string;
              }[];
              results: Response<number | bigint, number | bigint>[];
              sweepTxid: Uint8Array;
            },
            "context"
          >,
        ],
        Response<
          {
            fee: bigint;
            refund: {
              amount: bigint;
              recipient: string;
            };
          },
          bigint
        >
      >,
      addBlockedRecipient: {
        name: "add-blocked-recipient",
        access: "private",
        args: [
          {
            name: "recipient",
            type: {
              tuple: [
                { name: "hashbytes", type: { buffer: { length: 32 } } },
                { name: "version", type: { buffer: { length: 1 } } },
              ],
            },
          },
          { name: "done", type: "bool" },
        ],
        outputs: { type: "bool" },
      } as TypedAbiFunction<
        [
          recipient: TypedAbiArg<
            {
              hashbytes: Uint8Array;
              version: Uint8Array;
            },
            "recipient"
          >,
          done: TypedAbiArg<boolean, "done">,
        ],
        boolean
      >,
      blockedRecipientsPageStep: {
        name: "blocked-recipients-page-step",
        access: "private",
        args: [
          { name: "tick_", type: "bool" },
          {
            name: "page",
            type: {
              tuple: [
                {
                  name: "node",
                  type: {
                    optional: {
                      tuple: [
                        { name: "hashbytes", type: { buffer: { length: 32 } } },
                        { name: "version", type: { buffer: { length: 1 } } },
                      ],
                    },
                  },
                },
                {
                  name: "recipients",
                  type: {
                    list: {
                      type: {
                        tuple: [
                          {
                            name: "hashbytes",
                            type: { buffer: { length: 32 } },
                          },
                          { name: "version", type: { buffer: { length: 1 } } },
                        ],
                      },
                      length: 100,
                    },
                  },
                },
              ],
            },
          },
        ],
        outputs: {
          type: {
            tuple: [
              {
                name: "node",
                type: {
                  optional: {
                    tuple: [
                      { name: "hashbytes", type: { buffer: { length: 32 } } },
                      { name: "version", type: { buffer: { length: 1 } } },
                    ],
                  },
                },
              },
              {
                name: "recipients",
                type: {
                  list: {
                    type: {
                      tuple: [
                        { name: "hashbytes", type: { buffer: { length: 32 } } },
                        { name: "version", type: { buffer: { length: 1 } } },
                      ],
                    },
                    length: 100,
                  },
                },
              },
            ],
          },
        },
      } as TypedAbiFunction<
        [
          tick_: TypedAbiArg<boolean, "tick_">,
          page: TypedAbiArg<
            {
              node: {
                hashbytes: Uint8Array;
                version: Uint8Array;
              } | null;
              recipients: {
                hashbytes: Uint8Array;
                version: Uint8Array;
              }[];
            },
            "page"
          >,
        ],
        {
          node: {
            hashbytes: Uint8Array;
            version: Uint8Array;
          } | null;
          recipients: {
            hashbytes: Uint8Array;
            version: Uint8Array;
          }[];
        }
      >,
      checkCaller: {
        name: "check-caller",
        access: "private",
        args: [],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<[], Response<boolean, bigint>>,
      countRelative: {
        name: "count-relative",
        access: "private",
        args: [
          { name: "fee", type: "uint128" },
          {
            name: "counts",
            type: {
              tuple: [
                { name: "at-most", type: "uint128" },
                { name: "below", type: "uint128" },
                { name: "pivot", type: "uint128" },
              ],
            },
          },
        ],
        outputs: {
          type: {
            tuple: [
              { name: "at-most", type: "uint128" },
              { name: "below", type: "uint128" },
              { name: "pivot", type: "uint128" },
            ],
          },
        },
      } as TypedAbiFunction<
        [
          fee: TypedAbiArg<number | bigint, "fee">,
          counts: TypedAbiArg<
            {
              atMost: number | bigint;
              below: number | bigint;
              pivot: number | bigint;
            },
            "counts"
          >,
        ],
        {
          atMost: bigint;
          below: bigint;
          pivot: bigint;
        }
      >,
      getPending: {
        name: "get-pending",
        access: "private",
        args: [{ name: "request-id", type: "uint128" }],
        outputs: {
          type: {
            response: {
              ok: {
                tuple: [
                  { name: "amount", type: "uint128" },
                  { name: "block-height", type: "uint128" },
                  {
                    name: "links",
                    type: {
                      optional: {
                        tuple: [
                          { name: "next", type: { optional: "uint128" } },
                          { name: "prev", type: { optional: "uint128" } },
                        ],
                      },
                    },
                  },
                  { name: "max-fee", type: "uint128" },
                  { name: "script", type: { buffer: { length: 34 } } },
                  { name: "sender", type: "principal" },
                ],
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<
        [requestId: TypedAbiArg<number | bigint, "requestId">],
        Response<
          {
            amount: bigint;
            blockHeight: bigint;
            links: {
              next: bigint | null;
              prev: bigint | null;
            } | null;
            maxFee: bigint;
            script: Uint8Array;
            sender: string;
          },
          bigint
        >
      >,
      linkPending: {
        name: "link-pending",
        access: "private",
        args: [
          { name: "request-id", type: "uint128" },
          {
            name: "request",
            type: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "block-height", type: "uint128" },
                { name: "max-fee", type: "uint128" },
                { name: "script", type: { buffer: { length: 34 } } },
                { name: "sender", type: "principal" },
              ],
            },
          },
        ],
        outputs: { type: "bool" },
      } as TypedAbiFunction<
        [
          requestId: TypedAbiArg<number | bigint, "requestId">,
          request: TypedAbiArg<
            {
              amount: number | bigint;
              blockHeight: number | bigint;
              maxFee: number | bigint;
              script: Uint8Array;
              sender: string;
            },
            "request"
          >,
        ],
        boolean
      >,
      medianFee: {
        name: "median-fee",
        access: "private",
        args: [
          { name: "fees", type: { list: { type: "uint128", length: 11 } } },
        ],
        outputs: { type: "uint128" },
      } as TypedAbiFunction<
        [fees: TypedAbiArg<number | bigint[], "fees">],
        bigint
      >,
      medianStep: {
        name: "median-step",
        access: "private",
        args: [
          { name: "candidate", type: "uint128" },
          {
            name: "context",
            type: {
              tuple: [
                {
                  name: "fees",
                  type: { list: { type: "uint128", length: 11 } },
                },
                { name: "median", type: "uint128" },
              ],
            },
          },
        ],
        outputs: {
          type: {
            tuple: [
              { name: "fees", type: { list: { type: "uint128", length: 11 } } },
              { name: "median", type: "uint128" },
            ],
          },
        },
      } as TypedAbiFunction<
        [
          candidate: TypedAbiArg<number | bigint, "candidate">,
          context: TypedAbiArg<
            {
              fees: number | bigint[];
              median: number | bigint;
            },
            "context"
          >,
        ],
        {
          fees: bigint[];
          median: bigint;
        }
      >,
      mintRefunds: {
        name: "mint-refunds",
        access: "private",
        args: [
          {
            name: "refunds",
            type: {
              list: {
                type: {
                  tuple: [
                    { name: "amount", type: "uint128" },
                    { name: "recipient", type: "principal" },
                  ],
                },
                length: 100,
              },
            },
          },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          refunds: TypedAbiArg<
            {
              amount: number | bigint;
              recipient: string;
            }[],
            "refunds"
          >,
        ],
        Response<boolean, bigint>
      >,
      recordSweepFee: {
        name: "record-sweep-fee",
        access: "private",
        args: [{ name: "fee", type: "uint128" }],
        outputs: { type: "uint128" },
      } as TypedAbiFunction<[fee: TypedAbiArg<number | bigint, "fee">], bigint>,
      rejectExpired: {
        name: "reject-expired",
        access: "private",
        args: [{ name: "height", type: "uint128" }],
        outputs: {
          type: {
            list: {
              type: {
                tuple: [
                  { name: "request-id", type: "uint128" },
                  {
                    name: "result",
                    type: { response: { ok: "bool", error: "uint128" } },
                  },
                ],
              },
              length: 50,
            },
          },
        },
      } as TypedAbiFunction<
        [height: TypedAbiArg<number | bigint, "height">],
        {
          requestId: bigint;
          result: Response<boolean, bigint>;
        }[]
      >,
      rejectExpiredStep: {
        name: "reject-expired-step",
        access: "private",
        args: [
          { name: "step_", type: "bool" },
          {
            name: "context",
            type: {
              tuple: [
                { name: "done", type: "bool" },
                { name: "height", type: "uint128" },
                { name: "next", type: { optional: "uint128" } },
                { name: "rejected", type: "uint128" },
                {
                  name: "results",
                  type: {
                    list: {
                      type: {
                        tuple: [
                          { name: "request-id", type: "uint128" },
                          {
                            name: "result",
                            type: {
                              response: { ok: "bool", error: "uint128" },
                            },
                          },
                        ],
                      },
                      length: 50,
                    },
                  },
                },
              ],
            },
          },
        ],
        outputs: {
          type: {
            tuple: [
              { name: "done", type: "bool" },
              { name: "height", type: "uint128" },
              { name: "next", type: { optional: "uint128" } },
              { name: "rejected", type: "uint128" },
              {
                name: "results",
                type: {
                  list: {
                    type: {
                      tuple: [
                        { name: "request-id", type: "uint128" },
                        {
                          name: "result",
                          type: { response: { ok: "bool", error: "uint128" } },
                        },
                      ],
                    },
                    length: 50,
                  },
                },
              },
            ],
          },
        },
      } as TypedAbiFunction<
        [
          step_: TypedAbiArg<boolean, "step_">,
          context: TypedAbiArg<
            {
              done: boolean;
              height: number | bigint;
              next: number | bigint | null;
              rejected: number | bigint;
              results: {
                requestId: number | bigint;
                result: Response<boolean, number | bigint>;
              }[];
            },
            "context"
          >,
        ],
        {
          done: boolean;
          height: bigint;
          next: bigint | null;
          rejected: bigint;
          results: {
            requestId: bigint;
            result: Response<boolean, bigint>;
          }[];
        }
      >,
      removeBlockedRecipient: {
        name: "remove-blocked-recipient",
        access: "private",
        args: [
          {
            name: "recipient",
            type: {
              tuple: [
                { name: "hashbytes", type: { buffer: { length: 32 } } },
                { name: "version", type: { buffer: { length: 1 } } },
              ],
            },
          },
          { name: "done", type: "bool" },
        ],
        outputs: { type: "bool" },
      } as TypedAbiFunction<
        [
          recipient: TypedAbiArg<
            {
              hashbytes: Uint8Array;
              version: Uint8Array;
            },
            "recipient"
          >,
          done: TypedAbiArg<boolean, "done">,
        ],
        boolean
      >,
      setNext: {
        name: "set-next",
        access: "private",
        args: [
          { name: "request-id", type: "uint128" },
          { name: "next", type: { optional: "uint128" } },
        ],
        outputs: { type: "bool" },
      } as TypedAbiFunction<
        [
          requestId: TypedAbiArg<number | bigint, "requestId">,
          next: TypedAbiArg<number | bigint | null, "next">,
        ],
        boolean
      >,
      setPrev: {
        name: "set-prev",
        access: "private",
        args: [
          { name: "request-id", type: "uint128" },
          { name: "prev", type: { optional: "uint128" } },
        ],
        outputs: { type: "bool" },
      } as TypedAbiFunction<
        [
          requestId: TypedAbiArg<number | bigint, "requestId">,
          prev: TypedAbiArg<number | bigint | null, "prev">,
        ],
        boolean
      >,
      settleWithdrawal: {
        name: "settle-withdrawal",
        access: "private",
        args: [
          { name: "request-id", type: "uint128" },
          {
            name: "context",
            type: {
              tuple: [
                { name: "burn-hash", type: { buffer: { length: 32 } } },
                { name: "burn-height", type: "uint128" },
                { name: "fee", type: "uint128" },
                { name: "index", type: "uint128" },
                {
                  name: "outputs",
                  type: {
                    list: {
                      type: {
                        tuple: [
                          { name: "script", type: { buffer: { length: 128 } } },
                          { name: "value", type: "uint128" },
                        ],
                      },
                      length: 102,
                    },
                  },
                },
                {
                  name: "refunds",
                  type: {
                    list: {
                      type: {
                        tuple: [
                          { name: "amount", type: "uint128" },
                          { name: "recipient", type: "principal" },
                        ],
                      },
                      length: 100,
                    },
                  },
                },
                {
                  name: "results",
                  type: {
                    list: {
                      type: { response: { ok: "uint128", error: "uint128" } },
                      length: 100,
                    },
                  },
                },
                { name: "sweep-txid", type: { buffer: { length: 32 } } },
              ],
            },
          },
        ],
        outputs: {
          type: {
            tuple: [
              { name: "burn-hash", type: { buffer: { length: 32 } } },
              { name: "burn-height", type: "uint128" },
              { name: "fee", type: "uint128" },
              { name: "index", type: "uint128" },
              {
                name: "outputs",
                type: {
                  list: {
                    type: {
                      tuple: [
                        { name: "script", type: { buffer: { length: 128 } } },
                        { name: "value", type: "uint128" },
                      ],
                    },
                    length: 102,
                  },
                },
              },
              {
                name: "refunds",
                type: {
                  list: {
                    type: {
                      tuple: [
                        { name: "amount", type: "uint128" },
                        { name: "recipient", type: "principal" },
                      ],
                    },
                    length: 100,
                  },
                },
              },
              {
                name: "results",
                type: {
                  list: {
                    type: { response: { ok: "uint128", error: "uint128" } },
                    length: 100,
                  },
                },
              },
              { name: "sweep-txid", type: { buffer: { length: 32 } } },
            ],
          },
        },
      } as TypedAbiFunction<
        [
          requestId: TypedAbiArg<number | bigint, "requestId">,
          context: TypedAbiArg<
            {
              burnHash: Uint8Array;
              burnHeight: number | bigint;
              fee: number | bigint;
              index: number | bigint;
              outputs: {
                script: Uint8Array;
                value: number | bigint;
              }[];
              refunds: {
                amount: number | bigint;
                recipient: string;
              }[];
              results: Response<number | bigint, number | bigint>[];
              sweepTxid: Uint8Array;
            },
            "context"
          >,
        ],
        {
          burnHash: Uint8Array;
          burnHeight: bigint;
          fee: bigint;
          index: bigint;
          outputs: {
            script: Uint8Array;
            value: bigint;
          }[];
          refunds: {
            amount: bigint;
            recipient: string;
          }[];
          results: Response<bigint, bigint>[];
          sweepTxid: Uint8Array;
        }
      >,
      unlink: {
        name: "unlink",
        access: "private",
        args: [
          { name: "request-id", type: "uint128" },
          {
            name: "links",
            type: {
              tuple: [
                { name: "next", type: { optional: "uint128" } },
                { name: "prev", type: { optional: "uint128" } },
              ],
            },
          },
        ],
        outputs: { type: "bool" },
      } as TypedAbiFunction<
        [
          requestId: TypedAbiArg<number | bigint, "requestId">,
          links: TypedAbiArg<
            {
              next: number | bigint | null;
              prev: number | bigint | null;
            },
            "links"
          >,
        ],
        boolean
      >,
      unlockAndReject: {
        name: "unlock-and-reject",
        access: "private",
        args: [
          { name: "request-id", type: "uint128" },
          { name: "amount", type: "uint128" },
          { name: "max-fee", type: "uint128" },
          { name: "sender", type: "principal" },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          requestId: TypedAbiArg<number | bigint, "requestId">,
          amount: TypedAbiArg<number | bigint, "amount">,
          maxFee: TypedAbiArg<number | bigint, "maxFee">,
          sender: TypedAbiArg<string, "sender">,
        ],
        Response<boolean, bigint>
      >,
      initiateWithdrawalRequest: {
        name: "initiate-withdrawal-request",
        access: "public",
        args: [
          { name: "amount", type: "uint128" },
          {
            name: "recipient",
            type: {
              tuple: [
                { name: "hashbytes", type: { buffer: { length: 32 } } },
                { name: "version", type: { buffer: { length: 1 } } },
              ],
            },
          },
          { name: "max-fee", type: "uint128" },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          amount: TypedAbiArg<number | bigint, "amount">,
          recipient: TypedAbiArg<
            {
              hashbytes: Uint8Array;
              version: Uint8Array;
            },
            "recipient"
          >,
          maxFee: TypedAbiArg<number | bigint, "maxFee">,
        ],
        Response<bigint, bigint>
      >,
      rejectWithdrawal: {
        name: "reject-withdrawal",
        access: "public",
        args: [
          { name: "request-id", type: "uint128" },
          { name: "expiry-height", type: "uint128" },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          requestId: TypedAbiArg<number | bigint, "requestId">,
          expiryHeight: TypedAbiArg<number | bigint, "expiryHeight">,
        ],
        Response<boolean, bigint>
      >,
      settleWithdrawals: {
        name: "settle-withdrawals",
        access: "public",
        args: [
          {
            name: "requests",
            type: { list: { type: "uint128", length: 100 } },
          },
          {
            name: "outputs",
            type: {
              list: {
                type: {
                  tuple: [
                    { name: "script", type: { buffer: { length: 128 } } },
                    { name: "value", type: "uint128" },
                  ],
                },
                length: 102,
              },
            },
          },
          { name: "sweep-fee", type: { optional: "uint128" } },
          { name: "burn-hash", type: { buffer: { length: 32 } } },
          { name: "burn-height", type: "uint128" },
          { name: "sweep-txid", type: { buffer: { length: 32 } } },
          { name: "expiry-height", type: "uint128" },
        ],
        outputs: {
          type: {
            response: {
              ok: {
                tuple: [
                  {
                    name: "accepted",
                    type: {
                      list: {
                        type: { response: { ok: "uint128", error: "uint128" } },
                        length: 100,
                      },
                    },
                  },
                  {
                    name: "rejected",
                    type: {
                      list: {
                        type: {
                          tuple: [
                            { name: "request-id", type: "uint128" },
                            {
                              name: "result",
                              type: {
                                response: { ok: "bool", error: "uint128" },
                              },
                            },
                          ],
                        },
                        length: 50,
                      },
                    },
                  },
                ],
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<
        [
          requests: TypedAbiArg<number | bigint[], "requests">,
          outputs: TypedAbiArg<
            {
              script: Uint8Array;
              value: number | bigint;
            }[],
            "outputs"
          >,
          sweepFee: TypedAbiArg<number | bigint | null, "sweepFee">,
          burnHash: TypedAbiArg<Uint8Array, "burnHash">,
          burnHeight: TypedAbiArg<number | bigint, "burnHeight">,
          sweepTxid: TypedAbiArg<Uint8Array, "sweepTxid">,
          expiryHeight: TypedAbiArg<number | bigint, "expiryHeight">,
        ],
        Response<
          {
            accepted: Response<bigint, bigint>[];
            rejected: {
              requestId: bigint;
              result: Response<boolean, bigint>;
            }[];
          },
          bigint
        >
      >,
      updateBlockedRecipients: {
        name: "update-blocked-recipients",
        access: "public",
        args: [
          {
            name: "additions",
            type: {
              list: {
                type: {
                  tuple: [
                    { name: "hashbytes", type: { buffer: { length: 32 } } },
                    { name: "version", type: { buffer: { length: 1 } } },
                  ],
                },
                length: 1000,
              },
            },
          },
          {
            name: "removals",
            type: {
              list: {
                type: {
                  tuple: [
                    { name: "hashbytes", type: { buffer: { length: 32 } } },
                    { name: "version", type: { buffer: { length: 1 } } },
                  ],
                },
                length: 1000,
              },
            },
          },
          { name: "bitcoin-height", type: "uint128" },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          additions: TypedAbiArg<
            {
              hashbytes: Uint8Array;
              version: Uint8Array;
            }[],
            "additions"
          >,
          removals: TypedAbiArg<
            {
              hashbytes: Uint8Array;
              version: Uint8Array;
            }[],
            "removals"
          >,
          bitcoinHeight: TypedAbiArg<number | bigint, "bitcoinHeight">,
        ],
        Response<boolean, bigint>
      >,
      getBlockedRecipients: {
        name: "get-blocked-recipients",
        access: "read_only",
        args: [
          {
            name: "cursor",
            type: {
              optional: {
                tuple: [
                  { name: "hashbytes", type: { buffer: { length: 32 } } },
                  { name: "version", type: { buffer: { length: 1 } } },
                ],
              },
            },
          },
        ],
        outputs: {
          type: {
            response: {
              ok: {
                tuple: [
                  {
                    name: "next",
                    type: {
                      optional: {
                        tuple: [
                          {
                            name: "hashbytes",
                            type: { buffer: { length: 32 } },
                          },
                          { name: "version", type: { buffer: { length: 1 } } },
                        ],
                      },
                    },
                  },
                  {
                    name: "recipients",
                    type: {
                      list: {
                        type: {
                          tuple: [
                            {
                              name: "hashbytes",
                              type: { buffer: { length: 32 } },
                            },
                            {
                              name: "version",
                              type: { buffer: { length: 1 } },
                            },
                          ],
                        },
                        length: 100,
                      },
                    },
                  },
                ],
              },
              error: "none",
            },
          },
        },
      } as TypedAbiFunction<
        [
          cursor: TypedAbiArg<
            {
              hashbytes: Uint8Array;
              version: Uint8Array;
            } | null,
            "cursor"
          >,
        ],
        Response<
          {
            next: {
              hashbytes: Uint8Array;
              version: Uint8Array;
            } | null;
            recipients: {
              hashbytes: Uint8Array;
              version: Uint8Array;
            }[];
          },
          null
        >
      >,
      getBlocklistBitcoinHeight: {
        name: "get-blocklist-bitcoin-height",
        access: "read_only",
        args: [],
        outputs: { type: "uint128" },
      } as TypedAbiFunction<[], bigint>,
      getFirstScreenedRequest: {
        name: "get-first-screened-request",
        access: "read_only",
        args: [],
        outputs: {
          type: {
            optional: {
              tuple: [
                { name: "bitcoin-height", type: "uint128" },
                { name: "request-id", type: "uint128" },
              ],
            },
          },
        },
      } as TypedAbiFunction<
        [],
        {
          bitcoinHeight: bigint;
          requestId: bigint;
        } | null
      >,
      getMinAmount: {
        name: "get-min-amount",
        access: "read_only",
        args: [{ name: "version", type: { buffer: { length: 1 } } }],
        outputs: { type: "uint128" },
      } as TypedAbiFunction<
        [version: TypedAbiArg<Uint8Array, "version">],
        bigint
      >,
      getMinMaxFee: {
        name: "get-min-max-fee",
        access: "read_only",
        args: [],
        outputs: { type: "uint128" },
      } as TypedAbiFunction<[], bigint>,
      getOldestPendingWithdrawal: {
        name: "get-oldest-pending-withdrawal",
        access: "read_only",
        args: [],
        outputs: { type: { optional: "uint128" } },
      } as TypedAbiFunction<[], bigint | null>,
      getPendingRequest: {
        name: "get-pending-request",
        access: "read_only",
        args: [{ name: "request-id", type: "uint128" }],
        outputs: {
          type: {
            optional: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "block-height", type: "uint128" },
                { name: "max-fee", type: "uint128" },
                { name: "next", type: { optional: "uint128" } },
                { name: "prev", type: { optional: "uint128" } },
                { name: "script", type: { buffer: { length: 34 } } },
                { name: "sender", type: "principal" },
              ],
            },
          },
        },
      } as TypedAbiFunction<
        [requestId: TypedAbiArg<number | bigint, "requestId">],
        {
          amount: bigint;
          blockHeight: bigint;
          maxFee: bigint;
          next: bigint | null;
          prev: bigint | null;
          script: Uint8Array;
          sender: string;
        } | null
      >,
      getRecentSweepFees: {
        name: "get-recent-sweep-fees",
        access: "read_only",
        args: [],
        outputs: { type: { list: { type: "uint128", length: 11 } } },
      } as TypedAbiFunction<[], bigint[]>,
      getWithdrawalDeadline: {
        name: "get-withdrawal-deadline",
        access: "read_only",
        args: [{ name: "request-height", type: "uint128" }],
        outputs: { type: "uint128" },
      } as TypedAbiFunction<
        [requestHeight: TypedAbiArg<number | bigint, "requestHeight">],
        bigint
      >,
      getWithdrawalRequest: {
        name: "get-withdrawal-request",
        access: "read_only",
        args: [{ name: "request-id", type: "uint128" }],
        outputs: {
          type: {
            optional: {
              tuple: [
                { name: "amount", type: "uint128" },
                {
                  name: "bitcoin-block-hash",
                  type: { optional: { buffer: { length: 32 } } },
                },
                { name: "bitcoin-block-height", type: "uint128" },
                { name: "block-height", type: "uint128" },
                { name: "fee", type: { optional: "uint128" } },
                { name: "max-fee", type: "uint128" },
                {
                  name: "recipient",
                  type: {
                    tuple: [
                      { name: "hashbytes", type: { buffer: { length: 32 } } },
                      { name: "version", type: { buffer: { length: 1 } } },
                    ],
                  },
                },
                { name: "request-id", type: "uint128" },
                { name: "sender", type: "principal" },
                { name: "stacks-block-height", type: { optional: "uint128" } },
                {
                  name: "stacks-block-id",
                  type: { optional: { buffer: { length: 32 } } },
                },
                { name: "status", type: { optional: "bool" } },
              ],
            },
          },
        },
      } as TypedAbiFunction<
        [requestId: TypedAbiArg<number | bigint, "requestId">],
        {
          amount: bigint;
          bitcoinBlockHash: Uint8Array | null;
          bitcoinBlockHeight: bigint;
          blockHeight: bigint;
          fee: bigint | null;
          maxFee: bigint;
          recipient: {
            hashbytes: Uint8Array;
            version: Uint8Array;
          };
          requestId: bigint;
          sender: string;
          stacksBlockHeight: bigint | null;
          stacksBlockId: Uint8Array | null;
          status: boolean | null;
        } | null
      >,
      isBlockedRecipient: {
        name: "is-blocked-recipient",
        access: "read_only",
        args: [
          {
            name: "recipient",
            type: {
              tuple: [
                { name: "hashbytes", type: { buffer: { length: 32 } } },
                { name: "version", type: { buffer: { length: 1 } } },
              ],
            },
          },
        ],
        outputs: { type: "bool" },
      } as TypedAbiFunction<
        [
          recipient: TypedAbiArg<
            {
              hashbytes: Uint8Array;
              version: Uint8Array;
            },
            "recipient"
          >,
        ],
        boolean
      >,
      recipientScript: {
        name: "recipient-script",
        access: "read_only",
        args: [
          {
            name: "recipient",
            type: {
              tuple: [
                { name: "hashbytes", type: { buffer: { length: 32 } } },
                { name: "version", type: { buffer: { length: 1 } } },
              ],
            },
          },
        ],
        outputs: { type: { optional: { buffer: { length: 34 } } } },
      } as TypedAbiFunction<
        [
          recipient: TypedAbiArg<
            {
              hashbytes: Uint8Array;
              version: Uint8Array;
            },
            "recipient"
          >,
        ],
        Uint8Array | null
      >,
      validateRecipient: {
        name: "validate-recipient",
        access: "read_only",
        args: [
          {
            name: "recipient",
            type: {
              tuple: [
                { name: "hashbytes", type: { buffer: { length: 32 } } },
                { name: "version", type: { buffer: { length: 1 } } },
              ],
            },
          },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          recipient: TypedAbiArg<
            {
              hashbytes: Uint8Array;
              version: Uint8Array;
            },
            "recipient"
          >,
        ],
        Response<boolean, bigint>
      >,
    },
    maps: {
      blockedRecipients: {
        name: "blocked-recipients",
        key: {
          tuple: [
            { name: "hashbytes", type: { buffer: { length: 32 } } },
            { name: "version", type: { buffer: { length: 1 } } },
          ],
        },
        value: {
          tuple: [
            {
              name: "next",
              type: {
                optional: {
                  tuple: [
                    { name: "hashbytes", type: { buffer: { length: 32 } } },
                    { name: "version", type: { buffer: { length: 1 } } },
                  ],
                },
              },
            },
            {
              name: "prev",
              type: {
                optional: {
                  tuple: [
                    { name: "hashbytes", type: { buffer: { length: 32 } } },
                    { name: "version", type: { buffer: { length: 1 } } },
                  ],
                },
              },
            },
          ],
        },
      } as TypedAbiMap<
        {
          hashbytes: Uint8Array;
          version: Uint8Array;
        },
        {
          next: {
            hashbytes: Uint8Array;
            version: Uint8Array;
          } | null;
          prev: {
            hashbytes: Uint8Array;
            version: Uint8Array;
          } | null;
        }
      >,
      pendingRequests: {
        name: "pending-requests",
        key: "uint128",
        value: {
          tuple: [
            { name: "amount", type: "uint128" },
            { name: "block-height", type: "uint128" },
            { name: "max-fee", type: "uint128" },
            { name: "next", type: { optional: "uint128" } },
            { name: "prev", type: { optional: "uint128" } },
            { name: "script", type: { buffer: { length: 34 } } },
            { name: "sender", type: "principal" },
          ],
        },
      } as TypedAbiMap<
        number | bigint,
        {
          amount: bigint;
          blockHeight: bigint;
          maxFee: bigint;
          next: bigint | null;
          prev: bigint | null;
          script: Uint8Array;
          sender: string;
        }
      >,
      requestStacksHeights: {
        name: "request-stacks-heights",
        key: "uint128",
        value: "uint128",
      } as TypedAbiMap<number | bigint, bigint>,
      withdrawalFees: {
        name: "withdrawal-fees",
        key: "uint128",
        value: "uint128",
      } as TypedAbiMap<number | bigint, bigint>,
    },
    variables: {
      BLOCKLIST_READ_TICKS: {
        name: "BLOCKLIST_READ_TICKS",
        type: {
          list: {
            type: "bool",
            length: 100,
          },
        },
        access: "constant",
      } as TypedAbiVariable<boolean[]>,
      ERR_ALREADY_PROCESSED: {
        name: "ERR_ALREADY_PROCESSED",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_BLOCKED_RECIPIENT: {
        name: "ERR_BLOCKED_RECIPIENT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_BLOCKLIST_CALLER: {
        name: "ERR_BLOCKLIST_CALLER",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_BLOCKLIST_HEIGHT: {
        name: "ERR_BLOCKLIST_HEIGHT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_DUST_LIMIT: {
        name: "ERR_DUST_LIMIT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_ADDR_HASHBYTES: {
        name: "ERR_INVALID_ADDR_HASHBYTES",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_ADDR_VERSION: {
        name: "ERR_INVALID_ADDR_VERSION",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_CALLER: {
        name: "ERR_INVALID_CALLER",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_REQUEST: {
        name: "ERR_INVALID_REQUEST",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_MAX_FEE_TOO_LOW: {
        name: "ERR_MAX_FEE_TOO_LOW",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_NOT_EXPIRED: {
        name: "ERR_NOT_EXPIRED",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_WITHDRAWAL_AMOUNT: {
        name: "ERR_WITHDRAWAL_AMOUNT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_WITHDRAWAL_NOT_AFTER_REQUEST: {
        name: "ERR_WITHDRAWAL_NOT_AFTER_REQUEST",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_WITHDRAWAL_RECIPIENT: {
        name: "ERR_WITHDRAWAL_RECIPIENT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      INITIAL_SWEEP_FEE: {
        name: "INITIAL_SWEEP_FEE",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      MAX_ADDRESS_VERSION: {
        name: "MAX_ADDRESS_VERSION",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      mAX_ADDRESS_VERSION_BUFF_20: {
        name: "MAX_ADDRESS_VERSION_BUFF_20",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      RECENT_FEE_COUNT: {
        name: "RECENT_FEE_COUNT",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      REJECT_STEPS: {
        name: "REJECT_STEPS",
        type: {
          list: {
            type: "bool",
            length: 50,
          },
        },
        access: "constant",
      } as TypedAbiVariable<boolean[]>,
      WITHDRAWAL_DEADLINE_BLOCKS: {
        name: "WITHDRAWAL_DEADLINE_BLOCKS",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      WITHDRAW_ROLE: {
        name: "WITHDRAW_ROLE",
        type: {
          buffer: {
            length: 1,
          },
        },
        access: "constant",
      } as TypedAbiVariable<Uint8Array>,
      blockedRecipientsHead: {
        name: "blocked-recipients-head",
        type: {
          optional: {
            tuple: [
              {
                name: "hashbytes",
                type: {
                  buffer: {
                    length: 32,
                  },
                },
              },
              {
                name: "version",
                type: {
                  buffer: {
                    length: 1,
                  },
                },
              },
            ],
          },
        },
        access: "variable",
      } as TypedAbiVariable<{
        hashbytes: Uint8Array;
        version: Uint8Array;
      } | null>,
      blockedRecipientsTail: {
        name: "blocked-recipients-tail",
        type: {
          optional: {
            tuple: [
              {
                name: "hashbytes",
                type: {
                  buffer: {
                    length: 32,
                  },
                },
              },
              {
                name: "version",
                type: {
                  buffer: {
                    length: 1,
                  },
                },
              },
            ],
          },
        },
        access: "variable",
      } as TypedAbiVariable<{
        hashbytes: Uint8Array;
        version: Uint8Array;
      } | null>,
      blocklistBitcoinHeight: {
        name: "blocklist-bitcoin-height",
        type: "uint128",
        access: "variable",
      } as TypedAbiVariable<bigint>,
      firstScreenedRequest: {
        name: "first-screened-request",
        type: {
          optional: {
            tuple: [
              {
                name: "bitcoin-height",
                type: "uint128",
              },
              {
                name: "request-id",
                type: "uint128",
              },
            ],
          },
        },
        access: "variable",
      } as TypedAbiVariable<{
        bitcoinHeight: bigint;
        requestId: bigint;
      } | null>,
      minMaxFee: {
        name: "min-max-fee",
        type: "uint128",
        access: "variable",
      } as TypedAbiVariable<bigint>,
      newestPending: {
        name: "newest-pending",
        type: {
          optional: "uint128",
        },
        access: "variable",
      } as TypedAbiVariable<bigint | null>,
      oldestPending: {
        name: "oldest-pending",
        type: {
          optional: "uint128",
        },
        access: "variable",
      } as TypedAbiVariable<bigint | null>,
      recentSweepFees: {
        name: "recent-sweep-fees",
        type: {
          list: {
            type: "uint128",
            length: 11,
          },
        },
        access: "variable",
      } as TypedAbiVariable<bigint[]>,
    },
    constants: {
      BLOCKLIST_READ_TICKS: [
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
      ],
      ERR_ALREADY_PROCESSED: {
        isOk: false,
        value: 505n,
      },
      ERR_BLOCKED_RECIPIENT: {
        isOk: false,
        value: 515n,
      },
      ERR_BLOCKLIST_CALLER: {
        isOk: false,
        value: 516n,
      },
      ERR_BLOCKLIST_HEIGHT: {
        isOk: false,
        value: 517n,
      },
      ERR_DUST_LIMIT: {
        isOk: false,
        value: 502n,
      },
      ERR_INVALID_ADDR_HASHBYTES: {
        isOk: false,
        value: 501n,
      },
      ERR_INVALID_ADDR_VERSION: {
        isOk: false,
        value: 500n,
      },
      ERR_INVALID_CALLER: {
        isOk: false,
        value: 504n,
      },
      ERR_INVALID_REQUEST: {
        isOk: false,
        value: 503n,
      },
      ERR_MAX_FEE_TOO_LOW: {
        isOk: false,
        value: 509n,
      },
      ERR_NOT_EXPIRED: {
        isOk: false,
        value: 514n,
      },
      ERR_WITHDRAWAL_AMOUNT: {
        isOk: false,
        value: 511n,
      },
      ERR_WITHDRAWAL_NOT_AFTER_REQUEST: {
        isOk: false,
        value: 512n,
      },
      ERR_WITHDRAWAL_RECIPIENT: {
        isOk: false,
        value: 510n,
      },
      INITIAL_SWEEP_FEE: 1_000n,
      MAX_ADDRESS_VERSION: 7n,
      mAX_ADDRESS_VERSION_BUFF_20: 4n,
      RECENT_FEE_COUNT: 11n,
      REJECT_STEPS: [
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
        true,
      ],
      WITHDRAWAL_DEADLINE_BLOCKS: 24n,
      WITHDRAW_ROLE: Uint8Array.from([2]),
      blockedRecipientsHead: null,
      blockedRecipientsTail: null,
      blocklistBitcoinHeight: 0n,
      firstScreenedRequest: null,
      minMaxFee: 1_000n,
      newestPending: null,
      oldestPending: null,
      recentSweepFees: [
        1_000n,
        1_000n,
        1_000n,
        1_000n,
        1_000n,
        1_000n,
        1_000n,
        1_000n,
        1_000n,
        1_000n,
        1_000n,
      ],
    },
    non_fungible_tokens: [],
    fungible_tokens: [],
    epoch: "Epoch40",
    clarity_version: "Clarity6",
    contractName: "sbtc-settlement-withdrawal",
  },
  sbtcToken: {
    functions: {
      protocolMintManyIter: {
        name: "protocol-mint-many-iter",
        access: "private",
        args: [
          {
            name: "item",
            type: {
              tuple: [
                { name: "amount", type: "uint128" },
                { name: "recipient", type: "principal" },
              ],
            },
          },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          item: TypedAbiArg<
            {
              amount: number | bigint;
              recipient: string;
            },
            "item"
          >,
        ],
        Response<boolean, bigint>
      >,
      transferManyIter: {
        name: "transfer-many-iter",
        access: "private",
        args: [
          {
            name: "individual-transfer",
            type: {
              tuple: [
                { name: "amount", type: "uint128" },
                {
                  name: "memo",
                  type: { optional: { buffer: { length: 34 } } },
                },
                { name: "sender", type: "principal" },
                { name: "to", type: "principal" },
              ],
            },
          },
          {
            name: "result",
            type: { response: { ok: "uint128", error: "uint128" } },
          },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          individualTransfer: TypedAbiArg<
            {
              amount: number | bigint;
              memo: Uint8Array | null;
              sender: string;
              to: string;
            },
            "individualTransfer"
          >,
          result: TypedAbiArg<
            Response<number | bigint, number | bigint>,
            "result"
          >,
        ],
        Response<bigint, bigint>
      >,
      protocolBurn: {
        name: "protocol-burn",
        access: "public",
        args: [
          { name: "amount", type: "uint128" },
          { name: "owner", type: "principal" },
          { name: "contract-flag", type: { buffer: { length: 1 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          amount: TypedAbiArg<number | bigint, "amount">,
          owner: TypedAbiArg<string, "owner">,
          contractFlag: TypedAbiArg<Uint8Array, "contractFlag">,
        ],
        Response<boolean, bigint>
      >,
      protocolBurnLocked: {
        name: "protocol-burn-locked",
        access: "public",
        args: [
          { name: "amount", type: "uint128" },
          { name: "owner", type: "principal" },
          { name: "contract-flag", type: { buffer: { length: 1 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          amount: TypedAbiArg<number | bigint, "amount">,
          owner: TypedAbiArg<string, "owner">,
          contractFlag: TypedAbiArg<Uint8Array, "contractFlag">,
        ],
        Response<boolean, bigint>
      >,
      protocolLock: {
        name: "protocol-lock",
        access: "public",
        args: [
          { name: "amount", type: "uint128" },
          { name: "owner", type: "principal" },
          { name: "contract-flag", type: { buffer: { length: 1 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          amount: TypedAbiArg<number | bigint, "amount">,
          owner: TypedAbiArg<string, "owner">,
          contractFlag: TypedAbiArg<Uint8Array, "contractFlag">,
        ],
        Response<boolean, bigint>
      >,
      protocolMint: {
        name: "protocol-mint",
        access: "public",
        args: [
          { name: "amount", type: "uint128" },
          { name: "recipient", type: "principal" },
          { name: "contract-flag", type: { buffer: { length: 1 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          amount: TypedAbiArg<number | bigint, "amount">,
          recipient: TypedAbiArg<string, "recipient">,
          contractFlag: TypedAbiArg<Uint8Array, "contractFlag">,
        ],
        Response<boolean, bigint>
      >,
      protocolMintMany: {
        name: "protocol-mint-many",
        access: "public",
        args: [
          {
            name: "recipients",
            type: {
              list: {
                type: {
                  tuple: [
                    { name: "amount", type: "uint128" },
                    { name: "recipient", type: "principal" },
                  ],
                },
                length: 200,
              },
            },
          },
          { name: "contract-flag", type: { buffer: { length: 1 } } },
        ],
        outputs: {
          type: {
            response: {
              ok: {
                list: {
                  type: { response: { ok: "bool", error: "uint128" } },
                  length: 200,
                },
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<
        [
          recipients: TypedAbiArg<
            {
              amount: number | bigint;
              recipient: string;
            }[],
            "recipients"
          >,
          contractFlag: TypedAbiArg<Uint8Array, "contractFlag">,
        ],
        Response<Response<boolean, bigint>[], bigint>
      >,
      protocolSetName: {
        name: "protocol-set-name",
        access: "public",
        args: [
          { name: "new-name", type: { "string-ascii": { length: 32 } } },
          { name: "contract-flag", type: { buffer: { length: 1 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          newName: TypedAbiArg<string, "newName">,
          contractFlag: TypedAbiArg<Uint8Array, "contractFlag">,
        ],
        Response<boolean, bigint>
      >,
      protocolSetSymbol: {
        name: "protocol-set-symbol",
        access: "public",
        args: [
          { name: "new-symbol", type: { "string-ascii": { length: 10 } } },
          { name: "contract-flag", type: { buffer: { length: 1 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          newSymbol: TypedAbiArg<string, "newSymbol">,
          contractFlag: TypedAbiArg<Uint8Array, "contractFlag">,
        ],
        Response<boolean, bigint>
      >,
      protocolSetTokenUri: {
        name: "protocol-set-token-uri",
        access: "public",
        args: [
          {
            name: "new-uri",
            type: { optional: { "string-utf8": { length: 256 } } },
          },
          { name: "contract-flag", type: { buffer: { length: 1 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          newUri: TypedAbiArg<string | null, "newUri">,
          contractFlag: TypedAbiArg<Uint8Array, "contractFlag">,
        ],
        Response<boolean, bigint>
      >,
      protocolUnlock: {
        name: "protocol-unlock",
        access: "public",
        args: [
          { name: "amount", type: "uint128" },
          { name: "owner", type: "principal" },
          { name: "contract-flag", type: { buffer: { length: 1 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          amount: TypedAbiArg<number | bigint, "amount">,
          owner: TypedAbiArg<string, "owner">,
          contractFlag: TypedAbiArg<Uint8Array, "contractFlag">,
        ],
        Response<boolean, bigint>
      >,
      transfer: {
        name: "transfer",
        access: "public",
        args: [
          { name: "amount", type: "uint128" },
          { name: "sender", type: "principal" },
          { name: "recipient", type: "principal" },
          { name: "memo", type: { optional: { buffer: { length: 34 } } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          amount: TypedAbiArg<number | bigint, "amount">,
          sender: TypedAbiArg<string, "sender">,
          recipient: TypedAbiArg<string, "recipient">,
          memo: TypedAbiArg<Uint8Array | null, "memo">,
        ],
        Response<boolean, bigint>
      >,
      transferMany: {
        name: "transfer-many",
        access: "public",
        args: [
          {
            name: "recipients",
            type: {
              list: {
                type: {
                  tuple: [
                    { name: "amount", type: "uint128" },
                    {
                      name: "memo",
                      type: { optional: { buffer: { length: 34 } } },
                    },
                    { name: "sender", type: "principal" },
                    { name: "to", type: "principal" },
                  ],
                },
                length: 200,
              },
            },
          },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          recipients: TypedAbiArg<
            {
              amount: number | bigint;
              memo: Uint8Array | null;
              sender: string;
              to: string;
            }[],
            "recipients"
          >,
        ],
        Response<bigint, bigint>
      >,
      getBalance: {
        name: "get-balance",
        access: "read_only",
        args: [{ name: "who", type: "principal" }],
        outputs: { type: { response: { ok: "uint128", error: "none" } } },
      } as TypedAbiFunction<
        [who: TypedAbiArg<string, "who">],
        Response<bigint, null>
      >,
      getBalanceAvailable: {
        name: "get-balance-available",
        access: "read_only",
        args: [{ name: "who", type: "principal" }],
        outputs: { type: { response: { ok: "uint128", error: "none" } } },
      } as TypedAbiFunction<
        [who: TypedAbiArg<string, "who">],
        Response<bigint, null>
      >,
      getBalanceLocked: {
        name: "get-balance-locked",
        access: "read_only",
        args: [{ name: "who", type: "principal" }],
        outputs: { type: { response: { ok: "uint128", error: "none" } } },
      } as TypedAbiFunction<
        [who: TypedAbiArg<string, "who">],
        Response<bigint, null>
      >,
      getDecimals: {
        name: "get-decimals",
        access: "read_only",
        args: [],
        outputs: { type: { response: { ok: "uint128", error: "none" } } },
      } as TypedAbiFunction<[], Response<bigint, null>>,
      getName: {
        name: "get-name",
        access: "read_only",
        args: [],
        outputs: {
          type: {
            response: { ok: { "string-ascii": { length: 32 } }, error: "none" },
          },
        },
      } as TypedAbiFunction<[], Response<string, null>>,
      getSymbol: {
        name: "get-symbol",
        access: "read_only",
        args: [],
        outputs: {
          type: {
            response: { ok: { "string-ascii": { length: 10 } }, error: "none" },
          },
        },
      } as TypedAbiFunction<[], Response<string, null>>,
      getTokenUri: {
        name: "get-token-uri",
        access: "read_only",
        args: [],
        outputs: {
          type: {
            response: {
              ok: { optional: { "string-utf8": { length: 256 } } },
              error: "none",
            },
          },
        },
      } as TypedAbiFunction<[], Response<string | null, null>>,
      getTotalSupply: {
        name: "get-total-supply",
        access: "read_only",
        args: [],
        outputs: { type: { response: { ok: "uint128", error: "none" } } },
      } as TypedAbiFunction<[], Response<bigint, null>>,
    },
    maps: {},
    variables: {
      ERR_NOT_OWNER: {
        name: "ERR_NOT_OWNER",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_TRANSFER_INDEX_PREFIX: {
        name: "ERR_TRANSFER_INDEX_PREFIX",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      tokenDecimals: {
        name: "token-decimals",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      tokenName: {
        name: "token-name",
        type: {
          "string-ascii": {
            length: 32,
          },
        },
        access: "variable",
      } as TypedAbiVariable<string>,
      tokenSymbol: {
        name: "token-symbol",
        type: {
          "string-ascii": {
            length: 10,
          },
        },
        access: "variable",
      } as TypedAbiVariable<string>,
      tokenUri: {
        name: "token-uri",
        type: {
          optional: {
            "string-utf8": {
              length: 256,
            },
          },
        },
        access: "variable",
      } as TypedAbiVariable<string | null>,
    },
    constants: {
      ERR_NOT_OWNER: {
        isOk: false,
        value: 4n,
      },
      ERR_TRANSFER_INDEX_PREFIX: 1_000n,
      tokenDecimals: 8n,
      tokenName: "sBTC",
      tokenSymbol: "sBTC",
      tokenUri:
        "https://ipfs.io/ipfs/bafkreibqnozdui4ntgoh3oo437lvhg7qrsccmbzhgumwwjf2smb3eegyqu",
    },
    non_fungible_tokens: [],
    fungible_tokens: [{ name: "sbtc-token" }, { name: "sbtc-token-locked" }],
    epoch: "Epoch30",
    clarity_version: "Clarity3",
    contractName: "sbtc-token",
  },
  sbtcTokenTest: {
    functions: {
      callAllTokenProtocolFunctions: {
        name: "call-all-token-protocol-functions",
        access: "public",
        args: [],
        outputs: {
          type: {
            response: {
              ok: {
                list: {
                  type: { response: { ok: "uint128", error: "none" } },
                  length: 3,
                },
              },
              error: "uint128",
            },
          },
        },
      } as TypedAbiFunction<[], Response<Response<bigint, null>[], bigint>>,
      sendManySbtcTokens: {
        name: "send-many-sbtc-tokens",
        access: "public",
        args: [
          {
            name: "recipients",
            type: { list: { type: "principal", length: 10 } },
          },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [recipients: TypedAbiArg<string[], "recipients">],
        Response<bigint, bigint>
      >,
    },
    maps: {},
    variables: {},
    constants: {},
    non_fungible_tokens: [],
    fungible_tokens: [],
    epoch: "Epoch30",
    clarity_version: "Clarity3",
    contractName: "sbtc-token-test",
  },
  sbtcWithdrawal: {
    functions: {
      completeIndividualWithdrawalHelper: {
        name: "complete-individual-withdrawal-helper",
        access: "private",
        args: [
          {
            name: "withdrawal",
            type: {
              tuple: [
                {
                  name: "bitcoin-txid",
                  type: { optional: { buffer: { length: 32 } } },
                },
                { name: "burn-hash", type: { buffer: { length: 32 } } },
                { name: "burn-height", type: "uint128" },
                { name: "fee", type: { optional: "uint128" } },
                { name: "output-index", type: { optional: "uint128" } },
                { name: "request-id", type: "uint128" },
                { name: "signer-bitmap", type: "uint128" },
                { name: "status", type: "bool" },
                {
                  name: "sweep-txid",
                  type: { optional: { buffer: { length: 32 } } },
                },
              ],
            },
          },
          {
            name: "helper-response",
            type: { response: { ok: "uint128", error: "uint128" } },
          },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          withdrawal: TypedAbiArg<
            {
              bitcoinTxid: Uint8Array | null;
              burnHash: Uint8Array;
              burnHeight: number | bigint;
              fee: number | bigint | null;
              outputIndex: number | bigint | null;
              requestId: number | bigint;
              signerBitmap: number | bigint;
              status: boolean;
              sweepTxid: Uint8Array | null;
            },
            "withdrawal"
          >,
          helperResponse: TypedAbiArg<
            Response<number | bigint, number | bigint>,
            "helperResponse"
          >,
        ],
        Response<bigint, bigint>
      >,
      acceptWithdrawalRequest: {
        name: "accept-withdrawal-request",
        access: "public",
        args: [
          { name: "request-id", type: "uint128" },
          { name: "bitcoin-txid", type: { buffer: { length: 32 } } },
          { name: "signer-bitmap", type: "uint128" },
          { name: "output-index", type: "uint128" },
          { name: "fee", type: "uint128" },
          { name: "burn-hash", type: { buffer: { length: 32 } } },
          { name: "burn-height", type: "uint128" },
          { name: "sweep-txid", type: { buffer: { length: 32 } } },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          requestId: TypedAbiArg<number | bigint, "requestId">,
          bitcoinTxid: TypedAbiArg<Uint8Array, "bitcoinTxid">,
          signerBitmap: TypedAbiArg<number | bigint, "signerBitmap">,
          outputIndex: TypedAbiArg<number | bigint, "outputIndex">,
          fee: TypedAbiArg<number | bigint, "fee">,
          burnHash: TypedAbiArg<Uint8Array, "burnHash">,
          burnHeight: TypedAbiArg<number | bigint, "burnHeight">,
          sweepTxid: TypedAbiArg<Uint8Array, "sweepTxid">,
        ],
        Response<boolean, bigint>
      >,
      completeWithdrawals: {
        name: "complete-withdrawals",
        access: "public",
        args: [
          {
            name: "withdrawals",
            type: {
              list: {
                type: {
                  tuple: [
                    {
                      name: "bitcoin-txid",
                      type: { optional: { buffer: { length: 32 } } },
                    },
                    { name: "burn-hash", type: { buffer: { length: 32 } } },
                    { name: "burn-height", type: "uint128" },
                    { name: "fee", type: { optional: "uint128" } },
                    { name: "output-index", type: { optional: "uint128" } },
                    { name: "request-id", type: "uint128" },
                    { name: "signer-bitmap", type: "uint128" },
                    { name: "status", type: "bool" },
                    {
                      name: "sweep-txid",
                      type: { optional: { buffer: { length: 32 } } },
                    },
                  ],
                },
                length: 600,
              },
            },
          },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          withdrawals: TypedAbiArg<
            {
              bitcoinTxid: Uint8Array | null;
              burnHash: Uint8Array;
              burnHeight: number | bigint;
              fee: number | bigint | null;
              outputIndex: number | bigint | null;
              requestId: number | bigint;
              signerBitmap: number | bigint;
              status: boolean;
              sweepTxid: Uint8Array | null;
            }[],
            "withdrawals"
          >,
        ],
        Response<bigint, bigint>
      >,
      initiateWithdrawalRequest: {
        name: "initiate-withdrawal-request",
        access: "public",
        args: [
          { name: "amount", type: "uint128" },
          {
            name: "recipient",
            type: {
              tuple: [
                { name: "hashbytes", type: { buffer: { length: 32 } } },
                { name: "version", type: { buffer: { length: 1 } } },
              ],
            },
          },
          { name: "max-fee", type: "uint128" },
        ],
        outputs: { type: { response: { ok: "uint128", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          amount: TypedAbiArg<number | bigint, "amount">,
          recipient: TypedAbiArg<
            {
              hashbytes: Uint8Array;
              version: Uint8Array;
            },
            "recipient"
          >,
          maxFee: TypedAbiArg<number | bigint, "maxFee">,
        ],
        Response<bigint, bigint>
      >,
      rejectWithdrawalRequest: {
        name: "reject-withdrawal-request",
        access: "public",
        args: [
          { name: "request-id", type: "uint128" },
          { name: "signer-bitmap", type: "uint128" },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          requestId: TypedAbiArg<number | bigint, "requestId">,
          signerBitmap: TypedAbiArg<number | bigint, "signerBitmap">,
        ],
        Response<boolean, bigint>
      >,
      getBurnHeader: {
        name: "get-burn-header",
        access: "read_only",
        args: [{ name: "height", type: "uint128" }],
        outputs: { type: { optional: { buffer: { length: 32 } } } },
      } as TypedAbiFunction<
        [height: TypedAbiArg<number | bigint, "height">],
        Uint8Array | null
      >,
      validateRecipient: {
        name: "validate-recipient",
        access: "read_only",
        args: [
          {
            name: "recipient",
            type: {
              tuple: [
                { name: "hashbytes", type: { buffer: { length: 32 } } },
                { name: "version", type: { buffer: { length: 1 } } },
              ],
            },
          },
        ],
        outputs: { type: { response: { ok: "bool", error: "uint128" } } },
      } as TypedAbiFunction<
        [
          recipient: TypedAbiArg<
            {
              hashbytes: Uint8Array;
              version: Uint8Array;
            },
            "recipient"
          >,
        ],
        Response<boolean, bigint>
      >,
    },
    maps: {},
    variables: {
      DUST_LIMIT: {
        name: "DUST_LIMIT",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      ERR_ALREADY_PROCESSED: {
        name: "ERR_ALREADY_PROCESSED",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_DUST_LIMIT: {
        name: "ERR_DUST_LIMIT",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_FEE_TOO_HIGH: {
        name: "ERR_FEE_TOO_HIGH",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_ADDR_HASHBYTES: {
        name: "ERR_INVALID_ADDR_HASHBYTES",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_ADDR_VERSION: {
        name: "ERR_INVALID_ADDR_VERSION",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_BURN_HASH: {
        name: "ERR_INVALID_BURN_HASH",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_CALLER: {
        name: "ERR_INVALID_CALLER",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_INVALID_REQUEST: {
        name: "ERR_INVALID_REQUEST",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_WITHDRAWAL_INDEX: {
        name: "ERR_WITHDRAWAL_INDEX",
        type: {
          response: {
            ok: "none",
            error: "uint128",
          },
        },
        access: "constant",
      } as TypedAbiVariable<Response<null, bigint>>,
      ERR_WITHDRAWAL_INDEX_PREFIX: {
        name: "ERR_WITHDRAWAL_INDEX_PREFIX",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      MAX_ADDRESS_VERSION: {
        name: "MAX_ADDRESS_VERSION",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      mAX_ADDRESS_VERSION_BUFF_20: {
        name: "MAX_ADDRESS_VERSION_BUFF_20",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      mAX_ADDRESS_VERSION_BUFF_32: {
        name: "MAX_ADDRESS_VERSION_BUFF_32",
        type: "uint128",
        access: "constant",
      } as TypedAbiVariable<bigint>,
      withdrawRole: {
        name: "withdraw-role",
        type: {
          buffer: {
            length: 1,
          },
        },
        access: "constant",
      } as TypedAbiVariable<Uint8Array>,
    },
    constants: {
      DUST_LIMIT: 546n,
      ERR_ALREADY_PROCESSED: {
        isOk: false,
        value: 505n,
      },
      ERR_DUST_LIMIT: {
        isOk: false,
        value: 502n,
      },
      ERR_FEE_TOO_HIGH: {
        isOk: false,
        value: 506n,
      },
      ERR_INVALID_ADDR_HASHBYTES: {
        isOk: false,
        value: 501n,
      },
      ERR_INVALID_ADDR_VERSION: {
        isOk: false,
        value: 500n,
      },
      ERR_INVALID_BURN_HASH: {
        isOk: false,
        value: 508n,
      },
      ERR_INVALID_CALLER: {
        isOk: false,
        value: 504n,
      },
      ERR_INVALID_REQUEST: {
        isOk: false,
        value: 503n,
      },
      ERR_WITHDRAWAL_INDEX: {
        isOk: false,
        value: 507n,
      },
      ERR_WITHDRAWAL_INDEX_PREFIX: 507n,
      MAX_ADDRESS_VERSION: 6n,
      mAX_ADDRESS_VERSION_BUFF_20: 4n,
      mAX_ADDRESS_VERSION_BUFF_32: 6n,
      withdrawRole: Uint8Array.from([2]),
    },
    non_fungible_tokens: [],
    fungible_tokens: [],
    epoch: "Epoch30",
    clarity_version: "Clarity3",
    contractName: "sbtc-withdrawal",
  },
} as const;

export const accounts = {
  deployer: {
    address: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039",
    balance: "100000000000000",
  },
  faucet: {
    address: "STNHKEPYEPJ8ET55ZZ0M5A34J0R3N5FM2CMMMAZ6",
    balance: "100000000000000",
  },
  wallet_1: {
    address: "ST1YEHRRYJ4GF9CYBFFN0ZVCXX1APSBEEQ5KEDN7M",
    balance: "100000000000000",
  },
  wallet_2: {
    address: "ST1WNJTS9JM1JYGK758B10DBAMBZ0K23ADP392SBV",
    balance: "100000000000000",
  },
  wallet_3: {
    address: "ST1MDWBDVDGAANEH9001HGXQA6XRNK7PX7A7X8M6R",
    balance: "100000000000000",
  },
} as const;

export const identifiers = {
  sbtcBitcoin: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-bitcoin",
  sbtcBootstrapSigners:
    "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-bootstrap-signers",
  sbtcDeposit: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-deposit",
  sbtcDepositUpdateTest:
    "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-deposit-update-test",
  sbtcRegistry: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-registry",
  sbtcSettlement: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-settlement",
  sbtcSettlementDeposit:
    "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-settlement-deposit",
  sbtcSettlementWithdrawal:
    "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-settlement-withdrawal",
  sbtcToken: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-token",
  sbtcTokenTest: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-token-test",
  sbtcWithdrawal: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-withdrawal",
} as const;

export const simnet = {
  accounts,
  contracts,
  identifiers,
} as const;

export const deployments = {
  sbtcBitcoin: {
    devnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-bitcoin",
    simnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-bitcoin",
    testnet: null,
    mainnet: null,
  },
  sbtcBootstrapSigners: {
    devnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-bootstrap-signers",
    simnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-bootstrap-signers",
    testnet: null,
    mainnet: null,
  },
  sbtcDeposit: {
    devnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-deposit",
    simnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-deposit",
    testnet: null,
    mainnet: null,
  },
  sbtcDepositUpdateTest: {
    devnet:
      "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-deposit-update-test",
    simnet:
      "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-deposit-update-test",
    testnet: null,
    mainnet: null,
  },
  sbtcRegistry: {
    devnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-registry",
    simnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-registry",
    testnet: null,
    mainnet: null,
  },
  sbtcSettlement: {
    devnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-settlement",
    simnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-settlement",
    testnet: null,
    mainnet: null,
  },
  sbtcSettlementDeposit: {
    devnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-settlement-deposit",
    simnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-settlement-deposit",
    testnet: null,
    mainnet: null,
  },
  sbtcSettlementWithdrawal: {
    devnet:
      "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-settlement-withdrawal",
    simnet:
      "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-settlement-withdrawal",
    testnet: null,
    mainnet: null,
  },
  sbtcToken: {
    devnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-token",
    simnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-token",
    testnet: null,
    mainnet: null,
  },
  sbtcTokenTest: {
    devnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-token-test",
    simnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-token-test",
    testnet: null,
    mainnet: null,
  },
  sbtcWithdrawal: {
    devnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-withdrawal",
    simnet: "ST2SBXRBJJTH7GV5J93HJ62W2NRRQ46XYBK92Y039.sbtc-withdrawal",
    testnet: null,
    mainnet: null,
  },
} as const;

export const project = {
  contracts,
  deployments,
} as const;
