# Ledger sBTC v2 deposit reclaim

Manual regtest harness for creating an sBTC v2 deposit that the local signer
set cannot sweep, then reclaiming it with a Ledger after its relative timelock
expires.

The Taproot output uses the sBTC v2 internal key—the `/0/0` child of the
BIP-341 NUMS xpub with a zero chain code—and two script leaves:

```text
and_v(v:sha256(deposit-data-commitment),multi_a(2,signer-1,signer-2,signer-3))
and_v(v:older(reclaim-delay),pk(ledger-key))
```

The signing keys are derived from the three development signer keys in
`docker/docker-compose.yml`, using the same `/0/0` derivation as the `sbtc`
crate. This is the normal local 2-of-3 signer set. The request is committed
and registered with a default maximum fee of zero, so it cannot meet the
signers' positive minimum transaction fee and will not be swept. The reclaim
leaf is controlled by the Ledger account at `m/86'/1'/0'/0/0`. The change and
address indexes must remain zero because BIP-388 applies the same pair to the
NUMS key and every signer xpub in the policy.

This is development tooling. Its signer defaults deliberately match the
public, insecure keys in the repository's local Docker environment; do not use
them on any public network.

The Ledger Bitcoin app permits at most 15 keys in one wallet policy. This
policy uses one NUMS key and one Ledger reclaim key in addition to the signer
keys, so this approach supports at most 13 signers. The local three-signer set
is comfortably below that device limit; the sBTC protocol itself still permits
larger signer sets.

## Prerequisites

1. Start the local environment with Bitcoin Core and Emily exposed on their
   normal ports.
2. Connect and unlock a Ledger, then open a Bitcoin app with Taproot Miniscript
   wallet-policy support.
3. From the repository root, run `pnpm install`.

The workspace explicitly allows `node-hid`'s native install script. If
`node_modules` was installed before this tool was added, build the binding once:

```bash
pnpm --dir ledger-v2-deposit-reclaim rebuild node-hid
```

The default Bitcoin RPC endpoint is the development depositor wallet at
`http://devnet:devnet@127.0.0.1:18442/wallet/depositor`. Emily defaults to
`http://127.0.0.1:3031` with API key `testApiKey`. Both can be overridden with
`BITCOIN_RPC_URL`, `EMILY_URL`, and `EMILY_API_KEY`.

## Create and register the deposit

```bash
pnpm --dir ledger-v2-deposit-reclaim deposit -- \
  --amount 100000 \
  --recipient ST3497E9JFQ7KB9VEHAZRWYKF3296WQZEXBPXG193 \
  --max-fee 0 \
  --lock-time 10
```

Confirm the wallet policy and address on the Ledger. The Bitcoin Test app
displays the address with testnet's `tb1` prefix, while
the local Bitcoin Core node uses regtest's `bcrt1` prefix. The utility verifies
that both addresses encode the same scriptPubKey and funds the `bcrt1` form.

The command then:

1. funds the equivalent regtest address from Bitcoin Core;
2. finds the deposit output in the resulting transaction;
3. submits the v2 request to Emily; and
4. writes the policy HMAC, scripts, transaction, and outpoint to
   `v2-deposit-wallet.json`.

The deposit needs to be mined before its relative reclaim delay starts. The
normal development miner should do this automatically.

## Reclaim

Once the deposit has at least `lock-time` confirmations:

```bash
pnpm --dir ledger-v2-deposit-reclaim reclaim -- --fee 1000
```

By default, the destination is a fresh address from the Bitcoin Core depositor
wallet. Pass `--to bcrt1...` to use another regtest address. Confirm the spend
on the Ledger; the command finalizes the reclaim script-path witness and
broadcasts the transaction through Bitcoin Core.

Useful optional deposit arguments are `--max-fee`, `--lock-time`,
`--bitcoin-rpc`, `--emily-url`, and `--emily-api-key`. The corresponding
environment variables are convenient when repeatedly using a non-default local
setup. A positive `--max-fee` may make the deposit eligible for a signer sweep;
leave it at zero when testing the Ledger reclaim path.
