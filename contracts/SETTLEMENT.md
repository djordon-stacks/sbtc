# sBTC settlement contracts

These contracts replace the signer principal's authority over sBTC. Each
sweep commits, in its `OP_RETURN`, to everything Stacks should do because
of it. Anyone can submit the sweep with its settlement data to
`sbtc-settlement`, which checks it against Bitcoin, charges each request
an even share of the sweep's fee, mints deposits, accepts withdrawals,
rejects expired withdrawal requests and applies admin actions in one
call. Anyone can also reject an expired withdrawal request.

The contracts are Clarity 6, which adds `verify-merkle-proof`, so they
can only be deployed once Stacks is in epoch 4.0.

## Contracts

| Contract                     | Registry role       | Purpose                                                         |
| ---------------------------- | ------------------- | --------------------------------------------------------------- |
| `sbtc-bitcoin`               | none                | Read-only Bitcoin header, merkle proof and transaction parsing. |
| `sbtc-settlement`            | governance (`0x00`) | `settle`, `reject`, admin actions and the settlement state.     |
| `sbtc-settlement-deposit`    | deposit (`0x01`)    | Mints deposits, callable only by the governance contract.       |
| `sbtc-settlement-withdrawal` | withdrawal (`0x02`) | Users start withdrawals here; the rest only by governance.      |

The registry gives each contract one role, so the work is split across
three contracts that hold roles. `sbtc-settlement-deposit` and
`sbtc-settlement-withdrawal` accept protocol calls only when
`contract-caller` is the registry's current governance contract
(`get-active-protocol 0x00`).

## Byte order

Every txid and block hash at a contract interface is in the order Stacks
uses today: the reverse of the bytes that Bitcoin hashes, which is the
order Bitcoin displays. The contracts reverse them where they compare
against raw transaction or header bytes.

## The sweep layout

- Input 0 spends the signers' UTXO.
- Input `i + 1` spends deposit `i` of the settlement data.
- Output 0 is the new signers' UTXO.
- Output 1 is the `OP_RETURN` commitment.
- Output `i + 2` pays withdrawal `i` of the settlement data.

The transaction has exactly `1 + len(deposits)` inputs and
`2 + len(withdrawals)` outputs.

The parser in `sbtc-bitcoin` also requires every scriptSig and output
script to be at most 128 bytes, varints in their shortest encoding, and
no bytes after the locktime. Sweep inputs have empty scriptSigs and the
longest sweep output script is the commitment, at most 83 bytes, so these
limits only rule out transactions that are not sweeps.

## The commitment

Output 1's script is an `OP_RETURN` with one push of at most 80 bytes:

```text
0x6a <push> <2 magic bytes> 0x03 <position> <count> <32-byte commitment> <withdrawal IDs>
```

`<position>` and `<count>` are one byte each: the sweep's position in its
package, starting at 0, and the number of sweeps in the package, at most 25. The contract reads them from the script, so they are not part of the
settlement data. See packages below.

`<push>` is the data length when the data is at most 75 bytes, and
`0x4c <length>` (`OP_PUSHDATA1`) otherwise. The withdrawal IDs are the
IDs of the withdrawals the sweep pays, in output order, encoded with
idpack as in version 2 sweeps. They let anyone who follows Bitcoin learn
which withdrawals a sweep paid before it settles on Stacks. The contract
does not read them, since the commitment covers the withdrawals, and it
does not check the magic bytes, which depend on the network. Version
`0x03` marks a settlement commitment. The commitment is

```clarity
(sha256 (unwrap-panic (to-consensus-buff? settlement)))
```

where `settlement` has the type

```clarity
{
  deposits: (list 50 {
    txid: (buff 32),
    vout-index: uint,
    amount: uint,
    recipient: principal,
  }),
  withdrawals: (list 100 uint),
  actions: {
    set-roles: (list 3 { role: (buff 1), contract: principal }),
    token-name: (optional (string-ascii 32)),
    token-symbol: (optional (string-ascii 10)),
    token-uri: (optional (optional (string-utf8 256))),
    rotate-keys: (optional {
      new-keys: (list 128 (buff 33)),
      new-aggregate-pubkey: (buff 33),
      new-signature-threshold: uint,
    }),
  },
}
```

- `deposits`: `txid` and `vout-index` are the deposit's outpoint and must
  equal input `i + 1`'s outpoint. `amount` is the outpoint's value.
- `withdrawals`: output `i + 2` pays request `withdrawals[i]`.
- `actions`: see admin actions below.

`sbtc-settlement` exposes `settlement-commitment` and
`read-commitment-script` as read-only functions so that off-chain code can
check its own encoding.

## Packages

The signers build a package of up to 25 chained sweeps from a confirmed
signers' UTXO: the sweep at position 0 spends it, and each later sweep
spends the signers' UTXO of the one before. They pay a request in a
package only while that confirmed UTXO is before the request's deadline,
but a later sweep in the package can confirm after the deadline. If
settling an earlier sweep rejected the request, the requester would get
both the BTC and their sBTC back.

So `sbtc-settlement` stores the last settled sweep's package: its
position, its count and its root height, the confirmation height of the
signers' UTXO that the package's first sweep spent. `get-package` returns
it. `initialize` sets it to a finished package of one, with the starting
UTXO's height as its root height.

A sweep at position 0 has the stored signers' UTXO's height as its root
height, and any other sweep keeps the root height of its package. The
contract does not check that a sweep follows the last one in its
package. Input 0 already chains the sweeps, and the signers write the
position and count in the same transaction as everything else. A new package can start before the
last one ends, since its first sweep and the rest of the last package
spend the same UTXO and only one of them can confirm.

The expiry height is the height that no later sweep can pay a request
from:

- after the last sweep of a package, the next sweep starts a package
  from the stored signers' UTXO, so it is that UTXO's height,
- otherwise the next sweep may be in the same package, so it is the root
  height.

`get-expiry-height` returns it.

## `settle`

```clarity
(define-public (settle
    (header (buff 80))
    (height uint)
    (tx (buff 32768))
    (proof { tx-index: uint, tx-count: uint, hashes: (list 24 (buff 32)) })
    (settlement <settlement type>)))
```

`tx` is the sweep without witness data. `proof` is the merkle branch from
the txid to the header's merkle root, leaf to root, with each hash in the
order Bitcoin hashes it. `tx-index` is the transaction's position in the
block and `tx-count` the number of transactions in the block. Signers get
all three from Bitcoin Core's `gettxoutproof`.

`settle` fails, and changes nothing, if any of these fail:

1. `sbtc-settlement` holds the governance role and has been initialized.
2. `(get-burn-block-info? header-hash height)` equals the reverse of
   `sha256(sha256(header))`.
3. `tx` is not 64 bytes long, is in non-witness format, and
   `verify-merkle-proof` accepts its double SHA-256 with `proof` against
   the header's merkle root. The header does not commit to `tx-count`,
   so the length check is what keeps an inner node of the tree from
   passing as a transaction.
4. Input 0 spends the stored signers' UTXO outpoint.
5. The input and output counts match the layout above.
6. Output 1 holds the commitment to `settlement`.

Then it:

1. Computes the fee each request pays, as in fees below.
2. Calls `complete-deposits` in `sbtc-settlement-deposit`, when the
   sweep has deposits, which mints each deposit whose outpoint is input
   `i + 1`'s outpoint and is not already completed, if its amount is
   more than its fee. Others are skipped.
3. Calls `settle-withdrawals` in `sbtc-settlement-withdrawal`, which:
   1. accepts each withdrawal that passes the rules below, skipping the
      others, which keep their status,
   2. rejects expired requests, as in withdrawals below,
   3. records the fee, when the sweep has requests, which sets the
      minimum max fee of new requests.
4. Applies the admin actions.
5. Stores output 0 as the signers' UTXO, with `height` as its
   confirmation height and its value as its amount, and stores the
   sweep's package.

Each role contract takes all of a sweep's items in one call, checks its
caller once, and mints in one call to the token's `protocol-mint-many`.

`settle` never fails because of a single deposit or withdrawal, since
nothing could move the contract past a sweep it cannot settle.

`settle` checks the header and passes the merkle root and header hash to
the private function `settle-verified`, which does everything else.

### Fees

The settlement data holds no fees: `settle` computes them from the sweep.
The sweep's fee is the stored signers' UTXO amount plus the deposit
amounts, less the values of all of the sweep's outputs, or zero if that
is negative. Each deposit and withdrawal pays an even share of it,
rounded up:

```text
fee = ceil((utxo amount + sum(deposit amounts) - sum(outputs)) / (len(deposits) + len(withdrawals)))
```

This is what the signers' `FeeAssessmentMethod::Even` assesses. A
deposit mints its amount less the fee, and a withdrawal is charged the
fee, capped at its `max-fee`. The cap only matters if the signers paid a
request whose `max-fee` is below the fee. Skipping such a request would
leave it pending, so it would be rejected and refunded after the sweep
paid it.

The contract cannot check the deposit amounts, since a transaction does
not carry the values of the outputs it spends. Anyone can check them
against Bitcoin.

### Events

`settle` prints one event per deposit, withdrawal, rejection, rotation
and role change, and one at the end, all from `sbtc-settlement`. The role
contracts return each item's result for it to print. `result` is
`(ok true)`, or for a deposit or withdrawal `(ok fee)` with the fee
charged, or the `(err code)` that made it skip the item.

| Topic                | Fields                                                                                |
| -------------------- | ------------------------------------------------------------------------------------- |
| `settle-deposit`     | `index`, `txid`, `vout-index`, `amount`, `fee`, `recipient`, `result`                 |
| `settle-withdrawal`  | `index`, `request-id`, `result`                                                       |
| `settle-reject`      | `request-id`, `result`                                                                |
| `settle-rotate-keys` | `new-principal`, `result`, `stx`                                                      |
| `settle-set-role`    | `role`, `contract`, `result`                                                          |
| `settle`             | `sweep-txid`, `burn-hash`, `burn-height`, `fee`, `signers-utxo`, `package`, `actions` |

Skip codes from the role contracts. Those below `u306` and `u509` have
the same values as in `sbtc-deposit` and `sbtc-withdrawal`.

| Code   | Reason                                                          |
| ------ | --------------------------------------------------------------- |
| `u301` | The deposit is already completed.                               |
| `u302` | The deposit's fee is at least its amount.                       |
| `u306` | The deposit outpoint is not input `i + 1`'s outpoint.           |
| `u503` | The withdrawal request does not exist.                          |
| `u505` | The withdrawal request is not pending.                          |
| `u510` | Output `i + 2` does not pay the request's recipient.            |
| `u511` | Output `i + 2` does not pay the request's amount.               |
| `u512` | `height` is not greater than the request's `block-height`.      |

### Costs

Each `contract-call?` costs 3 reads and each map or variable access 1,
so reads are what limit a sweep. With the most a sweep can hold, 50
deposits, 100 withdrawals and 50 rejections, `settle` takes 29% of a
tenure's read count and at most 11% of any other limit, its write count. Each deposit
takes 14 reads, each withdrawal 25 and each rejection 20, nearly all in
the registry and token calls that each item needs.

## Withdrawals

### Requests

`initiate-withdrawal-request` in `sbtc-settlement-withdrawal` takes the
same arguments as in `sbtc-withdrawal`, with two more checks:

- `amount` must be at least `get-min-amount` for the recipient's version:
  Bitcoin Core's dust limit for that output type at its default dust
  relay fee of 3 sats per vbyte, since Bitcoin nodes do not relay
  transactions with dust outputs. Bitcoin Core sets the dust limit with
  `-dustrelayfee`, not `-minrelaytxfee`.
- `max-fee` must be at least `get-min-max-fee`.

| Version              | Output type                      | Minimum amount |
| -------------------- | -------------------------------- | -------------- |
| `0x00`               | P2PKH                            | 546            |
| `0x01` `0x02` `0x03` | P2SH, P2SH-P2WPKH and P2SH-P2WSH | 540            |
| `0x04`               | P2WPKH                           | 294            |
| `0x05` `0x06`        | P2WSH and P2TR                   | 330            |

The minimum max fee is the median of the per-request fees of the last 11
sweeps that had requests, which `settle-withdrawals` records. The list starts as eleven fees of 1,000
sats. `get-recent-sweep-fees` returns it, oldest first.

### Accepting

A request's deadline is its `block-height` plus 24.

`settle` accepts withdrawal `i` when:

- the request exists and is pending,
- output `i + 2`'s script pays the request's recipient,
- output `i + 2`'s value equals the request's amount,
- `height`, where the sweep confirmed, is greater than the request's
  `block-height`.

The deadline is not checked. The signers only pay a request in a package
whose root height is before its deadline, and once a sweep has paid a
request, refusing it would leave it to be rejected and refunded.

Recipient scripts, from the request's `version` and `hashbytes`, as
`recipient-script` in `sbtc-settlement-withdrawal` builds them:

| Version              | Script                      |
| -------------------- | --------------------------- |
| `0x00`               | `76 a9 14 <20 bytes> 88 ac` |
| `0x01` `0x02` `0x03` | `a9 14 <20 bytes> 87`       |
| `0x04`               | `00 14 <20 bytes>`          |
| `0x05`               | `00 20 <32 bytes>`          |
| `0x06`               | `51 20 <32 bytes>`          |

Accepting burns the locked `amount + max-fee`, mints `max-fee - fee` back
to the requester, stores `fee` in `sbtc-settlement-withdrawal`, and
records the acceptance in the registry.

### Rejecting

A request expires once its deadline is at or before the expiry height.
No later sweep can pay it then, because every later sweep's package has
a root height at or after the expiry height.

`sbtc-settlement-withdrawal` keeps the pending requests made through it
in a doubly linked list, oldest first, and removes a request when it is
accepted or rejected. Request IDs and burn heights increase together, so
the list is also in deadline order. `get-oldest-pending-withdrawal` and
`get-pending-request` read it.

Each entry also holds the request's amount, max fee, sender and burn
height, and its recipient's output script, so settling reads nothing
from the registry. Only the contract with the withdrawal role can accept
or reject a request, so the entries are pending in the registry while
`sbtc-settlement-withdrawal` holds the role. A contract that takes the
role and gives it back must not process requests in the list.
Requests made before the hand-off are read from the registry.

After accepting a sweep's withdrawals, `settle` walks the list from the
oldest request and rejects each one that has expired with the sweep's
expiry height. It stops at the first that has not, after a failed
rejection, or after 50 rejections, which keeps `settle` within one
transaction's costs. A sweep that pays a request at its deadline accepts
it before the walk, so the walk never sees it.

`reject (request-id uint)` can be called by anyone. It succeeds when the
request is pending and its deadline is at or before the expiry height. It is for requests made before the hand-off, which
are not in the list, and for any that a sweep left past its 50.

Rejecting unlocks the requester's sBTC and records the rejection in the
registry.

A request can never be both paid and rejected, because sweeps settle in
chain order, each spends the UTXO the previous one created, and a request
is only rejected once no later sweep's package can pay it.

### Reading requests without events

`sbtc-settlement-withdrawal` stores the Stacks block height of each
request made through it and the fee of each request it accepts. Its
read-only `get-withdrawal-request` returns the registry's request with:

- `request-id`,
- `stacks-block-height`, the height of the block that holds the request,
- `stacks-block-id`, that block's index block hash, from
  `get-stacks-block-info? id-header-hash`,
- `bitcoin-block-hash`, the header hash of the burn block at the
  request's `block-height`, and `bitcoin-block-height`, that height,
- `fee`, what the request paid on Bitcoin, `none` until it is accepted.

Clarity learns a block's ID only once the block has a child, so
`stacks-block-id` is `none` when read at the request's own block. Read at
a chain tip, the result describes the request on that tip's fork. Request
IDs repeat across forks, but a request ID and block ID pair does not.
Requests made before the hand-off have no stored height, and requests
accepted before it have no stored fee.

## Deposit fees

`sbtc-settlement-deposit` stores the `fee` of each deposit it completes.
Its read-only `get-completed-deposit` returns the registry's completed
deposit, whose `amount` is the minted amount, with `fee`, which is `none`
for deposits completed before the hand-off. A deposit can mint as little
as one sat.

## Admin actions

Applied in this order:

1. `token-name`, `token-symbol` and `token-uri`, when present, through the
   token's `protocol-set-*` functions.
2. `rotate-keys`, when present, through the registry's `rotate-keys`.
3. Each entry of `set-roles` whose role is not governance, through the
   registry's `update-protocol-contract`.
4. The governance entry of `set-roles`, if any, last, because
   `sbtc-settlement` loses the right to change roles once it is applied.

A role change that the registry refuses, such as a second governance
entry, is skipped and shows in its `settle-set-role` event.

After the handoff only `sbtc-settlement` can rotate the registry's keys,
so a signer-set rotation is a `rotate-keys` action. The new signer
principal is `sbtc-bootstrap-signers.pubkeys-to-principal` of the new
keys and threshold. The rotation is skipped, with `(ok false)` in its
`settle-rotate-keys` event, when the registry already holds the new keys
and threshold, so every sweep of a package can carry it. It is also
skipped when the set has fewer than two keys or a threshold that is not
more than half of them and at most all of them, and a rotation that the
registry refuses, such as one that reuses an aggregate key, shows its
error in the event. When the registry's signer principal sent the `settle`
transaction that applies the rotation, its whole STX balance moves to the
new signer principal, and `stx` in the event is the amount moved.

A contract that loses the governance role can no longer settle. Its
successor reads `get-signers-utxo` to take over the signers' UTXO, its
confirmation height and amount, and `get-package` to take over the last
sweep's package.

## Initialization

```clarity
(define-public (initialize
    (utxo { txid: (buff 32), vout: uint, height: uint, amount: uint })))
```

`initialize` sets the starting signers' UTXO, its confirmation height and
amount. Only the registry's current signer principal, as
`tx-sender`, can call it, once. The handoff is:

1. The signer principal calls `sbtc-settlement.initialize`.
2. The signer principal calls `sbtc-bootstrap-signers.update-protocol-contract-wrapper`
   for the deposit role, then the withdrawal role, then the governance
   role.

After step 2 no Stacks principal has authority over sBTC.

## Errors and panics

The contracts return errors with `try!` and `unwrap!`. They use
`unwrap-panic` in two cases:

1. In functions that do not return a response, such as fold steps, where
   the types guarantee success. For example, a fold over at most 50
   deposits appends at most 50 results to a list of 50.
2. After a write in a function whose errors the caller skips rather than
   returns. Accepting a withdrawal burns the locked sBTC and then records
   the acceptance in the registry. An error from the registry would skip
   the request but keep the burn, so a panic aborts the transaction
   instead. The burn shows that the contract holds the withdrawal role,
   which is the registry's only check, so the panic cannot happen.
