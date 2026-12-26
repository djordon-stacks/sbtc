# sBTC settlement contracts

These contracts take minting and withdrawal processing away from the
signer principal. Each sweep commits, in its `OP_RETURN`, to the deposits
it mints and the withdrawals it pays. Anyone can submit the sweep with
its settlement data to `sbtc-settlement`, which checks it against
Bitcoin, charges each request an even share of the sweep's fee, mints
deposits, accepts withdrawals and rejects expired withdrawal requests in
one call. Anyone can also reject an expired withdrawal request.

Admin actions remain explicit multisig contract calls. The signers move
the protocol over with one call to `activate`, which gives the settlement
contracts the deposit, withdrawal and governance roles. From then on
`sbtc-settlement` rotates keys and changes roles through the registry.

Once `sbtc-settlement` is active, the signers rotate keys through its
`rotate-keys` instead of `rotate-keys-wrapper`, with the configured signer
set and threshold. The contract assigns each successful rotation the next
key-set number. The registry's opaque aggregate-key is
`0xff` followed by the Bitcoin tip hash when the call executes; a second
call in the same Bitcoin block fails the registry's replay check.

The contracts track the signers' UTXO by outpoint only. They do not care
which keys lock it.

The contracts are Clarity 6, which adds `verify-merkle-proof`, so they
can only be deployed once Stacks is in epoch 4.0.

## Contracts

| Contract                     | Registry role       | Purpose                                                           |
| ---------------------------- | ------------------- | ----------------------------------------------------------------- |
| `sbtc-bitcoin`               | none                | Read-only Bitcoin header, merkle proof and transaction parsing.   |
| `sbtc-settlement`            | governance (`0x00`) | `activate`, `settle`, `reject`, admin calls and settlement state. |
| `sbtc-settlement-deposit`    | deposit (`0x01`)    | Mints deposits, callable only by `sbtc-settlement`.               |
| `sbtc-settlement-withdrawal` | withdrawal (`0x02`) | Users start withdrawals here; the rest only by `sbtc-settlement`. |

The registry gives each contract one role, so the work is split across
three contracts that hold roles. `sbtc-settlement-deposit` and
`sbtc-settlement-withdrawal` accept protocol calls only when
`contract-caller` is `sbtc-settlement`.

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
`2 + len(withdrawals)` outputs. Its locktime is the height of the Bitcoin
chain tip that the signers signed it at. See expiry height below.

The parser in `sbtc-bitcoin` also requires every scriptSig and output
script to be at most 128 bytes, varints in their shortest encoding, and
no bytes after the locktime. Sweep inputs have empty scriptSigs and the
longest sweep output script is the commitment, at most 83 bytes, so these
limits only rule out transactions that are not sweeps.

## The commitment

Output 1's script is an `OP_RETURN` with one push of at most 80 bytes:

```text
0x6a <push> <2 magic bytes> 0x03 <32-byte commitment> <withdrawal IDs>
```

`<push>` is the data length when the data is at most 75 bytes, and
`0x4c <length>` (`OP_PUSHDATA1`) otherwise. The withdrawal IDs are the
IDs of the withdrawals the sweep pays, in output order, encoded with
idpack as in version 2 sweeps. They let anyone who follows Bitcoin learn
which withdrawals a sweep paid before it settles on Stacks. The contract
does not read them, since the commitment covers the withdrawals, and it
does not check the magic bytes, which depend on the network. Version
`0x03` marks a settlement commitment. The commitment is the SHA-256 of
`(to-consensus-buff? settlement)`, where `settlement` has the type

```clarity
{
  deposits: (list 50 {
    txid: (buff 32),
    vout-index: uint,
    amount: uint,
    recipient: principal,
  }),
  withdrawals: (list 100 uint),
}
```

- `deposits`: `txid` and `vout-index` are the deposit's outpoint and must
  equal input `i + 1`'s outpoint. `amount` is the outpoint's value.
- `withdrawals`: output `i + 2` pays request `withdrawals[i]`.

The sweep's inputs identify the deposit outpoints, their prevouts give the
deposit amounts, and its `OP_RETURN` encodes the withdrawal IDs. A v2
deposit script commits to the recipient by hash, so the recipients come
from the deposit requests. A signer that does not have a deposit's request
gets it from Emily, and checks its scripts and recipient against the
output that the sweep spends. The signers check the settlement-data hash
against the sweep's `OP_RETURN` commitment before submitting `settle`.

`sbtc-settlement` exposes `settlement-commitment` and
`read-commitment-script` as read-only functions so that off-chain code can
check its own encoding.

## Expiry height

A withdrawal request must not be rejected while a sweep that pays it can
still confirm, or the requester would get both the BTC and their sBTC
back. The contract cannot see which sweeps are signed, and heights at which
sweeps confirm do not tell it either: a Bitcoin reorg can confirm the same
signed sweep in a later block. So it goes by the height that a sweep was
signed at, which is its locktime. That is part of the sweep, so a reorg
does not change it.

`sbtc-settlement` stores the locktime of the last sweep it settled as the
expiry height, and rejects a request only when its deadline is before that.
`get-expiry-height` returns it, and it is zero until the first `settle`.
No later sweep pays a rejected request:

- The signers pay a request only while the chain tip is at or before its
  deadline, so a sweep that pays it has a locktime at or before the
  deadline.
- Locktimes never decrease from one sweep to the next. The signers build a
  package of up to 25 chained sweeps at one chain tip, so these have the
  same locktime. They start a package only from a confirmed sweep, and
  Bitcoin confirms a sweep only above its locktime.

Bitcoin enforces the locktime because the sweep's inputs do not have the
maximum sequence number. The signers rebuild every sweep from their own
chain tip before they sign it, so one honest signer among those that sign
a sweep is enough for its locktime to be right.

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

1. `activate` has been called, and `sbtc-settlement-deposit` and
   `sbtc-settlement-withdrawal` hold the deposit and withdrawal roles
   (`is-active`). Checking both roles first means a request is never
   skipped because a role moved away.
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
4. Stores output 0 as the signers' UTXO, with `height` as its
   confirmation height and its value as its amount, and the sweep's
   locktime as the expiry height.

Each role contract takes all of a sweep's items in one call, checks its
caller once, and mints in one call to the token's `protocol-mint-many`.

`settle` never fails because of a single deposit or withdrawal, since
only `set-signers-utxo` can move the contract past a sweep it cannot
settle.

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

`settle` prints one event per deposit, withdrawal and rejection, and one
at the end, all from `sbtc-settlement`. The role
contracts return each item's result for it to print. `result` is
`(ok true)`, or for a deposit or withdrawal `(ok fee)` with the fee
charged, or the `(err code)` that made it skip the item. `activate` and
`set-signers-utxo` both print the `set-signers-utxo` event.

| Topic               | Fields                                                                           |
| ------------------- | -------------------------------------------------------------------------------- |
| `settle-deposit`    | `index`, `txid`, `vout-index`, `amount`, `recipient`, `result`                   |
| `settle-withdrawal` | `index`, `request-id`, `result`                                                  |
| `settle-reject`     | `request-id`, `result`                                                           |
| `settle`            | `sweep-txid`, `burn-hash`, `burn-height`, `fee`, `signers-utxo`, `expiry-height` |
| `set-signers-utxo`  | `signers-utxo`                                                                   |

Skip codes from the role contracts. Those below `u306` and `u509` have
the same values as in `sbtc-deposit` and `sbtc-withdrawal`.

| Code   | Reason                                                     |
| ------ | ---------------------------------------------------------- |
| `u301` | The deposit is already completed.                          |
| `u302` | The deposit's fee is at least its amount.                  |
| `u306` | The deposit outpoint is not input `i + 1`'s outpoint.      |
| `u503` | The withdrawal request does not exist.                     |
| `u505` | The withdrawal request is not pending.                     |
| `u510` | Output `i + 2` does not pay the request's recipient.       |
| `u511` | Output `i + 2` does not pay the request's amount.          |
| `u512` | `height` is not greater than the request's `block-height`. |

### Costs

Each `contract-call?` costs 3 reads and each map or variable access 1,
so reads are what limit a sweep. With the most a sweep can hold, 50
deposits, 100 withdrawals and 50 rejections, `settle` takes 29% of a
tenure's read count. The next highest is its write count, at 11%. Each
deposit takes 14 reads, each withdrawal 25 and each rejection 20, nearly
all in the registry and token calls that each item needs.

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
| `0x05` `0x06` `0x07` | P2WSH, P2TR and P2MR             | 330            |

The minimum max fee is the median of the per-request fees of the last 11
sweeps that had requests, which `settle-withdrawals` records. The list
starts as eleven fees of 1,000 sats. `get-recent-sweep-fees` returns it,
oldest first.

### Withdrawal recipient blocklist

The blocklist holds the output scripts of blocked addresses. A withdrawal
is blocked when the list holds the script that `recipient-script` builds
for its recipient. Recipients with different versions can have the same
script: P2SH, P2SH-P2WPKH and P2SH-P2WSH recipients with the same hash all
pay `a9 14 <hash> 87`, which is one Bitcoin address. Keying the list by
script blocks all of them at once.

The current registry signer principal calls `update-blocked-recipients` with
script additions, removals, and the Bitcoin block height through which
the list was checked. Scripts are at most 34 bytes, the longest script a
recipient can have, and are stored as given: a script that no recipient
has blocks nothing. The call applies both sets atomically, removing first
and then adding. Duplicate additions and removals are harmless. An empty
update records that the signers checked a newer Bitcoin height and found
no difference. The submitted height must not precede the stored height or
exceed the current burn height, and must be above zero.
`get-blocklist-bitcoin-height` returns the last checked height, and zero
before the first update.

The first withdrawal request made after the first update, and its Bitcoin
height, are recorded once. `get-first-screened-request` returns them. The
blocklist screened that request and every later one, so the signers do not
vote on them; earlier requests still need votes.

The scripts form a doubly linked list, in the order they were added.
`get-blocked-recipients` returns up to 100 scripts and the first unvisited
script as its next cursor.
Signers pass the same Stacks block ID as the read-only call's chain tip for
every page, as in spox, to obtain a consistent snapshot. They compare that
snapshot against the scripts of the addresses on their current Bitcoin
blocklist, skipping addresses whose script is longer than 34 bytes, and
only submit a delta when one exists, or an empty update to record a newer checked height.
The initial list should be loaded before this contract takes the withdrawal
role.

`is-blocked-recipient` checks whether the list holds the recipient's
script. A blocked recipient, in any version with that script, cannot be
used for a new withdrawal request; requests created before the update
are unaffected. Signer submission of updates is not enabled yet.

### Accepting

A request's deadline is its `block-height` plus 24: the last chain tip
height at which the signers sign a sweep that pays it.

`settle` accepts withdrawal `i` when:

- the request exists and is pending,
- output `i + 2`'s script pays the request's recipient,
- output `i + 2`'s value equals the request's amount,
- `height`, where the sweep confirmed, is greater than the request's
  `block-height`.

The deadline is not checked. A sweep signed at or before the deadline can
confirm after it, and once a sweep has paid a request, refusing it would
leave it to be rejected and refunded.

Recipient scripts, from the request's `version` and `hashbytes`, as
`recipient-script` in `sbtc-settlement-withdrawal` builds them:

| Version              | Script                      |
| -------------------- | --------------------------- |
| `0x00`               | `76 a9 14 <20 bytes> 88 ac` |
| `0x01` `0x02` `0x03` | `a9 14 <20 bytes> 87`       |
| `0x04`               | `00 14 <20 bytes>`          |
| `0x05`               | `00 20 <32 bytes>`          |
| `0x06`               | `51 20 <32 bytes>`          |
| `0x07`               | `52 20 <32 bytes>`          |

Accepting burns the locked `amount + max-fee`, mints `max-fee - fee` back
to the requester, stores `fee` in `sbtc-settlement-withdrawal`, and
records the acceptance in the registry.

### Rejecting

A request expires once its deadline is before the expiry height. No
later sweep can pay it then, as in expiry height above. So an expired
request is refunded once a sweep that was signed after its deadline
settles. The signers make no sweep without a request to service, so that
can take a while when there are no other requests.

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
Requests made before activation are read from the registry.

After accepting a sweep's withdrawals, `settle` walks the list from the
oldest request and rejects each one that has expired with the sweep's
expiry height. It stops at the first that has not, after a failed
rejection, or after 50 rejections, which keeps `settle` within one
transaction's costs. A sweep that pays a request after its deadline
accepts it before the walk, so the walk never sees it.

`reject (request-id uint)` can be called by anyone. It succeeds when the
request is pending and its deadline is before the expiry height. It is
for requests made before activation, which are not in the list, and
for any that a sweep left past its 50.

Rejecting unlocks the requester's sBTC and records the rejection in the
registry.

A request can never be both paid and rejected, because sweeps settle in
chain order, each spends the UTXO the previous one created, and a request
is only rejected once no later sweep can pay it.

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
Requests made before activation have no stored height, and requests
accepted before it have no stored fee.

## Deposit fees

`sbtc-settlement-deposit` stores the `fee` of each deposit it completes.
Its read-only `get-completed-deposit` returns the registry's completed
deposit, whose `amount` is the minted amount, with `fee`, which is `none`
for deposits completed before activation. A deposit can mint as little
as one sat.

## Admin actions

The registry's signer principal keeps its authority over the protocol,
and uses it through explicit contract calls rather than sweeps:

- `sbtc-settlement.update-protocol-contract` moves a role to another
  contract after activation.
- `sbtc-settlement.rotate-keys` rotates the registry's signer set
  and assigns the next key-set number. The contract derives the Stacks
  principal from the sorted public keys and threshold, and atomically transfers
  the old principal's remaining STX to it when the principal changes. The
  signers stop recovering STX from old principals with separate transfers
  after activation. The contract uses the execution Bitcoin tip
  as the registry key.
- `sbtc-settlement.activate` moves the protocol to the settlement contracts.
- `sbtc-settlement.set-signers-utxo` replaces the signers' UTXO, for recovery.
- `sbtc-settlement.set-token-name`, `set-token-symbol`, and `set-token-uri`
  update token metadata through the token contract's governance functions.

Each metadata call requires the registry's current signer principal as
`tx-sender`. The token contract also requires `sbtc-settlement` to hold the
governance role.

A successor to `sbtc-settlement` reads `get-signers-utxo` to take over the
signers' UTXO, its confirmation height and amount, and
`get-expiry-height` to take over the expiry height. Once the deposit or withdrawal role
moves away, `settle` fails until a successor takes over.

## Activation

```clarity
(define-public (activate
    (utxo { txid: (buff 32), vout: uint, height: uint, amount: uint })
    (burn-hash (buff 32))))
```

`activate` moves the deposit, withdrawal and governance roles to the
settlement contracts, and starts `sbtc-settlement` at a confirmed signers'
UTXO, with its confirmation height and amount. Only the registry's current
signer principal, as `tx-sender`, can call it, and only once.

The registry has one holder for each role, so the original contracts
cannot mint a deposit or accept a withdrawal after `activate`, and
`sbtc-settlement` can only settle settlement sweeps. The signers move over
in this order, with two heights from `[signer.settlement]`:

1. They deploy the contracts as soon as `[signer.settlement]` is
   configured. The coordinator tries in every Bitcoin block until all of
   them are deployed.
2. From `sweep_height`, every new sweep is a settlement sweep, with version
   3 in its `OP_RETURN`. The original contracts complete them like any
   other sweep.
3. From `activation_height`, the coordinator calls `activate`. It starts
   after the last settlement sweep for which the original contracts have
   completed every request up to there. It tries in every Bitcoin block
   until there is one and the call confirms.
4. In every Bitcoin block after that, the coordinator calls `settle` for
   each confirmed sweep that is not settled, in chain order and up to 25 at
   a time.

Sweeps never pause for this, and `activate` does not wait for the newest
ones. When it confirms, the original contracts may have completed some of
the requests in the sweeps after its UTXO. `settle` skips those and
completes the rest. Only a request in a sweep of an earlier kind, or in the
first settlement sweep, holds up `activate`. The original contracts keep
the roles until it is completed.

### Sweeps that can still confirm

A signed sweep can confirm until its inputs are spent, even after it was
replaced in the mempool. No contract could complete a sweep of an earlier
kind that confirms after `activate`. None can, because a settlement sweep
created the UTXO that `activate` starts from. Bitcoin only confirms a
settlement sweep above its locktime, which is at or above `sweep_height`,
so the signers only make settlement sweeps by the time they can spend its
output.

### What the signers check

Every signer checks the completions before it signs `activate`. It takes
the requests from the inputs and outputs of the confirmed sweeps, so it
also finds the ones that it never got itself, and asks the registry which
are completed. Deposits to a contract name over 40 bytes are left out,
since no contract can mint them.

The check covers the sweeps from `context_window` blocks before
`sweep_height`. The coordinator only completes requests in the last
`context_window` blocks, 1,000 by default. To complete an older one, the
signers have to raise that setting. The check does not find a request in a
sweep before that range that was never completed. Look for those before
setting the heights.

`settle` goes through the sweeps in order, so starting far back would keep
new requests waiting. Each signer refuses a call whose UTXO is more than 10
Bitcoin blocks below the last one that would do.

### Bitcoin reorgs

`burn-hash` is the hash of the Bitcoin block at the UTXO's `height`, which
confirmed the sweep that created it. `activate` fails with `u710` if the
block at that height has another hash.

A Bitcoin reorg can orphan sweeps after `activate`, and Stacks nodes then
replay the completions and `activate` on the new fork. If the reorg moved a
sweep up to and including the one that created the UTXO, its completions
fail, since they name the orphaned block, and the original contracts need
their roles to complete it again. Such a reorg also changes the hash of the
UTXO's block. So `activate` fails too, and the original contracts keep the
roles.

## Recovering the signers' UTXO

```clarity
(define-public (set-signers-utxo
    (utxo { txid: (buff 32), vout: uint, height: uint, amount: uint })))
```

After `activate`, the signer principal can replace the signers' UTXO, its
confirmation height and amount with `set-signers-utxo`. The expiry height
stays the same until the next sweep settles. This is for recovery, when a transaction that
spends the stored UTXO cannot be settled. Requests that such a transaction
paid stay pending in the contracts, so the signers must not let them expire
unpaid.

## Errors and panics

The contracts return errors with `try!` and `unwrap!`, and use
`unwrap-panic` only where neither works and the panic cannot happen:

1. Fold steps that append to a list, and `reverse-buff32`'s fold step. A
   fold step returns its accumulator, not a response, so it has no error
   to return. Each step adds at most one entry, and the list has room for
   one per element of the folded list, so the append always fits.
2. The registry calls that record an accepted or rejected withdrawal,
   right after the token call that burns or unlocks its sBTC. The caller
   skips a request whose result is an error, so an error there would skip
   the request but keep the burn or unlock. The token call shows that the
   contract holds the withdrawal role, the registry's only check, so the
   registry call cannot fail; if it ever did, the panic aborts the whole
   transaction instead of leaving a half-written request.
