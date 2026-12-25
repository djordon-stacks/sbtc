;; sBTC Settlement Withdrawal contract
;;
;; Holds the withdrawal role. Users start withdrawals here, as they do in
;; sbtc-withdrawal, but with a minimum amount that depends on the
;; recipient's output type and a minimum max fee that follows recent
;; sweep fees. Only sbtc-settlement can settle a sweep's withdrawals or
;; reject a request.
;;
;; The contract keeps its pending requests in a list ordered by request
;; ID, which is also the order of their burn heights, so that settling a
;; sweep can reject expired requests oldest first. Each entry holds what
;; settling the request needs, so settling reads nothing from the
;; registry.

;; Error codes
;; The codes match the ones sbtc-withdrawal uses for the same failures.

;; The `version` part of the recipient address is invalid
(define-constant ERR_INVALID_ADDR_VERSION (err u500))
;; The `hashbytes` part of the recipient address is invalid
(define-constant ERR_INVALID_ADDR_HASHBYTES (err u501))
;; The size of the withdrawal is below the dust limit of the recipient's
;; output type
(define-constant ERR_DUST_LIMIT (err u502))
;; The request id was invalid / returned 'none'
(define-constant ERR_INVALID_REQUEST (err u503))
;; The caller is not sbtc-settlement
(define-constant ERR_INVALID_CALLER (err u504))
;; The withdrawal request was already processed
(define-constant ERR_ALREADY_PROCESSED (err u505))
;; The max fee is below the minimum max fee
(define-constant ERR_MAX_FEE_TOO_LOW (err u509))
;; The withdrawal output does not pay the request's recipient
(define-constant ERR_WITHDRAWAL_RECIPIENT (err u510))
;; The withdrawal output does not pay the request's amount
(define-constant ERR_WITHDRAWAL_AMOUNT (err u511))
;; The sweep did not confirm after the request was made
(define-constant ERR_WITHDRAWAL_NOT_AFTER_REQUEST (err u512))
;; The withdrawal request has not passed its deadline
(define-constant ERR_NOT_EXPIRED (err u514))
;; The requested Bitcoin recipient is on the current blocklist
(define-constant ERR_BLOCKED_RECIPIENT (err u515))
;; The caller cannot update the withdrawal blocklist
(define-constant ERR_BLOCKLIST_CALLER (err u516))
;; The submitted Bitcoin height is older than the last update or in the future
(define-constant ERR_BLOCKLIST_HEIGHT (err u517))

;; Maximum value of an address version as a uint
(define-constant MAX_ADDRESS_VERSION u7)
;; Maximum value of an address version that has a 20-byte hashbytes
;; (0x00, 0x01, 0x02, 0x03, and 0x04 have 20-byte hashbytes)
(define-constant MAX_ADDRESS_VERSION_BUFF_20 u4)
;; The number of recent sweep fees whose median is the minimum max fee
(define-constant RECENT_FEE_COUNT u11)
;; The fee each recent sweep fee starts at
(define-constant INITIAL_SWEEP_FEE u1000)
;; protocol contract types
(define-constant WITHDRAW_ROLE 0x02)
;; A withdrawal request's deadline is its burn height plus this many
;; blocks: the last height at which the signers can sign a payment of it.
(define-constant WITHDRAWAL_DEADLINE_BLOCKS u24)

;; One entry for each expired withdrawal request that settling a sweep
;; can reject: it rejects at most this many, oldest first.
(define-constant REJECT_STEPS (list
	true true true true true true true true true true
	true true true true true true true true true true
	true true true true true true true true true true
	true true true true true true true true true true
	true true true true true true true true true true
))

;; The Stacks block height of each withdrawal request made through this
;; contract. With it, `get-withdrawal-request` can name the block that
;; holds a request, which otherwise only the request's print event says.
(define-map request-stacks-heights uint uint)

;; The fee that each request accepted through this contract paid on
;; Bitcoin: its share of the sweep's fee.
(define-map withdrawal-fees uint uint)

;; The per-request fee of each of the last `RECENT_FEE_COUNT` sweeps, oldest
;; first, and their median, which is the minimum max fee of a new request.
(define-data-var recent-sweep-fees (list 11 uint) (list
	INITIAL_SWEEP_FEE INITIAL_SWEEP_FEE INITIAL_SWEEP_FEE INITIAL_SWEEP_FEE
	INITIAL_SWEEP_FEE INITIAL_SWEEP_FEE INITIAL_SWEEP_FEE INITIAL_SWEEP_FEE
	INITIAL_SWEEP_FEE INITIAL_SWEEP_FEE INITIAL_SWEEP_FEE
))
(define-data-var min-max-fee uint INITIAL_SWEEP_FEE)

;; The blocklist holds the output scripts of blocked addresses. A
;; withdrawal is blocked when the list holds the script that
;; `recipient-script` builds for its recipient. Recipients with different
;; versions can have the same script: P2SH, P2SH-P2WPKH and P2SH-P2WSH are
;; all `a9 14 <20 bytes> 87`, one Bitcoin address. Keying by script blocks
;; every version of an address. Every recipient's script fits in 34 bytes,
;; since the registry limits hashbytes to 32.
;;
;; It is a doubly linked list so signers can enumerate it in pages at a
;; single Stacks block ID. Map membership is the withdrawal check.
(define-data-var blocked-recipients-head (optional (buff 34)) none)
(define-data-var blocked-recipients-tail (optional (buff 34)) none)
(define-map blocked-recipients
	(buff 34)
	{
		prev: (optional (buff 34)),
		next: (optional (buff 34)),
	})
;; Bitcoin height through which the signer set last reconciled the list.
;; A call with no additions or removals still advances this height. It is
;; zero until the first reconciliation.
(define-data-var blocklist-bitcoin-height uint u0)

;; The first request made after the first blocklist reconciliation, and
;; the Bitcoin height it was made at. The blocklist screens this request
;; and every later one, so the signers do not vote on them.
(define-data-var first-screened-request
	(optional { request-id: uint, bitcoin-height: uint }) none)

;; Bound each read-only page to 100 recipients.
(define-constant BLOCKLIST_READ_TICKS (list
	true true true true true true true true true true
	true true true true true true true true true true
	true true true true true true true true true true
	true true true true true true true true true true
	true true true true true true true true true true
	true true true true true true true true true true
	true true true true true true true true true true
	true true true true true true true true true true
	true true true true true true true true true true
	true true true true true true true true true true
))

;; Whether the blocklist holds the output script that pays `recipient`.
;; A recipient without one, which `validate-recipient` refuses, is not
;; blocked.
(define-read-only (is-blocked-recipient (recipient { version: (buff 1), hashbytes: (buff 32) }))
	(match (recipient-script recipient)
		script (is-some (map-get? blocked-recipients script))
		false)
)

(define-read-only (get-blocklist-bitcoin-height)
	(var-get blocklist-bitcoin-height)
)

(define-read-only (get-first-screened-request)
	(var-get first-screened-request)
)

;; A page of up to 100 blocked output scripts, in the order they were
;; added, and the first script after the page as the next cursor. Pass
;; none to start at the head. Read every page at the same Stacks block ID
;; to obtain one consistent snapshot.
(define-read-only (get-blocked-recipients (cursor (optional (buff 34))))
	(let (
			(start (match cursor
				script (some script)
				(var-get blocked-recipients-head)))
			(page (fold blocked-recipients-page-step BLOCKLIST_READ_TICKS {
				node: start,
				scripts: (list),
			}))
		)
		(ok {
			scripts: (get scripts page),
			next: (get node page),
		})
	)
)

(define-private (blocked-recipients-page-step
		(tick_ bool)
		(page {
			node: (optional (buff 34)),
			scripts: (list 100 (buff 34)),
		}))
	(match (get node page)
		script
		(match (map-get? blocked-recipients script)
			links (merge page {
				node: (get next links),
				scripts: (default-to (get scripts page)
					(as-max-len? (append (get scripts page) script) u100)),
			})
			(merge page { node: none }))
		page)
)

;; Reconcile the blocklist through bitcoin-height. Additions and removals
;; are output scripts, and are stored as given: a script that no recipient
;; has blocks nothing. Removals run before additions, so a script present
;; in both inputs ends up blocked. Duplicate additions and removals are
;; harmless, including retries.
(define-public (update-blocked-recipients
		(additions (list 1000 (buff 34)))
		(removals (list 1000 (buff 34)))
		(bitcoin-height uint))
	(begin
		(asserts! (is-eq tx-sender (contract-call? .sbtc-registry get-current-signer-principal))
			ERR_BLOCKLIST_CALLER)
		(asserts! (and
			(> bitcoin-height u0)
			(>= bitcoin-height (var-get blocklist-bitcoin-height))
			(<= bitcoin-height burn-block-height))
			ERR_BLOCKLIST_HEIGHT)
		(fold remove-blocked-script removals true)
		(fold add-blocked-script additions true)
		(var-set blocklist-bitcoin-height bitcoin-height)
		(ok true)
	)
)

;; Append only when absent. A live tail always has a map entry.
(define-private (add-blocked-script (script (buff 34)) (done bool))
	(if (is-some (map-get? blocked-recipients script))
		done
		(let ((old-tail (var-get blocked-recipients-tail)))
			(map-set blocked-recipients script { prev: old-tail, next: none })
			(match old-tail
				tail (match (map-get? blocked-recipients tail)
					links (map-set blocked-recipients tail
						(merge links { next: (some script) }))
					false)
				(var-set blocked-recipients-head (some script)))
			(var-set blocked-recipients-tail (some script))
		)
	)
)

;; Splice a present script out, updating its neighbors or head/tail.
(define-private (remove-blocked-script (script (buff 34)) (done bool))
	(match (map-get? blocked-recipients script)
		links (begin
			(match (get prev links)
				previous (match (map-get? blocked-recipients previous)
					previous-links (map-set blocked-recipients previous
						(merge previous-links { next: (get next links) }))
					false)
				(var-set blocked-recipients-head (get next links)))
			(match (get next links)
				following (match (map-get? blocked-recipients following)
					following-links (map-set blocked-recipients following
						(merge following-links { prev: (get prev links) }))
					false)
				(var-set blocked-recipients-tail (get prev links)))
			(map-delete blocked-recipients script)
		)
		done)
)

;; The pending requests made through this contract, as a doubly linked
;; list from the oldest to the newest. Each entry holds the request's
;; amount, max fee, sender and burn height as the registry stores them,
;; and the output script that pays its recipient. Accepting or rejecting
;; a request removes it.
;;
;; Only the contract that holds the withdrawal role can accept or reject
;; a request in the registry, so the entries are pending there while this
;; contract holds the role. A contract that takes the role and gives it
;; back must not process requests in this list.
(define-data-var oldest-pending (optional uint) none)
(define-data-var newest-pending (optional uint) none)
(define-map pending-requests uint {
	prev: (optional uint),
	next: (optional uint),
	amount: uint,
	max-fee: uint,
	sender: principal,
	script: (buff 34),
	block-height: uint,
})

;; Initiate a new withdrawal request.
;;
;; # Notes
;;
;; ## Amounts
;;
;; This function locks up `amount + max-fee` from the tx-sender's account,
;; and when the withdrawal request is accepted, the signers will send
;; `amount` of sats to the recipient and spend an a fee amount to bitcoin
;; miners where fee less than or equal to max-fee. If fee is less than
;; max-fee, then the difference will be minted back to the user when
;; `accept-withdrawal` is invoked.
;;
;; `max-fee` must be at least `get-min-max-fee`, and `amount` at least
;; `get-min-amount` for the recipient's version.
;;
;; ## The recipient
;;
;; This constraints and meaning of the recipient field is summarized as:
;; ```text
;; version == 0x00 and (len hashbytes) == 20 => P2PKH
;; version == 0x01 and (len hashbytes) == 20 => P2SH
;; version == 0x02 and (len hashbytes) == 20 => P2SH-P2WPKH
;; version == 0x03 and (len hashbytes) == 20 => P2SH-P2WSH
;; version == 0x04 and (len hashbytes) == 20 => P2WPKH
;; version == 0x05 and (len hashbytes) == 32 => P2WSH
;; version == 0x06 and (len hashbytes) == 32 => P2TR
;; version == 0x07 and (len hashbytes) == 32 => P2MR
;; ```
;; Also see <https://docs.stacks.co/clarity/functions#get-burn-block-info>
;;
;; Below is a detailed breakdown of bitcoin address types and how they map
;; to the clarity value. In what follows below, the network used for the
;; human-readable parts is inherited from the network of the underlying
;; transaction itself (basically, on stacks mainnet we send to mainnet
;; bitcoin addresses and similarly on stacks testnet we send to bitcoin
;; testnet addresses).
;;
;; ### P2PKH
;;
;; Generally speaking, Pay-to-Public-Key-Hash addresses are formed by
;; taking the Hash160 of the public key, prefixing it with one byte (0x00
;; on mainnet and 0x6F on testing) and then base58 encoding the result.
;;
;; To specify this address type as the recipient, the `version` is 0x00 and
;; the `hashbytes` is the Hash160 of the public key.
;;
;;
;; ### P2SH, P2SH-P2WPKH, and P2SH-P2WSH
;;
;; Pay-to-script-hash-* addresses are formed by taking the Hash160 of the
;; locking script, prefixing it with one byte (0x05 on mainnet and 0xC4 on
;; testnet) and base58 encoding the result. The difference between them
;; lies with the locking script. For P2SH-P2WPKH addresses, the locking
;; script is:
;; ```text
;; 0 || <Hash160 of the compressed public key>
;; ```
;; For P2SH-P2WSH addresses, the locking script is:
;; ```text
;; 0 || <sha256 of the redeem script>
;; ```
;; And for P2SH addresses you get to choose the locking script in its
;; entirety.
;;
;; Again, after you construct the locking script you take its Hash160,
;; prefix it with one byte and base58 encode it to form the address. To
;; specify these address types in the recipient, the `version` is 0x01,
;; 0x02, and 0x03 (for P2SH, P2SH-P2WPKH, and P2SH-P2WSH respectively) with
;; the `hashbytes` is the Hash160 of the locking script.
;;
;;
;; ### P2WPKH
;;
;; Pay-to-witness-public-key-hash addresses are formed by creating a
;; witness program made entirely of the Hash160 of the compressed public
;; key.
;;
;; To specify this address type in the recipient, the `version` is 0x04 and
;; the `hashbytes` is the Hash160 of the compressed public key.
;;
;;
;; ### P2WSH
;;
;; Pay-to-witness-script-hash addresses are formed by taking a witness
;; program that is compressed entirely of the SHA256 of the redeem script.
;;
;; To specify this address type in the recipient, the `version` is 0x05 and
;; the `hashbytes` is the SHA256 of the redeem script.
;;
;;
;; ### P2TR
;;
;; Pay-to-taproot addresses are formed by "tweaking" the x-coordinate of a
;; public key with a merkle tree. The result of the tweak is used as the
;; witness program for the address.
;;
;; To specify this address type in the recipient, the `version` is 0x06 and
;; the `hashbytes` is the "tweaked" public key.
;;
;; ### P2MR
;;
;; Pay-to-merkle-root (BIP 360) uses a 32-byte Merkle root as a version 2
;; witness program. To specify it, the `version` is 0x07 and `hashbytes`
;; is the Merkle root.
(define-public (initiate-withdrawal-request (amount uint)
											(recipient { version: (buff 1), hashbytes: (buff 32) })
											(max-fee uint)
	)
	(begin
		(try! (contract-call? .sbtc-token protocol-lock (+ amount max-fee) tx-sender WITHDRAW_ROLE))

		(let
			(
				;; Validate the recipient address
				(script (try! (validated-recipient-script recipient)))
			)
			(asserts! (is-none (map-get? blocked-recipients script)) ERR_BLOCKED_RECIPIENT)

			(asserts! (>= amount (get-min-amount (get version recipient))) ERR_DUST_LIMIT)
			(asserts! (>= max-fee (var-get min-max-fee)) ERR_MAX_FEE_TOO_LOW)

			(let
				(
					(request-id (try! (contract-call? .sbtc-registry create-withdrawal-request amount max-fee tx-sender recipient burn-block-height)))
				)
				(map-set request-stacks-heights request-id stacks-block-height)
				(and (is-none (var-get first-screened-request))
					(> (var-get blocklist-bitcoin-height) u0)
					(var-set first-screened-request
						(some { request-id: request-id, bitcoin-height: burn-block-height })))
				(link-pending request-id {
					amount: amount,
					max-fee: max-fee,
					sender: tx-sender,
					script: script,
					block-height: burn-block-height,
				})
				(ok request-id)
			)
		)
	)
)

;; Settle the withdrawals of a sweep.
;;
;; Output `i + 2` of the sweep must pay `requests[i]`, where `outputs` are
;; the sweep's outputs as sbtc-bitcoin parses them. `sweep-fee` is each
;; request's share of the sweep's fee, and `none` when the sweep has no
;; requests. The sweep at `sweep-txid` confirmed in block `burn-hash` at
;; `burn-height`. `expiry-height` is the height that no later sweep can
;; pay a request from, as `sbtc-settlement` computes it.
;;
;; This accepts each pending request that the sweep pays, charging it
;; `sweep-fee` capped at its max fee, and skips the others. A payment
;; alone accepts a request: the signers only sign a payment at or before
;; the request's deadline, and refusing a paid request would refund it
;; later. Then it rejects, oldest first, up to `(len REJECT_STEPS)` requests
;; in the pending list whose deadline is before `expiry-height`, and records
;; `sweep-fee`.
;;
;; Returns each request's result, `(ok fee)` or the error that made it
;; skip the request, and the result of each rejection it tried, in order.
;; The walk stops at a failed rejection, so only the last can fail.
(define-public (settle-withdrawals
		(requests (list 100 uint))
		(outputs (list 102 { value: uint, script: (buff 128) }))
		(sweep-fee (optional uint))
		(burn-hash (buff 32))
		(burn-height uint)
		(sweep-txid (buff 32))
		(expiry-height uint)
	)
	(begin
		(try! (check-caller))
		(let
			(
				(settled (fold settle-withdrawal requests {
					index: u0,
					outputs: outputs,
					fee: (default-to u0 sweep-fee),
					burn-hash: burn-hash,
					burn-height: burn-height,
					sweep-txid: sweep-txid,
					refunds: (list),
					results: (list),
				}))
			)
			(try! (mint-refunds (get refunds settled)))
			(let
				(
					(rejected (reject-expired expiry-height))
				)
				(match sweep-fee fee (record-sweep-fee fee) u0)
				(ok { accepted: (get results settled), rejected: rejected })
			)
		)
	)
)

;; Reject a withdrawal request whose deadline is before `expiry-height`,
;; the height that no later sweep can pay a request from, as
;; `sbtc-settlement` computes it.
;;
;; Unlocks the requester's locked `amount + max-fee` and records the
;; rejection in the registry.
(define-public (reject-withdrawal (request-id uint) (expiry-height uint))
	(begin
		(try! (check-caller))
		(let
			(
				(request (try! (get-pending request-id)))
			)
			(asserts! (> expiry-height (get-withdrawal-deadline (get block-height request))) ERR_NOT_EXPIRED)
			(try! (unlock-and-reject request-id (get amount request) (get max-fee request) (get sender request)))
			(match (get links request) links (unlink request-id links) true)
			(ok true)
		)
	)
)

;; Read-only functions

;; The smallest max fee a new request can have.
(define-read-only (get-min-max-fee)
	(var-get min-max-fee)
)

;; The per-request fees of the last sweeps, oldest first.
(define-read-only (get-recent-sweep-fees)
	(var-get recent-sweep-fees)
)

;; The smallest amount a request can withdraw to a recipient of this
;; version: Bitcoin Core's dust limit for the output type, at its default
;; dust relay fee of 3 sats per vbyte. Outputs below it are not relayed.
(define-read-only (get-min-amount (version (buff 1)))
	(if (is-eq version 0x00)
		;; P2PKH
		u546
		(if (<= (buff-to-uint-be version) u3)
			;; P2SH, P2SH-P2WPKH and P2SH-P2WSH
			u540
			(if (is-eq version 0x04)
				;; P2WPKH
				u294
				;; P2WSH, P2TR, and P2MR
				u330
			)
		)
	)
)

;; The deadline of a request made at `request-height`: the last height at
;; which the signers can sign a sweep that pays it. The sweep's locktime
;; is the height that they sign it at.
(define-read-only (get-withdrawal-deadline (request-height uint))
	(+ request-height WITHDRAWAL_DEADLINE_BLOCKS)
)

;; The oldest pending request made through this contract, if any.
(define-read-only (get-oldest-pending-withdrawal)
	(var-get oldest-pending)
)

;; The entry of a pending request made through this contract, with the
;; pending requests before and after it.
(define-read-only (get-pending-request (request-id uint))
	(map-get? pending-requests request-id)
)

;; The output script that pays a withdrawal recipient:
;;
;; ```text
;; 0x00             => 76 a9 14 <20 bytes> 88 ac  (P2PKH)
;; 0x01, 0x02, 0x03 => a9 14 <20 bytes> 87        (P2SH, P2SH-P2WPKH, P2SH-P2WSH)
;; 0x04             => 00 14 <20 bytes>           (P2WPKH)
;; 0x05             => 00 20 <32 bytes>           (P2WSH)
;; 0x06             => 51 20 <32 bytes>           (P2TR)
;; 0x07             => 52 20 <32 bytes>           (P2MR)
;; ```
;;
;; Returns none for any other version, or when the length of `hashbytes`
;; does not match the version, which are the recipients that
;; `validate-recipient` refuses.
(define-read-only (recipient-script (recipient { version: (buff 1), hashbytes: (buff 32) }))
	(let
		(
			(version (get version recipient))
			(hashbytes (get hashbytes recipient))
			(has-20-bytes (is-eq (len hashbytes) u20))
			(has-32-bytes (is-eq (len hashbytes) u32))
		)
		(if (and (is-eq version 0x00) has-20-bytes)
			(as-max-len? (concat 0x76a914 hashbytes 0x88ac) u34)
		(if (and (or (is-eq version 0x01) (is-eq version 0x02) (is-eq version 0x03)) has-20-bytes)
			(as-max-len? (concat 0xa914 hashbytes 0x87) u34)
		(if (and (is-eq version 0x04) has-20-bytes)
			(some (concat 0x0014 hashbytes))
		(if (and (is-eq version 0x05) has-32-bytes)
			(some (concat 0x0020 hashbytes))
		(if (and (is-eq version 0x06) has-32-bytes)
			(some (concat 0x5120 hashbytes))
		(if (and (is-eq version 0x07) has-32-bytes)
			(some (concat 0x5220 hashbytes))
			none
		))))))
	)
)

;; Validation methods

;; A withdrawal request as the registry stores it, along with what a
;; reader needs to identify it without the request's print event.
;;
;; `stacks-block-height` is the height of the Stacks block that holds the
;; request, and `stacks-block-id` is that block's ID, its index block
;; hash. Clarity knows a block's ID only once the block has a child, so
;; the ID is `none` when this is read at the request's own block.
;; `bitcoin-block-hash` is the header hash of the burn block at the
;; request's burn height, `bitcoin-block-height`. `fee` is what the
;; request paid on Bitcoin once accepted, and `none` before then.
;; Requests made before this contract held the withdrawal role have no
;; stored height, and those it did not accept have no stored fee.
;;
;; Read at a chain tip, this describes the request on that tip's fork.
;; Request IDs repeat across forks, but a request ID and block ID do not.
(define-read-only (get-withdrawal-request (request-id uint))
	(match (contract-call? .sbtc-registry get-withdrawal-request request-id)
		request
		(let
			(
				(stacks-height (map-get? request-stacks-heights request-id))
				(bitcoin-block-height (get block-height request))
			)
			(some (merge request {
				request-id: request-id,
				stacks-block-height: stacks-height,
				stacks-block-id: (match stacks-height height
					(get-stacks-block-info? id-header-hash height)
					none),
				bitcoin-block-hash: (get-burn-block-info? header-hash bitcoin-block-height),
				bitcoin-block-height: bitcoin-block-height,
				fee: (map-get? withdrawal-fees request-id),
			}))
		)
		none
	)
)

;; Validate that a withdrawal's recipient address is well-formed. The logic
;; here follows the same rules as pox-4.
;;
;; At a high-level, the version must be a uint between 0 and 7 (inclusive),
;; and the length of the hashbytes must be 20 bytes if the version is <= 4,
;; and 32 bytes if the version is between 5 and 7.
(define-read-only (validate-recipient (recipient { version: (buff 1), hashbytes: (buff 32) }))
	(let
		(
			(version (get version recipient))
			(hashbytes (get hashbytes recipient))
			(version-int (buff-to-uint-be version))
		)
		;; Validate the `version`
		(asserts! (<= version-int MAX_ADDRESS_VERSION) ERR_INVALID_ADDR_VERSION)
		;; Validate the length of `hashbytes`
		(asserts! (if (<= version-int MAX_ADDRESS_VERSION_BUFF_20)
				;; If version is <= 4, then hashbytes must be 20 bytes
				(is-eq (len hashbytes) u20)
				;; Otherwise, hashbytes must be 32 bytes
				(is-eq (len hashbytes) u32))
			ERR_INVALID_ADDR_HASHBYTES)
		(ok true)
	)
)

;; Validate a recipient and return the output script that pays it. Every
;; recipient that `validate-recipient` accepts has one.
(define-private (validated-recipient-script (recipient { version: (buff 1), hashbytes: (buff 32) }))
	(begin
		(try! (validate-recipient recipient))
		(ok (unwrap! (recipient-script recipient) ERR_INVALID_ADDR_HASHBYTES))
	)
)

;; Accept request `index` of a sweep, add its result to the context, and
;; add its refund when it was accepted.
(define-private (settle-withdrawal
		(request-id uint)
		(context {
			index: uint,
			outputs: (list 102 { value: uint, script: (buff 128) }),
			fee: uint,
			burn-hash: (buff 32),
			burn-height: uint,
			sweep-txid: (buff 32),
			refunds: (list 100 { amount: uint, recipient: principal }),
			results: (list 100 (response uint uint)),
		})
	)
	(let
		(
			(result (accept-withdrawal request-id context))
		)
		;; A fold step cannot return an error, and neither append can fail:
		;; each request adds at most one entry to lists that fit them all.
		(merge context {
			index: (+ (get index context) u1),
			;; #[allow(panic)]
			results: (unwrap-panic (as-max-len?
				(append (get results context) (match result accepted (ok (get fee accepted)) error (err error)))
				u100)),
			refunds: (match result
				accepted
				(if (> (get amount (get refund accepted)) u0)
					;; #[allow(panic)]
					(unwrap-panic (as-max-len? (append (get refunds context) (get refund accepted)) u100))
					(get refunds context))
				error
				(get refunds context)),
		})
	)
)

;; Check that output `index + 2` pays the request, then accept
;; it, and return the fee charged, the sweep's per-request fee capped at
;; the request's max fee, with the refund that the requester is owed. A
;; request that the sweep paid is never skipped for its fee, since a
;; skipped request would later be rejected and refunded. Nothing is
;; written unless it succeeds.
(define-private (accept-withdrawal
		(request-id uint)
		(context {
			index: uint,
			outputs: (list 102 { value: uint, script: (buff 128) }),
			fee: uint,
			burn-hash: (buff 32),
			burn-height: uint,
			sweep-txid: (buff 32),
			refunds: (list 100 { amount: uint, recipient: principal }),
			results: (list 100 (response uint uint)),
		})
	)
	(let
		(
			(output-index (+ (get index context) u2))
			(output (unwrap! (element-at? (get outputs context) output-index) ERR_WITHDRAWAL_RECIPIENT))
			(request (try! (get-pending request-id)))
			(request-height (get block-height request))
			(amount (get amount request))
			(max-fee (get max-fee request))
			(sender (get sender request))
			(fee (if (> (get fee context) max-fee) max-fee (get fee context)))
			(burn-hash (get burn-hash context))
			(burn-height (get burn-height context))
			(sweep-txid (get sweep-txid context))
		)
		(asserts! (is-eq (get script output) (get script request)) ERR_WITHDRAWAL_RECIPIENT)
		(asserts! (is-eq (get value output) amount) ERR_WITHDRAWAL_AMOUNT)
		(asserts! (> burn-height request-height) ERR_WITHDRAWAL_NOT_AFTER_REQUEST)
		;; This fails, writing nothing, only when this contract does not
		;; hold the withdrawal role, which sbtc-settlement checked.
		(try! (contract-call? .sbtc-token protocol-burn-locked (+ amount max-fee) sender WITHDRAW_ROLE))
		;; No signer bitmap: the sweep itself is the authorization. The
		;; registry only checks the role, which the burn showed this
		;; contract holds, so this cannot fail. If it did, an error would
		;; skip the request but keep the burn, so it panics instead, which
		;; aborts the whole transaction.
		;; #[allow(panic)]
		(unwrap-panic (contract-call? .sbtc-registry complete-withdrawal-accept
			request-id sweep-txid output-index u0 fee burn-hash burn-height sweep-txid))
		(map-set withdrawal-fees request-id fee)
		(match (get links request) links (unlink request-id links) true)
		(ok { fee: fee, refund: { amount: (- max-fee fee), recipient: sender } })
	)
)

;; Mint the refunds of accepted requests in one call. Burning their locked
;; sBTC showed that this contract holds the withdrawal role, so the mint
;; succeeds.
(define-private (mint-refunds (refunds (list 100 { amount: uint, recipient: principal })))
	(if (is-eq (len refunds) u0)
		(ok true)
		(begin
			(try! (contract-call? .sbtc-token protocol-mint-many refunds WITHDRAW_ROLE))
			(ok true)
		)
	)
)

;; Reject, oldest first, up to `(len REJECT_STEPS)` requests in the
;; pending list whose deadline is before `height`, and return the
;; result of each rejection it tried.
;;
;; Requests are pending in the order of their burn heights, so the first
;; one that has not expired ends the walk. So does a failed rejection,
;; which leaves the request in the list. The walk removes requests from
;; the front of the list, so it fixes the links once at the end.
(define-private (reject-expired (height uint))
	(let
		(
			(walk (fold reject-expired-step REJECT_STEPS {
				height: height,
				next: (var-get oldest-pending),
				done: false,
				rejected: u0,
				results: (list),
			}))
			(oldest (get next walk))
		)
		(and (> (get rejected walk) u0)
			(begin
				(var-set oldest-pending oldest)
				(match oldest id
					(set-prev id none)
					(var-set newest-pending none))
			))
		(get results walk)
	)
)

(define-private (reject-expired-step
		(step_ bool)
		(context {
			height: uint,
			next: (optional uint),
			done: bool,
			rejected: uint,
			results: (list 50 { request-id: uint, result: (response bool uint) }),
		})
	)
	(match (if (get done context) none (get next context))
		request-id
		;; Every ID in the list has an entry. If one did not, the walk stops
		;; rather than aborting the settlement.
		(match (map-get? pending-requests request-id)
			request
			(if (> (get height context) (get-withdrawal-deadline (get block-height request)))
				(let
					(
						(result (unlock-and-reject request-id (get amount request) (get max-fee request) (get sender request)))
						;; A fold step cannot return an error, and the append
						;; cannot fail: each step adds at most one result.
						;; #[allow(panic)]
						(results (unwrap-panic (as-max-len?
							(append (get results context) { request-id: request-id, result: result })
							u50)))
					)
					(if (is-ok result)
						(begin
							(map-delete pending-requests request-id)
							(merge context {
								next: (get next request),
								rejected: (+ (get rejected context) u1),
								results: results,
							})
						)
						(merge context { done: true, results: results }))
				)
				(merge context { done: true }))
			(merge context { done: true })
		)
		context
	)
)

;; Unlock a request's locked `amount + max-fee` and record its rejection
;; in the registry. Nothing is written unless it succeeds.
(define-private (unlock-and-reject (request-id uint) (amount uint) (max-fee uint) (sender principal))
	(begin
		;; This fails, writing nothing, only when this contract does not
		;; hold the withdrawal role, which sbtc-settlement checked.
		(try! (contract-call? .sbtc-token protocol-unlock (+ amount max-fee) sender WITHDRAW_ROLE))
		;; The registry only checks the role, which the unlock showed this
		;; contract holds, so this cannot fail. If it did, an error would
		;; skip the rejection but keep the unlock, so it panics instead.
		;; #[allow(panic)]
		(unwrap-panic (contract-call? .sbtc-registry complete-withdrawal-reject request-id u0))
		(ok true)
	)
)

;; A pending request, with its links when it is in the pending list.
;; Requests made before this contract held the withdrawal role are not in
;; the list, so they are read from the registry.
(define-private (get-pending (request-id uint))
	(match (map-get? pending-requests request-id)
		entry
		(ok {
			amount: (get amount entry),
			max-fee: (get max-fee entry),
			sender: (get sender entry),
			script: (get script entry),
			block-height: (get block-height entry),
			links: (some { prev: (get prev entry), next: (get next entry) }),
		})
		(let
			(
				(request (unwrap! (contract-call? .sbtc-registry get-withdrawal-request request-id) ERR_INVALID_REQUEST))
			)
			(asserts! (is-none (get status request)) ERR_ALREADY_PROCESSED)
			;; sbtc-withdrawal validated the recipient, so it has a script.
			;; An empty one matches no output.
			(ok {
				amount: (get amount request),
				max-fee: (get max-fee request),
				sender: (get sender request),
				script: (default-to 0x (recipient-script (get recipient request))),
				block-height: (get block-height request),
				links: none,
			})
		)
	)
)

;; Append a new request to the pending list.
(define-private (link-pending
		(request-id uint)
		(request {
			amount: uint,
			max-fee: uint,
			sender: principal,
			script: (buff 34),
			block-height: uint,
		})
	)
	(let
		(
			(newest (var-get newest-pending))
		)
		(map-set pending-requests request-id (merge request { prev: newest, next: none }))
		(match newest id
			(set-next id (some request-id))
			(var-set oldest-pending (some request-id)))
		(var-set newest-pending (some request-id))
	)
)

;; Remove a request from the pending list, given its current links.
(define-private (unlink
		(request-id uint)
		(links { prev: (optional uint), next: (optional uint) })
	)
	(let
		(
			(prev (get prev links))
			(next (get next links))
		)
		(match prev id
			(set-next id next)
			(var-set oldest-pending next))
		(match next id
			(set-prev id prev)
			(var-set newest-pending prev))
		(map-delete pending-requests request-id)
	)
)

(define-private (set-next (request-id uint) (next (optional uint)))
	(match (map-get? pending-requests request-id)
		entry (map-set pending-requests request-id (merge entry { next: next }))
		false
	)
)

(define-private (set-prev (request-id uint) (prev (optional uint)))
	(match (map-get? pending-requests request-id)
		entry (map-set pending-requests request-id (merge entry { prev: prev }))
		false
	)
)

;; Record the per-request fee of a settled sweep, which moves the minimum
;; max fee to the median of the last `RECENT_FEE_COUNT` sweeps, and return
;; the new minimum.
(define-private (record-sweep-fee (fee uint))
	(let
		(
			(recent (var-get recent-sweep-fees))
			;; The list always holds RECENT_FEE_COUNT fees, so dropping the
			;; oldest and appending one fits.
			(updated (default-to recent
				(as-max-len? (append (default-to (list) (slice? recent u1 RECENT_FEE_COUNT)) fee) u11)))
			(median (median-fee updated))
		)
		(var-set recent-sweep-fees updated)
		(var-set min-max-fee median)
		(print {
			topic: "sweep-fee",
			fee: fee,
			min-max-fee: median,
		})
		median
	)
)

;; The median of a list of `RECENT_FEE_COUNT` fees: the fee with at most
;; five fees below it and at least six at or below it.
(define-private (median-fee (fees (list 11 uint)))
	(get median (fold median-step fees { fees: fees, median: u0 }))
)

(define-private (median-step (candidate uint) (context { fees: (list 11 uint), median: uint }))
	(let
		(
			(counts (fold count-relative (get fees context) { pivot: candidate, below: u0, at-most: u0 }))
		)
		(if (and (<= (get below counts) u5) (>= (get at-most counts) u6))
			(merge context { median: candidate })
			context
		)
	)
)

(define-private (count-relative (fee uint) (counts { pivot: uint, below: uint, at-most: uint }))
	(merge counts {
		below: (if (< fee (get pivot counts)) (+ (get below counts) u1) (get below counts)),
		at-most: (if (<= fee (get pivot counts)) (+ (get at-most counts) u1) (get at-most counts)),
	})
)

;; Check that contract-caller is sbtc-settlement.
(define-private (check-caller)
	(ok (asserts! (is-eq contract-caller .sbtc-settlement) ERR_INVALID_CALLER))
)
