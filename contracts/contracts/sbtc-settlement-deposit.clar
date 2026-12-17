;; sBTC Settlement Deposit contract
;;
;; Holds the deposit role and mints sBTC for deposits swept into the
;; signers' UTXO. Only sbtc-settlement can call it.

;; protocol contract types
(define-constant DEPOSIT_ROLE 0x01)

;; error codes
;; The codes match the ones sbtc-deposit uses for the same failures.

;; Deposit has already been completed
(define-constant ERR_DEPOSIT_REPLAY (err u301))
;; The fee leaves nothing to mint
(define-constant ERR_FEE_EXCEEDS_AMOUNT (err u302))
;; The caller is not sbtc-settlement
(define-constant ERR_INVALID_CALLER (err u304))
;; The deposit outpoint is not the outpoint of its input
(define-constant ERR_DEPOSIT_OUTPOINT (err u306))

;; The fee that each deposit completed through this contract paid on
;; Bitcoin: its share of the sweep's fee.
(define-map deposit-fees { txid: (buff 32), vout-index: uint } uint)

;; public functions

;; Complete the deposits of a sweep, and return each deposit's result:
;; `(ok fee)`, or the error that made it skip the deposit.
;;
;; Deposit `i` must be the outpoint that input `i + 1` spends, where
;; `inputs` are the sweep's inputs as sbtc-bitcoin parses them. Completing
;; a deposit records it in the registry with the minted amount, stores
;; `fee`, and mints `amount - fee` sBTC to its recipient. A deposit that
;; is already completed, or that `fee` leaves nothing to mint, is skipped.
;;
;; The caller checks that the sweep at `sweep-txid` confirmed in block
;; `burn-hash` at `burn-height`, and that this contract holds the deposit
;; role.
(define-public (complete-deposits
		(deposits (list 50 {
			txid: (buff 32),
			vout-index: uint,
			amount: uint,
			recipient: principal,
		}))
		(inputs (list 51 {
			txid: (buff 32),
			vout: uint,
			script-sig: (buff 128),
			sequence: uint,
		}))
		(fee uint)
		(burn-hash (buff 32))
		(burn-height uint)
		(sweep-txid (buff 32))
	)
	(begin
		(asserts! (is-eq contract-caller .sbtc-settlement) ERR_INVALID_CALLER)
		(let
			(
				(settled (fold settle-deposit deposits {
					index: u0,
					inputs: inputs,
					fee: fee,
					burn-hash: burn-hash,
					burn-height: burn-height,
					sweep-txid: sweep-txid,
					mints: (list),
					results: (list),
				}))
			)
			(try! (mint (get mints settled)))
			(ok (get results settled))
		)
	)
)

;; read-only functions

;; A completed deposit as the registry stores it, where `amount` is the
;; minted amount, with `fee`, what the deposit paid on Bitcoin. Deposits
;; completed before this contract held the deposit role have no stored
;; fee.
(define-read-only (get-completed-deposit (txid (buff 32)) (vout-index uint))
	(match (contract-call? .sbtc-registry get-completed-deposit txid vout-index)
		deposit
		(some (merge deposit {
			fee: (map-get? deposit-fees { txid: txid, vout-index: vout-index }),
		}))
		none
	)
)

;; private functions

;; Complete deposit `index`, add its result to the context, and add its
;; mint when it was completed.
(define-private (settle-deposit
		(deposit {
			txid: (buff 32),
			vout-index: uint,
			amount: uint,
			recipient: principal,
		})
		(context {
			index: uint,
			inputs: (list 51 {
				txid: (buff 32),
				vout: uint,
				script-sig: (buff 128),
				sequence: uint,
			}),
			fee: uint,
			burn-hash: (buff 32),
			burn-height: uint,
			sweep-txid: (buff 32),
			mints: (list 50 { amount: uint, recipient: principal }),
			results: (list 50 (response uint uint)),
		})
	)
	(let
		(
			(fee (get fee context))
			(result (complete-deposit deposit context))
		)
		;; A fold step cannot return an error, and neither append can fail:
		;; each deposit adds at most one entry to lists that fit them all.
		(merge context {
			index: (+ (get index context) u1),
			;; #[allow(panic)]
			results: (unwrap-panic (as-max-len? (append (get results context) result) u50)),
			mints: (if (is-ok result)
				;; #[allow(panic)]
				(unwrap-panic (as-max-len?
					(append (get mints context) {
						amount: (- (get amount deposit) fee),
						recipient: (get recipient deposit),
					})
					u50))
				(get mints context)),
		})
	)
)

;; Check deposit `index` against input `index + 1`, record it in the
;; registry, store its fee, and return the fee. Nothing is written unless
;; it succeeds.
(define-private (complete-deposit
		(deposit {
			txid: (buff 32),
			vout-index: uint,
			amount: uint,
			recipient: principal,
		})
		(context {
			index: uint,
			inputs: (list 51 {
				txid: (buff 32),
				vout: uint,
				script-sig: (buff 128),
				sequence: uint,
			}),
			fee: uint,
			burn-hash: (buff 32),
			burn-height: uint,
			sweep-txid: (buff 32),
			mints: (list 50 { amount: uint, recipient: principal }),
			results: (list 50 (response uint uint)),
		})
	)
	(let
		(
			(txid (get txid deposit))
			(vout-index (get vout-index deposit))
			(amount (get amount deposit))
			(fee (get fee context))
			(input (unwrap! (element-at? (get inputs context) (+ (get index context) u1)) ERR_DEPOSIT_OUTPOINT))
		)
		(asserts! (and
			(is-eq (get txid input) txid)
			(is-eq (get vout input) vout-index)
		) ERR_DEPOSIT_OUTPOINT)
		(asserts! (> amount fee) ERR_FEE_EXCEEDS_AMOUNT)
		(asserts! (is-none (contract-call? .sbtc-registry get-deposit-status txid vout-index)) ERR_DEPOSIT_REPLAY)
		;; This fails, writing nothing, only when this contract does not
		;; hold the deposit role, which the caller checked.
		(try! (contract-call? .sbtc-registry complete-deposit
			txid
			vout-index
			(- amount fee)
			(get recipient deposit)
			(get burn-hash context)
			(get burn-height context)
			(get sweep-txid context)))
		(map-set deposit-fees { txid: txid, vout-index: vout-index } fee)
		(ok fee)
	)
)

;; Mint the completed deposits in one call.
(define-private (mint (mints (list 50 { amount: uint, recipient: principal })))
	(if (is-eq (len mints) u0)
		(ok true)
		(begin
			(try! (contract-call? .sbtc-token protocol-mint-many mints DEPOSIT_ROLE))
			(ok true)
		)
	)
)
