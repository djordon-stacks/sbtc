;; sBTC Settlement contract
;;
;; Holds the governance role. Each sweep of the signers' UTXO commits, in
;; its OP_RETURN output, to everything Stacks should do because of it.
;; Anyone can submit a confirmed sweep with its settlement data to
;; `settle`, which checks it against Bitcoin, splits the sweep's fee evenly
;; across its requests, mints deposits, accepts withdrawals, rejects
;; expired withdrawal requests and applies admin actions in one call.
;; Anyone can also `reject` an expired withdrawal request.
;;
;; See contracts/SETTLEMENT.md for the sweep layout and the commitment.

;; Error codes

;; The caller of `initialize` is not the registry's signer principal
(define-constant ERR_UNAUTHORIZED (err u700))
;; `initialize` was already called
(define-constant ERR_ALREADY_INITIALIZED (err u701))
;; `initialize` has not been called
(define-constant ERR_NOT_INITIALIZED (err u702))
;; This contract is not the registry's active governance contract
(define-constant ERR_NOT_GOVERNANCE (err u703))
;; Input 0 of the sweep does not spend the stored signers' UTXO
(define-constant ERR_SIGNERS_INPUT (err u704))
;; The sweep does not have 1 + len(deposits) inputs
(define-constant ERR_INPUT_COUNT (err u705))
;; The sweep does not have 2 + len(withdrawals) outputs
(define-constant ERR_OUTPUT_COUNT (err u706))
;; Output 1 of the sweep does not commit to the settlement data
(define-constant ERR_COMMITMENT (err u707))

;; protocol contract type
(define-constant GOVERNANCE_ROLE 0x00)

;; Output 1 of a sweep is an OP_RETURN whose data starts with
;; `<2 magic bytes> 0x03 <position> <count> <commitment>`.
(define-constant COMMITMENT_VERSION 0x03)

;; Variables

;; The signers' UTXO: the outpoint that the next sweep spends in input 0,
;; the height of the burn block that confirmed it, and its amount in sats.
;; `none` until `initialize` is called. The txid is in the displayed
;; order.
(define-data-var signers-utxo (optional { txid: (buff 32), vout: uint, height: uint, amount: uint }) none)

;; The package of the last settled sweep: the sweep's position in it, the
;; number of sweeps in it, and the confirmation height of the signers'
;; UTXO that its first sweep spent.
;;
;; The signers build a package of chained sweeps from a confirmed
;; signers' UTXO, and only pay a request in it if that UTXO confirmed
;; before the request's deadline. A later sweep in the package can
;; confirm after the deadline, so the deadline is checked against the
;; package's root height rather than the UTXO each sweep spends.
(define-data-var last-package { position: uint, count: uint, root-height: uint }
	{ position: u0, count: u1, root-height: u0 })

;; Read-only functions

;; The state a successor contract takes over: the signers' UTXO with its
;; confirmation height and amount.
(define-read-only (get-signers-utxo)
	(var-get signers-utxo)
)

;; The package of the last settled sweep, which a successor contract also
;; takes over.
(define-read-only (get-package)
	(var-get last-package)
)

;; The height that no later sweep can pay a request from: a request whose
;; deadline is at or before it can be rejected. `none` until `initialize`
;; is called.
(define-read-only (get-expiry-height)
	(match (var-get signers-utxo)
		utxo (some (expiry-height (var-get last-package) (get height utxo)))
		none)
)

;; Whether this contract is the registry's active governance contract.
;;
;; `.sbtc-settlement` is this contract: a relative principal resolves to
;; the deployer of the contract that names it.
(define-read-only (is-governance)
	(is-eq
		(contract-call? .sbtc-registry get-active-protocol GOVERNANCE_ROLE)
		(some .sbtc-settlement)
	)
)

;; The commitment to settlement data that a sweep carries in output 1.
(define-read-only (settlement-commitment
		(settlement {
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
		})
	)
	;; Serializing fails only above the maximum value size, which a
	;; settlement is far below.
	(sha256 (unwrap-panic (to-consensus-buff? settlement)))
)

;; Read the package position, package count and commitment from a
;; settlement `OP_RETURN` script, which pushes
;; `<2 magic bytes> 0x03 <position> <count> <32-byte commitment>`
;; followed by the encoded IDs of the withdrawals that the sweep pays.
;; Returns `none` if `script` is not one.
;;
;; The push is a direct push of up to 75 bytes, or an OP_PUSHDATA1 once
;; the IDs make the data longer. The magic bytes depend on the network,
;; and the IDs are for those who follow Bitcoin, so neither is checked:
;; the commitment covers the withdrawals.
(define-read-only (read-commitment-script (script (buff 128)))
	(let
		(
			(push (default-to 0x00 (element-at? script u1)))
			(pushdata1 (is-eq push 0x4c))
			;; Where the data starts and how long the push says it is
			(start (if pushdata1 u3 u2))
			(data-length (buff-to-uint-le
				(if pushdata1 (default-to 0x00 (element-at? script u2)) push)))
		)
		(if (and
				(is-eq (element-at? script u0) (some 0x6a))
				(or pushdata1 (<= data-length u75))
				(>= data-length u37)
				(is-eq (len script) (+ start data-length))
				(is-eq (element-at? script (+ start u2)) (some COMMITMENT_VERSION))
			)
			(some {
				position: (buff-to-uint-le (try! (element-at? script (+ start u3)))),
				count: (buff-to-uint-le (try! (element-at? script (+ start u4)))),
				commitment: (try! (slice? script (+ start u5) (+ start u37))),
			})
			none)
	)
)

;; Public functions

;; Set the starting signers' UTXO, its confirmation height and amount.
;;
;; Only the registry's current signer principal can call this, and only
;; once. It then hands the deposit, withdrawal and governance roles to
;; sbtc-settlement-deposit, sbtc-settlement-withdrawal and this contract,
;; in that order, through sbtc-bootstrap-signers.
(define-public (initialize
		(utxo { txid: (buff 32), vout: uint, height: uint, amount: uint })
	)
	(begin
		(asserts! (is-eq tx-sender (contract-call? .sbtc-registry get-current-signer-principal)) ERR_UNAUTHORIZED)
		(asserts! (is-none (var-get signers-utxo)) ERR_ALREADY_INITIALIZED)
		(var-set signers-utxo (some utxo))
		;; The UTXO did not come from a package, so the first sweep starts
		;; one.
		(var-set last-package { position: u0, count: u1, root-height: (get height utxo) })
		(print {
			topic: "settlement-initialize",
			signers-utxo: utxo,
		})
		(ok true)
	)
)

;; Settle a sweep of the signers' UTXO.
;;
;; `header` is the 80-byte header of the burn block at `height` that
;; confirmed the sweep. `tx` is the sweep without witness data. `proof` is
;; the merkle branch from the sweep's txid to the header's merkle root,
;; leaf to root, with each hash in the order Bitcoin hashes it,
;; `tx-index` is the sweep's position in the block, and `tx-count` is the
;; number of transactions in the block. `settlement` is the
;; data the sweep commits to in output 1.
;;
;; This checks the header against the burn chain; `settle-verified` does
;; the rest.
(define-public (settle
		(header (buff 80))
		(height uint)
		(tx (buff 32768))
		(proof { tx-index: uint, tx-count: uint, hashes: (list 24 (buff 32)) })
		(settlement {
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
		})
	)
	(let
		(
			(burn-hash (try! (contract-call? .sbtc-bitcoin verify-header header height)))
			(merkle-root (try! (contract-call? .sbtc-bitcoin get-header-merkle-root header)))
		)
		(settle-verified merkle-root burn-hash height tx proof settlement)
	)
)

;; Reject an expired withdrawal request. Anyone can call this.
;;
;; A request expires once its deadline is at or before the expiry height.
;; No later sweep can pay it then, as `expiry-height` explains.
;; sbtc-settlement-withdrawal checks the deadline.
(define-public (reject (request-id uint))
	(let
		(
			(utxo (unwrap! (var-get signers-utxo) ERR_NOT_INITIALIZED))
		)
		(asserts! (is-governance) ERR_NOT_GOVERNANCE)
		(contract-call? .sbtc-settlement-withdrawal reject-withdrawal request-id
			(expiry-height (var-get last-package) (get height utxo)))
	)
)

;; Private functions

;; Settle a sweep whose block header was checked: `merkle-root` and
;; `burn-hash` are the merkle root and hash of the header of the burn
;; block at `height`.
;;
;; Fails, changing nothing, unless this contract is initialized and holds
;; the governance role, `tx` is in the block, input 0 spends the stored
;; signers' UTXO, the input and output counts match the settlement data,
;; output 1 commits to it, and the sweep's package position follows the
;; last sweep's. Then sbtc-settlement-deposit completes the deposits and
;; sbtc-settlement-withdrawal accepts the withdrawals, rejects expired
;; requests and records the sweep's fee, each in one call. Last, it
;; applies admin actions and stores output 0 as the new signers' UTXO
;; and the sweep's package. A deposit or withdrawal that fails its checks
;; is skipped, never failing the call.
;;
;; A sweep at position 0 starts a package, and its root height is the
;; stored signers' UTXO's height. Any other sweep is the next one in the
;; last sweep's package and keeps its root height.
;;
;; The sweep's fee is the stored signers' UTXO amount plus the deposit
;; amounts, less the outputs, and each deposit and withdrawal is charged
;; an even share of it, rounded up.
(define-private (settle-verified
		(merkle-root (buff 32))
		(burn-hash (buff 32))
		(height uint)
		(tx (buff 32768))
		(proof { tx-index: uint, tx-count: uint, hashes: (list 24 (buff 32)) })
		(settlement {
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
		})
	)
	(let
		(
			(utxo (unwrap! (var-get signers-utxo) ERR_NOT_INITIALIZED))
		)
		(asserts! (is-governance) ERR_NOT_GOVERNANCE)
		(let
			(
				(sweep-txid (try! (contract-call? .sbtc-bitcoin verify-tx-inclusion merkle-root tx proof)))
				(parsed (try! (contract-call? .sbtc-bitcoin parse-tx tx)))
				(inputs (get ins parsed))
				(outputs (get outs parsed))
				(deposits (get deposits settlement))
				(withdrawals (get withdrawals settlement))
				(actions (get actions settlement))
				(signers-input (unwrap! (element-at? inputs u0) ERR_INPUT_COUNT))
				(signers-output (unwrap! (element-at? outputs u0) ERR_OUTPUT_COUNT))
				(commitment-output (unwrap! (element-at? outputs u1) ERR_OUTPUT_COUNT))
				(op-return (unwrap! (read-commitment-script (get script commitment-output)) ERR_COMMITMENT))
				(position (get position op-return))
				(count (get count op-return))
				(new-package {
					position: position,
					count: count,
					root-height: (if (is-eq position u0) (get height utxo) (get root-height (var-get last-package))),
				})
				(new-utxo { txid: sweep-txid, vout: u0, height: height, amount: (get value signers-output) })
				(request-count (+ (len deposits) (len withdrawals)))
				(fee (request-fee
					(fold add-deposit-amount deposits (get amount utxo))
					(fold add-output-value outputs u0)
					request-count))
			)
			;; Input 0 spends the stored signers' UTXO
			(asserts! (and
				(is-eq (get txid signers-input) (get txid utxo))
				(is-eq (get vout signers-input) (get vout utxo))
			) ERR_SIGNERS_INPUT)

			;; Input i + 1 spends deposit i, output i + 2 pays withdrawal i
			(asserts! (is-eq (len inputs) (+ u1 (len deposits))) ERR_INPUT_COUNT)
			(asserts! (is-eq (len outputs) (+ u2 (len withdrawals))) ERR_OUTPUT_COUNT)

			;; Output 1 commits to the settlement data
			(asserts! (is-eq (get commitment op-return) (settlement-commitment settlement)) ERR_COMMITMENT)

			;; Complete the deposits, skipping those that fail
			(fold print-deposit deposits {
				index: u0,
				fee: fee,
				results: (if (is-eq (len deposits) u0)
					(list)
					(try! (contract-call? .sbtc-settlement-deposit complete-deposits
						deposits inputs fee burn-hash height sweep-txid))),
			})

			;; Accept the withdrawals, skipping those that fail, reject the
			;; requests that no later sweep can pay, and move the minimum max
			;; fee of new requests
			(let
				(
					(settled (try! (contract-call? .sbtc-settlement-withdrawal settle-withdrawals
						withdrawals
						outputs
						(if (> request-count u0) (some fee) none)
						burn-hash
						height
						sweep-txid
						(expiry-height new-package height))))
				)
				(fold print-withdrawal withdrawals { index: u0, results: (get accepted settled) })
				(map print-reject (get rejected settled))
			)

			;; Admin actions: token changes, then roles other than
			;; governance, then governance, after which this contract can no
			;; longer change roles.
			(try! (apply-token-actions actions))
			(match (get rotate-keys actions) rotation (apply-rotation rotation) false)
			(map set-role (filter is-not-governance-entry (get set-roles actions)))
			(map set-role (filter is-governance-entry (get set-roles actions)))

			(var-set signers-utxo (some new-utxo))
			(var-set last-package new-package)

			(print {
				topic: "settle",
				sweep-txid: sweep-txid,
				burn-hash: burn-hash,
				burn-height: height,
				fee: fee,
				signers-utxo: new-utxo,
				package: new-package,
				actions: actions,
			})
			(ok true)
		)
	)
)

;; The height that no sweep after one in `sweep-package` can pay a request
;; from, where `utxo-height` is the confirmation height of the signers'
;; UTXO that the sweep created.
;;
;; The signers only pay a request in a package whose root height is
;; before the request's deadline. After the last sweep of a package, the
;; next sweep starts one from the sweep's UTXO, so the expiry height is
;; `utxo-height`. Otherwise the next sweep may still be in the same
;; package, so the expiry height is its root height.
(define-private (expiry-height
		(sweep-package { position: uint, count: uint, root-height: uint })
		(utxo-height uint)
	)
	(if (is-eq (+ (get position sweep-package) u1) (get count sweep-package))
		utxo-height
		(get root-height sweep-package))
)

;; Print the `settle-deposit` event of deposit `index`.
(define-private (print-deposit
		(deposit {
			txid: (buff 32),
			vout-index: uint,
			amount: uint,
			recipient: principal,
		})
		(context { index: uint, fee: uint, results: (list 50 (response uint uint)) })
	)
	(let
		(
			(index (get index context))
		)
		;; sbtc-settlement-deposit returns one result per deposit
		(print {
			topic: "settle-deposit",
			index: index,
			txid: (get txid deposit),
			vout-index: (get vout-index deposit),
			amount: (get amount deposit),
			fee: (get fee context),
			recipient: (get recipient deposit),
			result: (unwrap-panic (element-at? (get results context) index)),
		})
		(merge context { index: (+ index u1) })
	)
)

;; Print the `settle-withdrawal` event of withdrawal `index`.
(define-private (print-withdrawal
		(request-id uint)
		(context { index: uint, results: (list 100 (response uint uint)) })
	)
	(let
		(
			(index (get index context))
		)
		;; sbtc-settlement-withdrawal returns one result per request
		(print {
			topic: "settle-withdrawal",
			index: index,
			request-id: request-id,
			result: (unwrap-panic (element-at? (get results context) index)),
		})
		(merge context { index: (+ index u1) })
	)
)

;; Print the `settle-reject` event of a rejection.
(define-private (print-reject (rejection { request-id: uint, result: (response bool uint) }))
	(print (merge rejection { topic: "settle-reject" }))
)

;; Each request's even share of a sweep's fee, rounded up. The fee is
;; `inputs` less `outputs`, or zero if the settlement data claims less
;; than the outputs spend.
(define-private (request-fee (inputs uint) (outputs uint) (request-count uint))
	(let
		(
			(tx-fee (if (> inputs outputs) (- inputs outputs) u0))
		)
		(if (> request-count u0)
			(/ (+ tx-fee (- request-count u1)) request-count)
			u0)
	)
)

(define-private (add-deposit-amount
		(deposit { txid: (buff 32), vout-index: uint, amount: uint, recipient: principal })
		(total uint)
	)
	(+ total (get amount deposit))
)

(define-private (add-output-value (output { value: uint, script: (buff 128) }) (total uint))
	(+ total (get value output))
)

;; Apply the token name, symbol and URI changes that are present.
(define-private (apply-token-actions
		(actions {
			set-roles: (list 3 { role: (buff 1), contract: principal }),
			token-name: (optional (string-ascii 32)),
			token-symbol: (optional (string-ascii 10)),
			token-uri: (optional (optional (string-utf8 256))),
			rotate-keys: (optional {
				new-keys: (list 128 (buff 33)),
				new-aggregate-pubkey: (buff 33),
				new-signature-threshold: uint,
			}),
		})
	)
	(begin
		(match (get token-name actions)
			name (try! (contract-call? .sbtc-token protocol-set-name name GOVERNANCE_ROLE))
			true)
		(match (get token-symbol actions)
			symbol (try! (contract-call? .sbtc-token protocol-set-symbol symbol GOVERNANCE_ROLE))
			true)
		(match (get token-uri actions)
			uri (try! (contract-call? .sbtc-token protocol-set-token-uri uri GOVERNANCE_ROLE))
			true)
		(ok true)
	)
)

;; Rotate the registry's signer set, unless it already holds these keys
;; and threshold, and print the result. When the old signer principal sent
;; this transaction, its STX move to the new principal, which pays the fees
;; of later settles. A failure is printed rather than failing the sweep.
(define-private (apply-rotation
		(rotation {
			new-keys: (list 128 (buff 33)),
			new-aggregate-pubkey: (buff 33),
			new-signature-threshold: uint,
		})
	)
	(let
		(
			(current (contract-call? .sbtc-registry get-current-signer-data))
			(new-keys (get new-keys rotation))
			(threshold (get new-signature-threshold rotation))
			(old-principal (get current-signer-principal current))
			(new-principal (contract-call? .sbtc-bootstrap-signers pubkeys-to-principal new-keys threshold))
			(applied (and
				(not (and
					(is-eq (get current-signer-set current) new-keys)
					(is-eq (get current-signature-threshold current) threshold)))
				(> (len new-keys) u1)
				(> threshold (/ (len new-keys) u2))
				(<= threshold (len new-keys))))
			(result (if applied
				(contract-call? .sbtc-registry rotate-keys
					new-keys new-principal (get new-aggregate-pubkey rotation) threshold)
				(ok false)))
			(balance (stx-get-balance tx-sender))
			(stx (if (and (is-ok result) applied (is-eq tx-sender old-principal) (> balance u0))
				(match (stx-transfer? balance tx-sender new-principal) moved balance error u0)
				u0))
		)
		(print {
			topic: "settle-rotate-keys",
			new-principal: new-principal,
			result: result,
			stx: stx,
		})
		(is-ok result)
	)
)

;; Hand a role to a contract through the registry, and print the result.
;; A failure, which can only come from an earlier entry having moved the
;; governance role away, is printed rather than failing the sweep.
(define-private (set-role (entry { role: (buff 1), contract: principal }))
	(let
		(
			(result (contract-call? .sbtc-registry update-protocol-contract (get role entry) (get contract entry)))
		)
		(print {
			topic: "settle-set-role",
			role: (get role entry),
			contract: (get contract entry),
			result: result,
		})
		result
	)
)

(define-private (is-governance-entry (entry { role: (buff 1), contract: principal }))
	(is-eq (get role entry) GOVERNANCE_ROLE)
)

(define-private (is-not-governance-entry (entry { role: (buff 1), contract: principal }))
	(not (is-governance-entry entry))
)
