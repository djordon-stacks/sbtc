;; sBTC Settlement contract
;;
;; Settles sweeps of the signers' UTXO. Each sweep commits, in its
;; OP_RETURN output, to the deposits it mints and the withdrawals it pays.
;; Anyone can submit a confirmed sweep with its settlement data to
;; `settle`, which checks it against Bitcoin, splits the sweep's fee evenly
;; across its requests, mints deposits, accepts withdrawals and rejects
;; expired withdrawal requests in one call. Anyone can also `reject` an
;; expired withdrawal request.
;;
;; The signer principal calls `activate` once to start settling. It moves the
;; deposit and withdrawal roles to their settlement contracts and the
;; governance role to this one. Key rotations and later role changes then
;; call the registry from here. The signer principal authorizes
;; administrative calls.
;;
;; See contracts/SETTLEMENT.md for the sweep layout and the commitment.

;; Error codes

;; The caller is not the registry's signer principal
(define-constant ERR_UNAUTHORIZED (err u700))
;; `activate` has not been called
(define-constant ERR_NOT_INITIALIZED (err u701))
;; sbtc-settlement-deposit or sbtc-settlement-withdrawal does not hold its
;; role
(define-constant ERR_NOT_ACTIVE (err u702))
;; Input 0 of the sweep does not spend the stored signers' UTXO
(define-constant ERR_SIGNERS_INPUT (err u703))
;; The sweep does not have 1 + len(deposits) inputs
(define-constant ERR_INPUT_COUNT (err u704))
;; The sweep does not have 2 + len(withdrawals) outputs
(define-constant ERR_OUTPUT_COUNT (err u705))
;; Output 1 of the sweep does not commit to the settlement data
(define-constant ERR_COMMITMENT (err u706))
;; The Bitcoin tip hash needed for the registry key is unavailable.
(define-constant ERR_BURN_HASH (err u707))
;; The signer key set or threshold is invalid.
(define-constant ERR_SIGNER_KEYS (err u708))
;; `activate` was already called
(define-constant ERR_ALREADY_ACTIVATED (err u709))
;; The Bitcoin block given to `activate` is not the one at the given height
(define-constant ERR_SWEEP_BLOCK (err u710))

;; protocol contract types
(define-constant GOVERNANCE_ROLE 0x00)
(define-constant DEPOSIT_ROLE 0x01)
(define-constant WITHDRAWAL_ROLE 0x02)

;; Output 1 of a sweep is an OP_RETURN whose data starts with
;; `<2 magic bytes> 0x03 <commitment>`.
(define-constant COMMITMENT_VERSION 0x03)

;; Stacks multisig addresses hash the Bitcoin P2SH redeem script.
;; OP_1 through OP_16 are dedicated opcodes. Larger values are minimally
;; encoded signed-magnitude script numbers; 128 needs a zero sign byte.
(define-constant SMALL_SCRIPT_NUMBERS (list
	0x00 0x51 0x52 0x53 0x54 0x55 0x56 0x57 0x58
	0x59 0x5a 0x5b 0x5c 0x5d 0x5e 0x5f 0x60
))

;; The index of each deposit and withdrawal in its settle event. `map`
;; stops at its shortest list, so it pairs these with the requests.
(define-constant INDEXES (list
	u00 u01 u02 u03 u04 u05 u06 u07 u08 u09
	u10 u11 u12 u13 u14 u15 u16 u17 u18 u19
	u20 u21 u22 u23 u24 u25 u26 u27 u28 u29
	u30 u31 u32 u33 u34 u35 u36 u37 u38 u39
	u40 u41 u42 u43 u44 u45 u46 u47 u48 u49
	u50 u51 u52 u53 u54 u55 u56 u57 u58 u59
	u60 u61 u62 u63 u64 u65 u66 u67 u68 u69
	u70 u71 u72 u73 u74 u75 u76 u77 u78 u79
	u80 u81 u82 u83 u84 u85 u86 u87 u88 u89
	u90 u91 u92 u93 u94 u95 u96 u97 u98 u99
))

;; Variables

;; The signers' UTXO: the outpoint that the next sweep spends in input 0,
;; the height of the burn block that confirmed it, and its amount in sats.
;; `none` until `activate` is called. The txid is in the displayed order.
(define-data-var signers-utxo (optional { txid: (buff 32), vout: uint, height: uint, amount: uint }) none)

;; Every successful rotation gets the next key-set number. A key set can
;; occur at multiple numbers. The keys are the public inputs to the L1
;; signing-key derivation.
(define-data-var key-set-count uint u0)
(define-map key-sets uint {
	keys: (list 128 (buff 33)),
	threshold: uint,
})

;; The locktime of the last settled sweep, zero before the first. No later
;; sweep can pay a request whose deadline is before it, so such a request
;; can be rejected.
;;
;; The signers set a sweep's locktime to the Bitcoin height they sign it
;; at, and only pay a request at or before its deadline. Sweeps settle in
;; chain order, and their locktimes never decrease: the sweeps in a package
;; share one, and the signers only start a package from a confirmed sweep,
;; which Bitcoin confirms above its locktime.
;;
;; The height at which a sweep confirms would not do. A reorg can move it
;; past the deadline of a request that a signed sweep still pays, while the
;; locktime is part of the sweep.
(define-data-var expiry-height uint u0)

;; Read-only functions

;; The number of successful rotations, which is also the latest set's ID.
(define-read-only (get-key-set-count)
	(var-get key-set-count)
)

;; Return the public keys and threshold registered at a rotation.
(define-read-only (get-key-set (id uint))
	(map-get? key-sets id)
)

;; The state a successor contract takes over: the signers' UTXO with its
;; confirmation height and amount.
(define-read-only (get-signers-utxo)
	(var-get signers-utxo)
)

;; The height that no later sweep can pay a request from: a request whose
;; deadline is before it can be rejected. A successor contract also takes
;; it over.
(define-read-only (get-expiry-height)
	(var-get expiry-height)
)

;; Whether sbtc-settlement-deposit and sbtc-settlement-withdrawal hold the
;; deposit and withdrawal roles. Settling needs both, so that a sweep's
;; requests are never skipped for a missing role.
(define-read-only (is-active)
	(and
		(is-eq
			(contract-call? .sbtc-registry get-active-protocol DEPOSIT_ROLE)
			(some .sbtc-settlement-deposit))
		(is-eq
			(contract-call? .sbtc-registry get-active-protocol WITHDRAWAL_ROLE)
			(some .sbtc-settlement-withdrawal))
	)
)

;; The commitment to settlement data that a sweep carries in output 1.
;; Serializing fails only above the maximum value size, which this type is
;; far below, so this is never `none`.
(define-read-only (settlement-commitment
		(settlement {
			deposits: (list 50 {
				txid: (buff 32),
				vout-index: uint,
				amount: uint,
				recipient: principal,
			}),
			withdrawals: (list 100 uint),
		})
	)
	(some (sha256 (try! (to-consensus-buff? settlement))))
)

;; Read the commitment from a settlement `OP_RETURN` script, which pushes
;; `<2 magic bytes> 0x03 <32-byte commitment>` followed by the encoded IDs
;; of the withdrawals that the sweep pays. Returns `none` if `script` is
;; not one.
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
				(>= data-length u35)
				(is-eq (len script) (+ start data-length))
				(is-eq (element-at? script (+ start u2)) (some COMMITMENT_VERSION))
			)
			(slice? script (+ start u3) (+ start u35))
			none)
	)
)

;; Public functions

;; Rotate the Stacks signer set and assign the next key-set number.
;; The principal is derived here from the keys and threshold.
(define-public (rotate-keys
		(new-keys (list 128 (buff 33)))
		(threshold uint)
	)
	(begin
		(asserts! (is-eq tx-sender (contract-call? .sbtc-registry get-current-signer-principal)) ERR_UNAUTHORIZED)
		(asserts! (and (> (len new-keys) u1)
			(> threshold (/ (len new-keys) u2))
			(<= threshold (len new-keys))) ERR_SIGNER_KEYS)
		(let (
				(new-signer-principal (try! (signer-keys-to-principal new-keys threshold)))
				(registry-key (concat 0xff
					(unwrap! (get-burn-block-info? header-hash burn-block-height) ERR_BURN_HASH)))
			)
			(try! (contract-call? .sbtc-registry rotate-keys
				new-keys new-signer-principal registry-key threshold))
			;; Move the old wallet's remaining STX in this same transaction.
			;; A repeat rotation can keep the same principal; zero-value and
			;; self-transfers are invalid, so skip both cases.
			(let ((balance (stx-get-balance tx-sender)))
				(if (and (not (is-eq tx-sender new-signer-principal)) (> balance u0))
					(try! (stx-transfer? balance tx-sender new-signer-principal))
					true))
			(let ((id (+ (var-get key-set-count) u1)))
				(map-set key-sets id {
					keys: new-keys,
					threshold: threshold,
				})
				(var-set key-set-count id)
				(print {
					topic: "rotate-keys",
					key-set-id: id,
					keys: new-keys,
					threshold: threshold,
				}))
			(ok true)
		)
	)
)

(define-private (script-number (n uint))
	(if (<= n u16)
		(ok (unwrap! (element-at? SMALL_SCRIPT_NUMBERS n) ERR_SIGNER_KEYS))
		(if (< n u128)
			(ok (concat 0x01
				(unwrap! (element-at?
					(unwrap! (to-consensus-buff? n) ERR_SIGNER_KEYS)
					u16) ERR_SIGNER_KEYS)))
			(if (is-eq n u128) (ok 0x028000) ERR_SIGNER_KEYS)
		)
	)
)

;; The signer wallet sorts its compressed keys before constructing the
;; multisig address. Strict order also rejects duplicate keys.
(define-private (append-signer-key
		(key (buff 33))
		(state (response {
			bytes: (buff 4352),
			previous: (optional (buff 33)),
		} uint)))
	(let ((current (try! state)))
		(asserts! (is-eq (len key) u33) ERR_SIGNER_KEYS)
		(match (get previous current)
			previous-key (asserts! (< previous-key key) ERR_SIGNER_KEYS)
			true)
		(ok {
			bytes: (unwrap! (as-max-len?
				(concat (get bytes current) 0x21 key)
				u4352) ERR_SIGNER_KEYS),
			previous: (some key),
		})
	)
)

(define-private (signer-keys-to-principal
		(keys (list 128 (buff 33)))
		(threshold uint))
	(let (
			(key-bytes (get bytes (try! (fold append-signer-key keys
				(ok { bytes: 0x, previous: none })))))
			(script (concat
				(try! (script-number threshold))
				key-bytes
				(try! (script-number (len keys)))
				0xae))
		)
		(match (principal-construct?
				(if is-in-mainnet 0x14 0x15)
				(hash160 script))
			principal (ok principal)
			error ERR_SIGNER_KEYS)
	)
)

;; Change a registry role after this contract takes governance. The signer
;; principal authorizes the target role and contract.
(define-public (update-protocol-contract (contract-type (buff 1)) (contract-address principal))
	(begin
		(asserts! (is-eq tx-sender (contract-call? .sbtc-registry get-current-signer-principal)) ERR_UNAUTHORIZED)
		(contract-call? .sbtc-registry update-protocol-contract contract-type contract-address)
	)
)

;; Update the token metadata after this contract takes governance. The
;; token checks that contract-caller holds the governance role (0x00), and
;; the current signer principal must authorize each call.
(define-public (set-token-name (new-name (string-ascii 32)))
	(begin
		(asserts! (is-eq tx-sender (contract-call? .sbtc-registry get-current-signer-principal)) ERR_UNAUTHORIZED)
		(contract-call? .sbtc-token protocol-set-name new-name 0x00)
	)
)

(define-public (set-token-symbol (new-symbol (string-ascii 10)))
	(begin
		(asserts! (is-eq tx-sender (contract-call? .sbtc-registry get-current-signer-principal)) ERR_UNAUTHORIZED)
		(contract-call? .sbtc-token protocol-set-symbol new-symbol 0x00)
	)
)

(define-public (set-token-uri (new-uri (optional (string-utf8 256))))
	(begin
		(asserts! (is-eq tx-sender (contract-call? .sbtc-registry get-current-signer-principal)) ERR_UNAUTHORIZED)
		(contract-call? .sbtc-token protocol-set-token-uri new-uri 0x00)
	)
)

;; Start settling from `utxo`, the signers' UTXO that the first settlement
;; sweep spends, and take over the protocol: the deposit and withdrawal
;; roles move to their settlement contracts, and the governance role to this
;; contract.
;;
;; `burn-hash` is the hash of the burn block at `sweep-height`, the one that
;; confirmed the first settlement sweep. A sweep of an earlier version can
;; spend the same UTXO, and nothing could complete its requests after this
;; call. If a reorg replaces the settlement sweep with one, the hash no
;; longer matches and this call fails on the new fork.
;;
;; Only the registry's signer principal can call this, and only once, while
;; sbtc-bootstrap-signers holds the governance role. It happens in one call
;; so that at any time either the original contracts or the settlement
;; contracts hold every role.
(define-public (activate
		(utxo { txid: (buff 32), vout: uint, height: uint, amount: uint })
		(sweep-height uint)
		(burn-hash (buff 32))
	)
	(begin
		(asserts! (is-none (var-get signers-utxo)) ERR_ALREADY_ACTIVATED)
		(asserts! (is-eq (some burn-hash) (get-burn-block-info? header-hash sweep-height)) ERR_SWEEP_BLOCK)
		;; These also check that tx-sender is the signer principal.
		(try! (contract-call? .sbtc-bootstrap-signers update-protocol-contract-wrapper
			DEPOSIT_ROLE .sbtc-settlement-deposit))
		(try! (contract-call? .sbtc-bootstrap-signers update-protocol-contract-wrapper
			WITHDRAWAL_ROLE .sbtc-settlement-withdrawal))
		(try! (contract-call? .sbtc-bootstrap-signers update-protocol-contract-wrapper
			GOVERNANCE_ROLE current-contract))
		(store-signers-utxo utxo)
	)
)

;; Set the signers' UTXO: the outpoint that the next sweep spends in input
;; 0, its confirmation height and its amount. The expiry height stays as it
;; is until the next sweep settles.
;;
;; Only the registry's signer principal can call this, after `activate`, to
;; recover if a transaction that spends the stored UTXO cannot be settled.
(define-public (set-signers-utxo
		(utxo { txid: (buff 32), vout: uint, height: uint, amount: uint })
	)
	(begin
		(asserts! (is-eq tx-sender (contract-call? .sbtc-registry get-current-signer-principal)) ERR_UNAUTHORIZED)
		(asserts! (is-some (var-get signers-utxo)) ERR_NOT_INITIALIZED)
		(store-signers-utxo utxo)
	)
)

;; Settle a sweep of the signers' UTXO.
;;
;; `header` is the 80-byte header of the burn block at `height` that
;; confirmed the sweep. `tx` is the sweep without witness data. `proof` is
;; the merkle branch from the sweep's txid to the header's merkle root,
;; leaf to root, with each hash in the order Bitcoin hashes it,
;; `tx-index` is the sweep's position in the block, and `tx-count` is the
;; number of transactions in the block. `settlement` is the data the
;; sweep commits to in output 1.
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
;; A request expires once its deadline is before the expiry height. No
;; later sweep can pay it then, as `expiry-height` explains.
;; sbtc-settlement-withdrawal checks the deadline.
(define-public (reject (request-id uint))
	(begin
		(asserts! (is-some (var-get signers-utxo)) ERR_NOT_INITIALIZED)
		(asserts! (is-active) ERR_NOT_ACTIVE)
		(contract-call? .sbtc-settlement-withdrawal reject-withdrawal request-id
			(var-get expiry-height))
	)
)

;; Private functions

;; Store the signers' UTXO and print it.
(define-private (store-signers-utxo
		(utxo { txid: (buff 32), vout: uint, height: uint, amount: uint })
	)
	(begin
		(var-set signers-utxo (some utxo))
		(print {
			topic: "set-signers-utxo",
			signers-utxo: utxo,
		})
		(ok true)
	)
)

;; Settle a sweep whose block header was checked: `merkle-root` and
;; `burn-hash` are the merkle root and hash of the header of the burn
;; block at `height`.
;;
;; Fails, changing nothing, unless the signers' UTXO is set, the role
;; contracts hold their roles, `tx` is in the block, input 0 spends the
;; stored signers' UTXO, the input and output counts match the settlement
;; data, and output 1 commits to it. Then sbtc-settlement-deposit
;; completes the deposits and sbtc-settlement-withdrawal accepts the
;; withdrawals, rejects expired requests and records the sweep's fee, each
;; in one call. Last, it stores output 0 as the new signers' UTXO and the
;; sweep's locktime as the expiry height. A deposit or withdrawal that fails
;; its checks is skipped, never failing the call.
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
		})
	)
	(let
		(
			(utxo (unwrap! (var-get signers-utxo) ERR_NOT_INITIALIZED))
		)
		(asserts! (is-active) ERR_NOT_ACTIVE)
		(let
			(
				(sweep-txid (try! (contract-call? .sbtc-bitcoin verify-tx-inclusion merkle-root tx proof)))
				(parsed (try! (contract-call? .sbtc-bitcoin parse-tx tx)))
				(inputs (get ins parsed))
				(outputs (get outs parsed))
				(deposits (get deposits settlement))
				(withdrawals (get withdrawals settlement))
				(signers-input (unwrap! (element-at? inputs u0) ERR_INPUT_COUNT))
				(signers-output (unwrap! (element-at? outputs u0) ERR_OUTPUT_COUNT))
				(commitment-output (unwrap! (element-at? outputs u1) ERR_OUTPUT_COUNT))
				(sweep-commitment (unwrap! (read-commitment-script (get script commitment-output)) ERR_COMMITMENT))
				(new-expiry-height (get locktime parsed))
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
			(asserts! (is-eq (some sweep-commitment) (settlement-commitment settlement)) ERR_COMMITMENT)

			;; Complete the deposits, skipping those that fail
			(map print-deposit
				deposits
				(if (is-eq (len deposits) u0)
					(list)
					(try! (contract-call? .sbtc-settlement-deposit complete-deposits
						deposits inputs fee burn-hash height sweep-txid)))
				INDEXES)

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
						new-expiry-height)))
				)
				(map print-withdrawal withdrawals (get accepted settled) INDEXES)
				(map print-reject (get rejected settled))
			)

			(var-set signers-utxo (some new-utxo))
			(var-set expiry-height new-expiry-height)

			(print {
				topic: "settle",
				sweep-txid: sweep-txid,
				burn-hash: burn-hash,
				burn-height: height,
				fee: fee,
				signers-utxo: new-utxo,
				expiry-height: new-expiry-height,
			})
			(ok true)
		)
	)
)

;; Print the `settle-deposit` event of deposit `index`, with the result
;; that sbtc-settlement-deposit returned for it.
(define-private (print-deposit
		(deposit {
			txid: (buff 32),
			vout-index: uint,
			amount: uint,
			recipient: principal,
		})
		(result (response uint uint))
		(index uint)
	)
	(print {
		topic: "settle-deposit",
		index: index,
		txid: (get txid deposit),
		vout-index: (get vout-index deposit),
		amount: (get amount deposit),
		recipient: (get recipient deposit),
		result: result,
	})
)

;; Print the `settle-withdrawal` event of withdrawal `index`, with the
;; result that sbtc-settlement-withdrawal returned for it.
(define-private (print-withdrawal (request-id uint) (result (response uint uint)) (index uint))
	(print {
		topic: "settle-withdrawal",
		index: index,
		request-id: request-id,
		result: result,
	})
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
