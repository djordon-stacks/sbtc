;; sBTC Bitcoin contract
;;
;; Read-only helpers for checking Bitcoin data on Stacks: block headers,
;; merkle proofs, and transactions in their non-witness serialization.
;; The contract holds no state and no protocol role.
;;
;; # Byte order
;;
;; Bitcoin hashes transactions and headers in their serialized byte order
;; and displays the resulting hashes reversed. Txids and block hashes that
;; this contract takes or returns are in the displayed order, which is the
;; order Stacks uses. Merkle roots and the hashes of a merkle proof are
;; the exception: they are in the order Bitcoin hashes them, as they
;; appear in a block header.

;; Error codes

;; The transaction ended before a field could be read
(define-constant ERR_OUT_OF_BOUNDS (err u600))
;; A varint was not in its shortest encoding
(define-constant ERR_VARINT_NOT_CANONICAL (err u601))
;; The transaction is in the witness serialization, or has no inputs
(define-constant ERR_WITNESS_TX (err u602))
;; The transaction has more inputs than `INPUT_INDEXES`
(define-constant ERR_TOO_MANY_INPUTS (err u603))
;; The transaction has more outputs than `OUTPUT_INDEXES`
(define-constant ERR_TOO_MANY_OUTPUTS (err u604))
;; A script is longer than `MAX_SCRIPT_LENGTH`
(define-constant ERR_SCRIPT_TOO_LONG (err u605))
;; Bytes remain after the locktime
(define-constant ERR_TRAILING_BYTES (err u606))
;; The transaction is 64 bytes long, the size of an inner merkle node
(define-constant ERR_TX_LENGTH (err u607))
;; The header is not 80 bytes long
(define-constant ERR_HEADER_LENGTH (err u608))
;; The header is not the burn chain header at the given height
(define-constant ERR_HEADER_MISMATCH (err u609))
;; The merkle proof does not lead to the merkle root
(define-constant ERR_MERKLE_PROOF (err u610))

;; The longest scriptSig or output script the parser accepts. Sweep
;; inputs have empty scriptSigs, and the longest output script a sweep
;; has is its OP_RETURN, at most 83 bytes.
(define-constant MAX_SCRIPT_LENGTH u128)

;; Clarity has no loops, so the parser folds over a prefix of these lists,
;; one element per input or output. Their lengths are the parser's limits,
;; which match the largest sweep that sbtc-settlement accepts: 1 + 50
;; inputs and 2 + 100 outputs.
(define-constant INPUT_INDEXES (list
	u0 u1 u2 u3 u4 u5 u6 u7 u8 u9 u10 u11 u12 u13 u14 u15 u16 u17 u18 u19 u20
	u21 u22 u23 u24 u25 u26 u27 u28 u29 u30 u31 u32 u33 u34 u35 u36 u37 u38
	u39 u40 u41 u42 u43 u44 u45 u46 u47 u48 u49 u50
))
(define-constant OUTPUT_INDEXES (list
	u0 u1 u2 u3 u4 u5 u6 u7 u8 u9 u10 u11 u12 u13 u14 u15 u16 u17 u18 u19 u20
	u21 u22 u23 u24 u25 u26 u27 u28 u29 u30 u31 u32 u33 u34 u35 u36 u37 u38
	u39 u40 u41 u42 u43 u44 u45 u46 u47 u48 u49 u50 u51 u52 u53 u54 u55 u56
	u57 u58 u59 u60 u61 u62 u63 u64 u65 u66 u67 u68 u69 u70 u71 u72 u73 u74
	u75 u76 u77 u78 u79 u80 u81 u82 u83 u84 u85 u86 u87 u88 u89 u90 u91 u92
	u93 u94 u95 u96 u97 u98 u99 u100 u101
))

;; Hashing

;; Reverse the bytes of a 32-byte buffer, converting a hash between the
;; order Bitcoin hashes it and the order Bitcoin displays it.
(define-read-only (reverse-buff32 (input (buff 32)))
	(fold reverse-buff32-iter input 0x)
)

;; It folds over at most 32 bytes, so the result fits.
(define-private (reverse-buff32-iter (byte (buff 1)) (reversed (buff 32)))
	(unwrap-panic (as-max-len? (concat byte reversed) u32))
)

;; Bitcoin's hash function: SHA-256 applied twice.
(define-read-only (double-sha256 (data (buff 32768)))
	(sha256 (sha256 data))
)

;; The txid of a transaction in its non-witness serialization, in the
;; displayed order.
(define-read-only (get-txid (tx (buff 32768)))
	(reverse-buff32 (double-sha256 tx))
)

;; Headers

;; The hash of an 80-byte block header, in the displayed order.
(define-read-only (get-header-hash (header (buff 80)))
	(reverse-buff32 (double-sha256 header))
)

;; The merkle root of an 80-byte block header, bytes 36 to 68, in the
;; order Bitcoin hashes it.
(define-read-only (get-header-merkle-root (header (buff 80)))
	(begin
		(asserts! (is-eq (len header) u80) ERR_HEADER_LENGTH)
		(ok (unwrap! (as-max-len? (unwrap! (slice? header u36 u68) ERR_HEADER_LENGTH) u32) ERR_HEADER_LENGTH))
	)
)

;; Check that `header` is the header of the burn chain block at `height`
;; as Stacks sees it, and return the header's hash in the displayed order.
;;
;; `get-burn-block-info? header-hash` returns the hash in the displayed
;; order, the reverse of the double SHA-256 of the header.
(define-read-only (verify-header (header (buff 80)) (height uint))
	(let
		(
			(header-hash (get-header-hash header))
		)
		(asserts! (is-eq (len header) u80) ERR_HEADER_LENGTH)
		(asserts! (is-eq (get-burn-block-info? header-hash height) (some header-hash)) ERR_HEADER_MISMATCH)
		(ok header-hash)
	)
)

;; Merkle proofs

;; Check that a transaction is in the block with the given merkle root and
;; return its txid in the displayed order.
;;
;; `proof` is the transaction's position in the block, the number of
;; transactions in the block, and the siblings of the path from the leaf
;; to the root, leaf first, in the order Bitcoin hashes them. The
;; transaction count fixes the depth of the tree, but the header does not
;; commit to it, so a 64-byte transaction could pass as an inner node of
;; the tree. They are rejected.
(define-read-only (verify-tx-inclusion
		(merkle-root (buff 32))
		(tx (buff 32768))
		(proof { tx-index: uint, tx-count: uint, hashes: (list 24 (buff 32)) })
	)
	(let
		(
			(leaf (double-sha256 tx))
		)
		(asserts! (not (is-eq (len tx) u64)) ERR_TX_LENGTH)
		(asserts! (verify-merkle-proof
			leaf
			merkle-root
			(get tx-index proof)
			(get tx-count proof)
			(get hashes proof)
		) ERR_MERKLE_PROOF)
		(ok (reverse-buff32 leaf))
	)
)

;; Transaction parsing
;;
;; Each reader takes the transaction and a cursor, the offset of the next
;; unread byte, and returns the value it read with the cursor moved past it.

;; Read a little-endian unsigned integer of `size` bytes, at most 16.
(define-read-only (read-uint-le (tx (buff 32768)) (cursor uint) (size uint))
	(let
		(
			(end (+ cursor size))
			(bytes (unwrap! (slice? tx cursor end) ERR_OUT_OF_BOUNDS))
		)
		(ok {
			value: (buff-to-uint-le (unwrap! (as-max-len? bytes u16) ERR_OUT_OF_BOUNDS)),
			cursor: end,
		})
	)
)

;; Read a Bitcoin varint (CompactSize). Like Bitcoin, reject encodings
;; that are longer than they need to be.
(define-read-only (read-varint (tx (buff 32768)) (cursor uint))
	(let
		(
			(prefix (buff-to-uint-le (unwrap! (element-at? tx cursor) ERR_OUT_OF_BOUNDS)))
		)
		(if (< prefix u253)
			(ok { value: prefix, cursor: (+ cursor u1) })
			(let
				(
					(size (if (is-eq prefix u253) u2 (if (is-eq prefix u254) u4 u8)))
					(minimum (if (is-eq prefix u253) u253 (if (is-eq prefix u254) u65536 u4294967296)))
					(result (try! (read-uint-le tx (+ cursor u1) size)))
				)
				(asserts! (>= (get value result) minimum) ERR_VARINT_NOT_CANONICAL)
				(ok result)
			)
		)
	)
)

;; Read 32 bytes.
(define-read-only (read-hash (tx (buff 32768)) (cursor uint))
	(let
		(
			(end (+ cursor u32))
		)
		(ok {
			value: (unwrap! (as-max-len? (unwrap! (slice? tx cursor end) ERR_OUT_OF_BOUNDS) u32) ERR_OUT_OF_BOUNDS),
			cursor: end,
		})
	)
)

;; Read a script: a varint length followed by that many bytes.
(define-read-only (read-script (tx (buff 32768)) (cursor uint))
	(let
		(
			(length (try! (read-varint tx cursor)))
			(start (get cursor length))
			(end (+ start (get value length)))
		)
		(asserts! (<= (get value length) MAX_SCRIPT_LENGTH) ERR_SCRIPT_TOO_LONG)
		(ok {
			value: (unwrap! (as-max-len? (unwrap! (slice? tx start end) ERR_OUT_OF_BOUNDS) u128) ERR_SCRIPT_TOO_LONG),
			cursor: end,
		})
	)
)

;; Parse a transaction in its non-witness serialization:
;;
;; ```text
;; version (4) | input count (varint) | inputs | output count (varint) | outputs | locktime (4)
;; input:  prevout txid (32) | prevout vout (4) | scriptSig (varint + bytes) | sequence (4)
;; output: value (8) | script (varint + bytes)
;; ```
;;
;; Each input's `txid` is in the displayed order. Fails on witness
;; serializations, on more inputs or outputs than `INPUT_INDEXES` or
;; `OUTPUT_INDEXES` have, on scripts longer than `MAX_SCRIPT_LENGTH`, and when bytes
;; are missing or left over.
(define-read-only (parse-tx (tx (buff 32768)))
	(let
		(
			(version (try! (read-uint-le tx u0 u4)))
			(input-count (try! (read-varint tx (get cursor version))))
		)
		;; A witness serialization has the marker byte 0x00 where the input
		;; count would be. A transaction with no inputs is invalid anyway.
		(asserts! (> (get value input-count) u0) ERR_WITNESS_TX)
		(let
			(
				(inputs (try! (fold parse-input
					(unwrap! (slice? INPUT_INDEXES u0 (get value input-count)) ERR_TOO_MANY_INPUTS)
					(ok { tx: tx, cursor: (get cursor input-count), ins: (list) }))))
				(output-count (try! (read-varint tx (get cursor inputs))))
			)
			(let
				(
					(outputs (try! (fold parse-output
						(unwrap! (slice? OUTPUT_INDEXES u0 (get value output-count)) ERR_TOO_MANY_OUTPUTS)
						(ok { tx: tx, cursor: (get cursor output-count), outs: (list) }))))
					(locktime (try! (read-uint-le tx (get cursor outputs) u4)))
				)
				(asserts! (is-eq (get cursor locktime) (len tx)) ERR_TRAILING_BYTES)
				(ok {
					version: (get value version),
					ins: (get ins inputs),
					outs: (get outs outputs),
					locktime: (get value locktime),
				})
			)
		)
	)
)

(define-private (parse-input
		(index uint)
		(state (response {
			tx: (buff 32768),
			cursor: uint,
			ins: (list 51 {
				txid: (buff 32),
				vout: uint,
				script-sig: (buff 128),
				sequence: uint,
			}),
		} uint))
	)
	(let
		(
			(current (try! state))
			(tx (get tx current))
			(txid (try! (read-hash tx (get cursor current))))
			(vout (try! (read-uint-le tx (get cursor txid) u4)))
			(script-sig (try! (read-script tx (get cursor vout))))
			(sequence (try! (read-uint-le tx (get cursor script-sig) u4)))
		)
		(ok (merge current {
			cursor: (get cursor sequence),
			ins: (unwrap! (as-max-len? (append (get ins current) {
				txid: (reverse-buff32 (get value txid)),
				vout: (get value vout),
				script-sig: (get value script-sig),
				sequence: (get value sequence),
			}) u51) ERR_TOO_MANY_INPUTS),
		}))
	)
)

(define-private (parse-output
		(index uint)
		(state (response {
			tx: (buff 32768),
			cursor: uint,
			outs: (list 102 { value: uint, script: (buff 128) }),
		} uint))
	)
	(let
		(
			(current (try! state))
			(tx (get tx current))
			(amount (try! (read-uint-le tx (get cursor current) u8)))
			(script (try! (read-script tx (get cursor amount))))
		)
		(ok (merge current {
			cursor: (get cursor script),
			outs: (unwrap! (as-max-len? (append (get outs current) {
				value: (get value amount),
				script: (get value script),
			}) u102) ERR_TOO_MANY_OUTPUTS),
		}))
	)
)

