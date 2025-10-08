(define-constant ERR-NOT-AUTHORIZED u500)
(define-constant ERR-INVALID-TOKEN-ID u501)
(define-constant ERR-INVALID-PROOF-HASH u502)
(define-constant ERR-INVALID-PUBLIC-SIGNAL u503)
(define-constant ERR-INVALID-ELIGIBILITY-TYPE u504)
(define-constant ERR-TOKEN-NOT-FOUND u505)
(define-constant ERR-COMMITMENT-NOT-FOUND u506)
(define-constant ERR-VERIFICATION-FAILED u507)
(define-constant ERR-OWNER-MISMATCH u508)
(define-constant ERR-TOKEN-REVOKED u509)
(define-constant ERR-INVALID-THRESHOLD u510)
(define-constant ERR-INVALID-EXPIRY u511)
(define-constant ERR-EXPIRED-TOKEN u512)
(define-constant ERR-INVALID-VERIFIER u513)
(define-constant ERR-MAX-VERIFICATIONS-EXCEEDED u514)
(define-constant ERR-INVALID-SIGNATURE u515)
(define-constant ERR-INVALID-METADATA u516)
(define-constant ERR-INVALID-STATUS u517)
(define-constant ERR-ALREADY-VERIFIED u518)
(define-constant ERR-INVALID-CALLER u519)
(define-constant ERR-INVALID-BLOCK-HEIGHT u520)

(define-data-var next-verification-id uint u0)
(define-data-var max-verifications-per-token uint u100)
(define-data-var verification-fee uint u500)
(define-data-var admin-principal principal tx-sender)

(define-map eligibility-metadata
  uint
  {
    eligibility-type: (string-ascii 32),
    threshold: uint,
    expiry: uint,
    status: bool,
    verifier: principal
  }
)

(define-map verification-history
  uint
  {
    verification-id: uint,
    token-id: uint,
    verifier: principal,
    timestamp: uint,
    result: bool
  }
)

(define-map verification-counts
  uint
  uint
)

(define-read-only (get-eligibility-metadata (token-id uint))
  (map-get? eligibility-metadata token-id)
)

(define-read-only (get-verification-history (verification-id uint))
  (map-get? verification-history verification-id)
)

(define-read-only (get-verification-count (token-id uint))
  (default-to u0 (map-get? verification-counts token-id))
)

(define-private (validate-token-id (token-id uint))
  (if (> token-id u0)
    (ok true)
    (err ERR-INVALID-TOKEN-ID))
)

(define-private (validate-proof-hash (proof-hash (buff 32)))
  (if (is-eq (len proof-hash) u32)
    (ok true)
    (err ERR-INVALID-PROOF-HASH))
)

(define-private (validate-public-signal (signal uint))
  (if (> signal u0)
    (ok true)
    (err ERR-INVALID-PUBLIC-SIGNAL))
)

(define-private (validate-eligibility-type (etype (string-ascii 32)))
  (if (or (is-eq etype "age") (is-eq etype "credit") (is-eq etype "qualification"))
    (ok true)
    (err ERR-INVALID-ELIGIBILITY-TYPE))
)

(define-private (validate-threshold (threshold uint))
  (if (> threshold u0)
    (ok true)
    (err ERR-INVALID-THRESHOLD))
)

(define-private (validate-expiry (expiry uint))
  (if (>= expiry block-height)
    (ok true)
    (err ERR-INVALID-EXPIRY))
)

(define-private (validate-signature (sig (buff 65)) (hash (buff 32)))
  (secp256k1-verify hash sig (as-contract tx-sender))
)

(define-private (validate-status (status bool))
  (if status
    (ok true)
    (err ERR-INVALID-STATUS))
)

(define-private (validate-block-height (bh uint))
  (if (>= bh block-height)
    (ok true)
    (err ERR-INVALID-BLOCK-HEIGHT))
)

(define-public (set-admin-principal (new-admin principal))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-principal)) (err ERR-NOT-AUTHORIZED))
    (var-set admin-principal new-admin)
    (ok true)
  )
)

(define-public (set-max-verifications-per-token (new-max uint))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-principal)) (err ERR-NOT-AUTHORIZED))
    (asserts! (> new-max u0) (err ERR-INVALID-THRESHOLD))
    (var-set max-verifications-per-token new-max)
    (ok true)
  )
)

(define-public (set-verification-fee (new-fee uint))
  (begin
    (asserts! (is-eq tx-sender (var-get admin-principal)) (err ERR-NOT-AUTHORIZED))
    (asserts! (>= new-fee u0) (err ERR-INVALID-THRESHOLD))
    (var-set verification-fee new-fee)
    (ok true)
  )
)

(define-public (add-eligibility-metadata
  (token-id uint)
  (eligibility-type (string-ascii 32))
  (threshold uint)
  (expiry uint)
  (verifier principal)
)
  (begin
    (asserts! (is-eq tx-sender (var-get admin-principal)) (err ERR-NOT-AUTHORIZED))
    (try! (validate-token-id token-id))
    (try! (validate-eligibility-type eligibility-type))
    (try! (validate-threshold threshold))
    (try! (validate-expiry expiry))
    (map-set eligibility-metadata token-id
      {
        eligibility-type: eligibility-type,
        threshold: threshold,
        expiry: expiry,
        status: true,
        verifier: verifier
      }
    )
    (print { event: "metadata-added", token-id: token-id })
    (ok true)
  )
)

(define-public (check-eligibility
  (token-id uint)
  (proof-hash (buff 32))
  (public-signal uint)
  (signature (buff 65))
)
  (let
    (
      (owner (unwrap! (contract-call? .eligibility-token get-owner token-id) (err ERR-TOKEN-NOT-FOUND)))
      (commitment (unwrap! (map-get? .credential-issuer commitments { token-id: token-id }) (err ERR-COMMITMENT-NOT-FOUND)))
      (metadata (unwrap! (map-get? eligibility-metadata token-id) (err ERR-INVALID-METADATA)))
      (revoked (contract-call? .revocation-registry is-revoked? token-id))
      (current-count (get-verification-count token-id))
      (next-id (var-get next-verification-id))
    )
    (asserts! (is-eq tx-sender owner) (err ERR-OWNER-MISMATCH))
    (asserts! (not revoked) (err ERR-TOKEN-REVOKED))
    (asserts! (< current-count (var-get max-verifications-per-token)) (err ERR-MAX-VERIFICATIONS-EXCEEDED))
    (try! (validate-proof-hash proof-hash))
    (try! (validate-public-signal public-signal))
    (try! (validate-signature signature proof-hash))
    (try! (validate-status (get status metadata)))
    (try! (validate-expiry (get expiry metadata)))
    (try! (validate-block-height block-height))
    (let
      (
        (verified (unwrap! (contract-call? .zk-proof-verifier verify-commitment token-id proof-hash signature) (err ERR-VERIFICATION-FAILED)))
      )
      (asserts! verified (err ERR-VERIFICATION-FAILED))
      (asserts! (>= public-signal (get threshold metadata)) (err ERR-INVALID-PUBLIC-SIGNAL))
      (try! (stx-transfer? (var-get verification-fee) tx-sender (var-get admin-principal)))
      (map-set verification-history next-id
        {
          verification-id: next-id,
          token-id: token-id,
          verifier: tx-sender,
          timestamp: block-height,
          result: true
        }
      )
      (map-set verification-counts token-id (+ current-count u1))
      (var-set next-verification-id (+ next-id u1))
      (print { event: "eligibility-verified", token-id: token-id, verification-id: next-id })
      (ok true)
    )
  )
)

(define-public (get-verification-status (token-id uint))
  (let ((count (get-verification-count token-id)))
    (ok (> count u0))
  )
)

(define-public (disable-metadata (token-id uint))
  (let ((metadata (unwrap! (map-get? eligibility-metadata token-id) (err ERR-INVALID-METADATA))))
    (asserts! (is-eq tx-sender (var-get admin-principal)) (err ERR-NOT-AUTHORIZED))
    (map-set eligibility-metadata token-id
      (merge metadata { status: false })
    )
    (print { event: "metadata-disabled", token-id: token-id })
    (ok true)
  )
)