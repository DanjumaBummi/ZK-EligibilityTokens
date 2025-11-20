(define-constant ERR-NOT-ISSUER u300)
(define-constant ERR-INVALID-CREDENTIAL-TYPE u301)
(define-constant ERR-INVALID-PROOF-HASH u302)
(define-constant ERR-TOKEN-ALREADY-EXISTS u303)
(define-constant ERR-EXPIRED-CREDENTIAL u304)
(define-constant ERR-INVALID-EXPIRY u305)
(define-constant ERR-MAX-CREDENTIALS-EXCEEDED u306)
(define-constant ERR-INVALID-SIGNAL u307)
(define-constant ERR-MINT-FAILED u308)

(define-data-var next-token-id uint u0)
(define-data-var max-credentials uint u10000)
(define-data-var issuance-fee uint u500)

(define-map credentials
  { token-id: uint }
  {
    owner: principal,
    credential-type: (string-ascii 32),
    proof-hash: (buff 32),
    public-signal: uint,
    expiry: uint,
    issuer: principal,
    issued-at: uint,
    revoked: bool
  }
)

(define-map credentials-by-hash
  { proof-hash: (buff 32) }
  uint
)

(define-map issuer-stats
  principal
  { issued-count: uint, total-value: uint }
)

(define-read-only (get-credential (token-id uint))
  (map-get? credentials { token-id: token-id })
)

(define-read-only (get-credential-by-hash (proof-hash (buff 32)))
  (match (map-get? credentials-by-hash { proof-hash: proof-hash })
    token-id (map-get? credentials { token-id: token-id })
    none
  )
)

(define-read-only (get-issuer-stats (issuer principal))
  (map-get? issuer-stats issuer)
)

(define-read-only (is-credential-valid (token-id uint))
  (match (map-get? credentials { token-id: token-id })
    cred
      (and
        (not (get revoked cred))
        (<= (get issued-at cred) block-height)
        (or (is-none (get expiry cred)) (<= block-height (unwrap-panic (get expiry cred))))
      )
    false
  )
)

(define-private (validate-credential-type (cred-type (string-ascii 32)))
  (let ((len (len cred-type)))
    (if (and (> len u0) (<= len u32))
        (ok true)
        (err ERR-INVALID-CREDENTIAL-TYPE)
    )
  )
)

(define-private (validate-proof-hash (proof-hash (buff 32)))
  (if (> (len proof-hash) u0)
      (ok true)
      (err ERR-INVALID-PROOF-HASH)
  )
)

(define-private (validate-public-signal (signal uint))
  (if (> signal u0)
      (ok true)
      (err ERR-INVALID-SIGNAL)
  )
)

(define-private (validate-expiry (expiry (optional uint)))
  (match expiry
    exp
      (if (or (is-none expiry) (> exp block-height))
          (ok true)
          (err ERR-INVALID-EXPIRY)
      )
    (ok true)
  )
)

(define-public (issue-credential
  (recipient principal)
  (credential-type (string-ascii 32))
  (proof-hash (buff 32))
  (public-signal uint)
  (expiry (optional uint))
)
  (let (
        (caller tx-sender)
        (next-id (var-get next-token-id))
        (max-creds (var-get max-credentials))
      )
    (asserts! (< next-id max-creds) (err ERR-MAX-CREDENTIALS-EXCEEDED))
    (try! (validate-credential-type credential-type))
    (try! (validate-proof-hash proof-hash))
    (try! (validate-public-signal public-signal))
    (try! (validate-expiry expiry))
    (asserts! (is-none (map-get? credentials-by-hash { proof-hash: proof-hash })) (err ERR-TOKEN-ALREADY-EXISTS))
    
    (let (
          (new-cred {
            owner: recipient,
            credential-type: credential-type,
            proof-hash: proof-hash,
            public-signal: public-signal,
            expiry: expiry,
            issuer: caller,
            issued-at: block-height,
            revoked: false
          })
          (stats (map-get? issuer-stats caller))
        )
      (map-set credentials { token-id: next-id } new-cred)
      (map-set credentials-by-hash { proof-hash: proof-hash } next-id)
      (map-set issuer-stats caller
        (match stats
          s { issued-count: (+ (get issued-count s) u1), total-value: (+ (get total-value s) u1) }
          { issued-count: u1, total-value: u1 }
        )
      )
      (var-set next-token-id (+ next-id u1))
      (print { 
        event: "credential-issued", 
        token-id: next-id, 
        recipient: recipient, 
        type: credential-type 
      })
      (ok next-id)
    )
  )
)

(define-public (revoke-credential (token-id uint))
  (let (
        (cred (unwrap! (map-get? credentials { token-id: token-id }) (err u400)))
        (issuer (get issuer cred))
      )
    (asserts! (is-eq tx-sender issuer) (err ERR-NOT-ISSUER))
    (asserts! (not (get revoked cred)) (err u401))
    (map-set credentials { token-id: token-id } 
      { 
        owner: (get owner cred),
        credential-type: (get credential-type cred),
        proof-hash: (get proof-hash cred),
        public-signal: (get public-signal cred),
        expiry: (get expiry cred),
        issuer: issuer,
        issued-at: (get issued-at cred),
        revoked: true
      }
    )
    (print { event: "credential-revoked", token-id: token-id })
    (ok true)
  )
)

(define-public (transfer-credential (token-id uint) (new-owner principal))
  (let ((cred (unwrap! (map-get? credentials { token-id: token-id }) (err u500))))
    (asserts! (is-eq tx-sender (get owner cred)) (err u501))
    (map-set credentials { token-id: token-id }
      {
        owner: new-owner,
        credential-type: (get credential-type cred),
        proof-hash: (get proof-hash cred),
        public-signal: (get public-signal cred),
        expiry: (get expiry cred),
        issuer: (get issuer cred),
        issued-at: (get issued-at cred),
        revoked: (get revoked cred)
      }
    )
    (print { event: "credential-transferred", token-id: token-id, new-owner: new-owner })
    (ok true)
  )
)

(define-public (set-issuance-fee (new-fee uint))
  (begin
    (asserts! (is-eq tx-sender deployer) (err u600))
    (var-set issuance-fee new-fee)
    (ok true)
  )
)

(define-public (set-max-credentials (new-max uint))
  (begin
    (asserts! (is-eq tx-sender deployer) (err u601))
    (asserts! (> new-max u0) (err u602))
    (var-set max-credentials new-max)
    (ok true)
  )
)

(define-read-only (get-next-token-id)
  (ok (var-get next-token-id))
)

(define-read-only (get-issuance-fee)
  (ok (var-get issuance-fee))
)

(define-constant deployer 'SP2J6ZY48GV1EZ5V2V5RB9MP66SW86PYKKNRV9EJ7)