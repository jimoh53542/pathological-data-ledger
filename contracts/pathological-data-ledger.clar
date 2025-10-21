;; pathological-data-ledger
;; Decentralized registry for managing secured clinical information entries

(define-constant administrator-address tx-sender)

(define-constant ERR_ADMIN_ONLY (err u400))
(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_RECORD_EXISTS (err u402))
(define-constant ERR_INVALID_INPUT (err u403))
(define-constant ERR_LIMIT_EXCEEDED (err u404))
(define-constant ERR_UNAUTHORIZED (err u405))
(define-constant ERR_INVALID_CREDENTIALS (err u406))
(define-constant ERR_MALFORMED_TAGS (err u407))
(define-constant ERR_INSUFFICIENT_PERMISSION (err u408))


(define-data-var total-records-count uint u0)

(define-map access-permissions-registry
  { record-id: uint, viewer-address: principal }
  { has-access: bool }
)

(define-map clinical-records-storage
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    owner-address: principal,
    data-size: uint,
    creation-block: uint,
    diagnosis-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (validate-tags-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)


(define-private (get-record-data-size (record-id uint))
  (default-to u0
    (get data-size
      (map-get? clinical-records-storage { record-id: record-id })
    )
  )
)

(define-private (does-record-exist (record-id uint))
  (is-some (map-get? clinical-records-storage { record-id: record-id }))
)

(define-private (verify-record-owner (record-id uint) (owner-address principal))
  (match (map-get? clinical-records-storage { record-id: record-id })
    record-data (is-eq (get owner-address record-data) owner-address)
    false
  )
)

(define-public (instantiate-vault-entry 
  (patient-identifier (string-ascii 64))
  (data-size uint)
  (diagnosis-notes (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-records-count) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERR_INVALID_INPUT)
    (asserts! (< (len patient-identifier) u65) ERR_INVALID_INPUT)
    (asserts! (> data-size u0) ERR_LIMIT_EXCEEDED)
    (asserts! (< data-size u1000000000) ERR_LIMIT_EXCEEDED)
    (asserts! (> (len diagnosis-notes) u0) ERR_INVALID_INPUT)
    (asserts! (< (len diagnosis-notes) u129) ERR_INVALID_INPUT)
    (asserts! (validate-tags-list classification-tags) ERR_MALFORMED_TAGS)

    (map-insert clinical-records-storage
      { record-id: new-record-id }
      {
        patient-identifier: patient-identifier,
        owner-address: tx-sender,
        data-size: data-size,
        creation-block: block-height,
        diagnosis-notes: diagnosis-notes,
        classification-tags: classification-tags
      }
    )

    (map-insert access-permissions-registry
      { record-id: new-record-id, viewer-address: tx-sender }
      { has-access: true }
    )

    (var-set total-records-count new-record-id)
    (ok new-record-id)
  )
)

(define-public (modify-vault-metadata 
  (record-id uint)
  (updated-patient-identifier (string-ascii 64))
  (updated-data-size uint)
  (updated-diagnosis-notes (string-ascii 128))
  (updated-classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (existing-record-data (unwrap! (map-get? clinical-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address existing-record-data) tx-sender) ERR_UNAUTHORIZED)
    (asserts! (> (len updated-patient-identifier) u0) ERR_INVALID_INPUT)
    (asserts! (< (len updated-patient-identifier) u65) ERR_INVALID_INPUT)
    (asserts! (> updated-data-size u0) ERR_LIMIT_EXCEEDED)
    (asserts! (< updated-data-size u1000000000) ERR_LIMIT_EXCEEDED)
    (asserts! (> (len updated-diagnosis-notes) u0) ERR_INVALID_INPUT)
    (asserts! (< (len updated-diagnosis-notes) u129) ERR_INVALID_INPUT)
    (asserts! (validate-tags-list updated-classification-tags) ERR_MALFORMED_TAGS)

    (map-set clinical-records-storage
      { record-id: record-id }
      (merge existing-record-data { 
        patient-identifier: updated-patient-identifier, 
        data-size: updated-data-size, 
        diagnosis-notes: updated-diagnosis-notes, 
        classification-tags: updated-classification-tags 
      })
    )
    (ok true)
  )
)

(define-public (reassign-vault-custodian (record-id uint) (new-owner-address principal))
  (let
    (
      (current-record-data (unwrap! (map-get? clinical-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-address current-record-data) tx-sender) ERR_UNAUTHORIZED)

    (map-set clinical-records-storage
      { record-id: record-id }
      (merge current-record-data { owner-address: new-owner-address })
    )
    (ok true)
  )
)

(define-private (scan-vault-integrity 
  (record-id uint) 
  (scan-state { scanned-total: uint, flags-detected: uint, capacity-limit: uint, scan-boundary: uint })
)
  (if (> record-id (get scan-boundary scan-state))
    scan-state
    (let
      (
        (record-data (map-get? clinical-records-storage { record-id: record-id }))
      )
      (match record-data
        found-record
        (let
          (
            (size-value (get data-size found-record))
            (creation-time (get creation-block found-record))
            (anomaly-found (or 
              (> size-value (get capacity-limit scan-state))
              (< creation-time (- block-height u1000))
              (< (len (get patient-identifier found-record)) u5)
            ))
          )
          { 
            scanned-total: (+ (get scanned-total scan-state) u1),
            flags-detected: (if anomaly-found 
              (+ (get flags-detected scan-state) u1)
              (get flags-detected scan-state)),
            capacity-limit: (get capacity-limit scan-state),
            scan-boundary: (get scan-boundary scan-state)
          }
        )
        { 
          scanned-total: (+ (get scanned-total scan-state) u1),
          flags-detected: (+ (get flags-detected scan-state) u1),
          capacity-limit: (get capacity-limit scan-state),
          scan-boundary: (get scan-boundary scan-state)
        }
      )
    )
  )
)


(define-public (assign-temporal-clearance 
  (record-id uint)
  (recipient-address principal)
  (access-duration uint)
  (permission-level uint)
)
  (let
    (
      (record-data (unwrap! (map-get? clinical-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (record-owner (get owner-address record-data))
      (expiration-block (+ block-height access-duration))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq tx-sender record-owner) 
      (is-eq tx-sender administrator-address)
    ) ERR_UNAUTHORIZED)

    (asserts! (> access-duration u0) ERR_INVALID_INPUT)
    (asserts! (<= access-duration u1440) ERR_INVALID_INPUT)
    (asserts! (and (>= permission-level u1) (<= permission-level u3)) ERR_INSUFFICIENT_PERMISSION)

    (asserts! (not (is-eq recipient-address tx-sender)) ERR_INVALID_CREDENTIALS)

    (let
      (
        (read-permission (>= permission-level u1))
        (write-permission (>= permission-level u2))
        (admin-permission (>= permission-level u3))
      )

      (if admin-permission
        (asserts! (is-eq tx-sender administrator-address) ERR_ADMIN_ONLY)
        true
      )

      (map-set access-permissions-registry
        { record-id: record-id, viewer-address: recipient-address }
        { has-access: read-permission }
      )

      (let
        (
          (permission-metadata {
            authorized-by: tx-sender,
            authorized-at: block-height,
            expires-at: expiration-block,
            authority-tier: permission-level,
            vault-capacity: (get data-size record-data)
          })
        )

        (let
          (
            (size-threshold (if (is-eq permission-level u3) 
              u1000000000
              (if (is-eq permission-level u2)
                u100000
                u10000
              )
            ))
            (current-data-size (get data-size record-data))
          )

          (asserts! (<= current-data-size size-threshold) ERR_LIMIT_EXCEEDED)

          (asserts! (> expiration-block block-height) ERR_INVALID_INPUT)

          (let
            (
              (risk-score (+ 
                (* permission-level u10)
                (if (> access-duration u720) u50 u0)
                (if (> current-data-size u50000) u30 u0)
              ))
            )

            (asserts! (< risk-score u150) ERR_INSUFFICIENT_PERMISSION)

            (ok { 
              clearance-granted: true,
              recipient-principal: recipient-address,
              authority-tier: permission-level,
              clearance-span: access-duration,
              expiry-height: expiration-block,
              risk-metric: risk-score,
              authorization-height: block-height,
              authorized-by-custodian: tx-sender
            })
          )
        )
      )
    )
  )
)

(define-public (authenticate-vault-multistage 
  (record-id uint)
  (auth-token uint)
  (expected-size-range uint)
)
  (let
    (
      (record-data (unwrap! (map-get? clinical-records-storage { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (current-data-size (get data-size record-data))
      (record-owner (get owner-address record-data))
      (record-creation-block (get creation-block record-data))
      (computed-hash (+ record-id current-data-size block-height))
    )
    (asserts! (does-record-exist record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq record-owner tx-sender) ERR_UNAUTHORIZED)

    (asserts! (> auth-token u0) ERR_INVALID_INPUT)
    (asserts! (< auth-token u999999) ERR_INVALID_INPUT)
    (asserts! (> expected-size-range u0) ERR_LIMIT_EXCEEDED)

    (asserts! 
      (and 
        (>= current-data-size (- expected-size-range u1000))
        (<= current-data-size (+ expected-size-range u1000))
      ) 
      ERR_LIMIT_EXCEEDED
    )

    (asserts! (> block-height record-creation-block) ERR_INVALID_INPUT)

    (asserts! 
      (is-eq 
        (mod auth-token u1000) 
        (mod computed-hash u1000)
      ) 
      ERR_INVALID_CREDENTIALS
    )

    (map-set access-permissions-registry
      { record-id: record-id, viewer-address: tx-sender }
      { has-access: true }
    )

    (ok { 
      authenticated: true, 
      hash-signature: computed-hash, 
      authentication-height: block-height 
    })
  )
)


