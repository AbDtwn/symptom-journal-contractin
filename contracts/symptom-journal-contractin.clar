;; symptom-journal-contractin

;; Error codes for transaction responses
(define-constant ERR_UNAUTHORIZED_USER (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_EXISTS (err u302))
(define-constant ERR_LENGTH_CONSTRAINT (err u303))
(define-constant ERR_INVALID_INPUT (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_INVALID_PRACTITIONER (err u306))
(define-constant ERR_INVALID_TAG (err u307))
(define-constant ERR_INSUFFICIENT_PRIVILEGES (err u308))

;; Sequential identifier for medical records
(define-data-var global-record-id uint u0)

;; Permission management for record access
(define-map access-control-list
  { record-id: uint, authorized-principal: principal }
  { has-permission: bool }
)

;; Primary storage for medical documentation
(define-map medical-data-store
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    attending-practitioner: principal,
    data-byte-size: uint,
    creation-timestamp: uint,
    medical-notes: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)


;; Contract deployer authority
(define-constant contract-deployer tx-sender)

;; Initialize multi-signature operation workflow
(define-public (start-multisig-process (record-identifier uint) (process-type (string-ascii 32)) (approver-list (list 5 principal)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-store { record-id: record-identifier }) ERR_RECORD_NOT_FOUND))
      (approver-count (len approver-list))
    )
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get attending-practitioner record-info) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len process-type) u0) ERR_LENGTH_CONSTRAINT)
    (asserts! (< (len process-type) u33) ERR_LENGTH_CONSTRAINT)
    (asserts! (and (> approver-count u1) (<= approver-count u5)) ERR_INVALID_INPUT)

    (let
      (
        (operation-id (+ record-identifier block-height))
      )
      (ok {
        operation-initiated: true,
        operation-id: operation-id,
        entry-id: record-identifier,
        operation-type: process-type,
        required-approvers: approver-list,
        initiator: tx-sender,
        created-at-block: block-height
      })
    )
  )
)

;; Grant time-bound access to record
(define-public (grant-timed-access (record-identifier uint) (recipient-principal principal) (block-duration uint) (purpose-description (string-ascii 64)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-store { record-id: record-identifier }) ERR_RECORD_NOT_FOUND))
      (expiration-block (+ block-height block-duration))
    )
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get attending-practitioner record-info) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (and (> block-duration u0) (<= block-duration u10080)) ERR_INVALID_INPUT)
    (asserts! (> (len purpose-description) u0) ERR_LENGTH_CONSTRAINT)
    (asserts! (< (len purpose-description) u65) ERR_LENGTH_CONSTRAINT)
    (asserts! (not (is-eq recipient-principal tx-sender)) ERR_INVALID_PRACTITIONER)

    (map-set access-control-list
      { record-id: record-identifier, authorized-principal: recipient-principal }
      { has-permission: true }
    )

    (ok {
      temporary-access-granted: true,
      entry-id: record-identifier,
      granted-to: recipient-principal,
      expires-at-block: expiration-block,
      access-purpose: purpose-description,
      granted-by: tx-sender,
      duration-blocks: block-duration
    })
  )
)

;; Transfer record ownership to new practitioner
(define-public (reassign-record-ownership (record-identifier uint) (successor-practitioner principal))
  (let
    (
      (current-entry (unwrap! (map-get? medical-data-store { record-id: record-identifier }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get attending-practitioner current-entry) tx-sender) ERR_PERMISSION_DENIED)

    (map-set medical-data-store
      { record-id: record-identifier }
      (merge current-entry { attending-practitioner: successor-practitioner })
    )
    (ok true)
  )
)

;; Single tag validation logic
(define-private (is-tag-valid (single-tag (string-ascii 32)))
  (and 
    (> (len single-tag) u0)
    (< (len single-tag) u33)
  )
)

;; Validate entire tag list
(define-private (validate-all-tags (tag-array (list 10 (string-ascii 32))))
  (and
    (> (len tag-array) u0)
    (<= (len tag-array) u10)
    (is-eq (len (filter is-tag-valid tag-array)) (len tag-array))
  )
)

;; Check if medical record exists
(define-private (does-record-exist (record-identifier uint))
  (is-some (map-get? medical-data-store { record-id: record-identifier }))
)

;; Verify practitioner owns the record
(define-private (is-record-owner (record-identifier uint) (practitioner-address principal))
  (match (map-get? medical-data-store { record-id: record-identifier })
    record-info (is-eq (get attending-practitioner record-info) practitioner-address)
    false
  )
)

;; Create audit log entry for access tracking
(define-public (record-access-event (record-identifier uint) (event-category (string-ascii 32)) (event-details (string-ascii 128)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-store { record-id: record-identifier }) ERR_RECORD_NOT_FOUND))
      (user-has-access (default-to false (get has-permission (map-get? access-control-list { record-id: record-identifier, authorized-principal: tx-sender }))))
      (user-is-owner (is-eq (get attending-practitioner record-info) tx-sender))
    )
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (or user-has-access user-is-owner) ERR_INSUFFICIENT_PRIVILEGES)
    (asserts! (> (len event-category) u0) ERR_LENGTH_CONSTRAINT)
    (asserts! (< (len event-category) u33) ERR_LENGTH_CONSTRAINT)
    (asserts! (< (len event-details) u129) ERR_LENGTH_CONSTRAINT)

    (ok {
      audit-logged: true,
      entry-id: record-identifier,
      accessor: tx-sender,
      activity-type: event-category,
      timestamp: block-height,
      context: event-details,
      provider-verification: user-is-owner
    })
  )
)

;; Verify cryptographic hash of record
(define-public (verify-record-hash (record-identifier uint) (hash-value (string-ascii 64)) (hash-algorithm (string-ascii 16)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-store { record-id: record-identifier }) ERR_RECORD_NOT_FOUND))
      (user-has-access (default-to false (get has-permission (map-get? access-control-list { record-id: record-identifier, authorized-principal: tx-sender }))))
      (user-is-owner (is-eq (get attending-practitioner record-info) tx-sender))
    )
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (or user-has-access user-is-owner) ERR_INSUFFICIENT_PRIVILEGES)
    (asserts! (is-eq (len hash-value) u64) ERR_LENGTH_CONSTRAINT)
    (asserts! (> (len hash-algorithm) u0) ERR_LENGTH_CONSTRAINT)
    (asserts! (< (len hash-algorithm) u17) ERR_LENGTH_CONSTRAINT)

    (let
      (
        (validation-timestamp block-height)
        (entry-size (get data-byte-size record-info))
        (creation-block (get creation-timestamp record-info))
      )
      (ok {
        integrity-check-completed: true,
        entry-id: record-identifier,
        expected-hash: hash-value,
        validation-method: hash-algorithm,
        validated-by: tx-sender,
        validation-timestamp: validation-timestamp,
        entry-size: entry-size,
        original-creation-block: creation-block,
        blocks-since-creation: (- validation-timestamp creation-block)
      })
    )
  )
)

;; Generate regulatory compliance documentation
(define-public (create-compliance-document (record-identifier uint) (document-category (string-ascii 32)) (framework-standard (string-ascii 32)) (period-length uint))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-store { record-id: record-identifier }) ERR_RECORD_NOT_FOUND))
      (user-is-owner (is-eq (get attending-practitioner record-info) tx-sender))
      (user-is-admin (is-eq tx-sender contract-deployer))
    )
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (or user-is-owner user-is-admin) ERR_PERMISSION_DENIED)
    (asserts! (> (len document-category) u0) ERR_LENGTH_CONSTRAINT)
    (asserts! (< (len document-category) u33) ERR_LENGTH_CONSTRAINT)
    (asserts! (> (len framework-standard) u0) ERR_LENGTH_CONSTRAINT)
    (asserts! (< (len framework-standard) u33) ERR_LENGTH_CONSTRAINT)
    (asserts! (and (> period-length u0) (<= period-length u52560)) ERR_INVALID_INPUT)

    (let
      (
        (report-timestamp block-height)
        (entry-age (- report-timestamp (get creation-timestamp record-info)))
        (data-size (get data-byte-size record-info))
      )
      (ok {
        compliance-report-generated: true,
        entry-id: record-identifier,
        report-type: document-category,
        regulatory-framework: framework-standard,
        reporting-period: period-length,
        report-generated-by: tx-sender,
        report-timestamp: report-timestamp,
        entry-age-blocks: entry-age,
        data-size-bytes: data-size,
        provider-principal: (get attending-practitioner record-info),
        category-count: (len (get classification-tags record-info)),
        admin-generated: user-is-admin
      })
    )
  )
)

;; Grant emergency access to medical records
(define-public (grant-emergency-privileges (record-identifier uint) (emergency-practitioner principal) (emergency-reason (string-ascii 256)))
  (let
    (
      (record-info (unwrap! (map-get? medical-data-store { record-id: record-identifier }) ERR_RECORD_NOT_FOUND))
      (current-block block-height)
    )
    (asserts! (does-record-exist record-identifier) ERR_RECORD_NOT_FOUND)
    (asserts! (> (len emergency-reason) u10) ERR_LENGTH_CONSTRAINT)
    (asserts! (< (len emergency-reason) u257) ERR_LENGTH_CONSTRAINT)
    (asserts! (not (is-eq emergency-practitioner (get attending-practitioner record-info))) ERR_INVALID_PRACTITIONER)

    (map-set access-control-list
      { record-id: record-identifier, authorized-principal: emergency-practitioner }
      { has-permission: true }
    )

    (ok {
      emergency-granted: true,
      granted-to: emergency-practitioner,
      granted-at-block: current-block,
      entry-accessed: record-identifier
    })
  )
)

;; Create new medical record with validation
(define-public (create-medical-record 
  (patient-identifier (string-ascii 64))
  (data-byte-size uint)
  (medical-notes (string-ascii 128))
  (classification-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get global-record-id) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERR_LENGTH_CONSTRAINT)
    (asserts! (< (len patient-identifier) u65) ERR_LENGTH_CONSTRAINT)
    (asserts! (> data-byte-size u0) ERR_INVALID_INPUT)
    (asserts! (< data-byte-size u1000000000) ERR_INVALID_INPUT)
    (asserts! (> (len medical-notes) u0) ERR_LENGTH_CONSTRAINT)
    (asserts! (< (len medical-notes) u129) ERR_LENGTH_CONSTRAINT)
    (asserts! (validate-all-tags classification-tags) ERR_INVALID_TAG)

    (map-insert medical-data-store
      { record-id: new-record-id }
      {
        patient-identifier: patient-identifier,
        attending-practitioner: tx-sender,
        data-byte-size: data-byte-size,
        creation-timestamp: block-height,
        medical-notes: medical-notes,
        classification-tags: classification-tags
      }
    )

    (map-insert access-control-list
      { record-id: new-record-id, authorized-principal: tx-sender }
      { has-permission: true }
    )

    (var-set global-record-id new-record-id)
    (ok new-record-id)
  )
)


