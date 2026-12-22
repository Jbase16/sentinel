BEGIN IMMEDIATE;

DROP INDEX idx_h1_owned_cleanup_pending;
ALTER TABLE h1_owned_cleanup_obligations RENAME TO h1_owned_cleanup_obligations_v3;

CREATE TABLE h1_owned_cleanup_obligations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    obligation_ref TEXT NOT NULL UNIQUE,
    guided_session_ref TEXT NOT NULL UNIQUE,
    capture_role TEXT NOT NULL CHECK (capture_role IN (
        'secure_exemplar', 'vulnerable_exemplar', 'fresh_for_experiment',
        'initial_scan_lead'
    )),
    source_scan_id TEXT UNIQUE,
    h1_program_handle TEXT NOT NULL,
    target_origin TEXT NOT NULL,
    owner_persona_id TEXT NOT NULL,
    member_persona_id TEXT NOT NULL,
    h1_review_digest TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    capture_ref TEXT UNIQUE,
    candidate_id TEXT,
    proposal_ref TEXT UNIQUE,
    profile_ref TEXT,
    state TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'abandoned', 'verified')),
    verified_receipt_id TEXT UNIQUE,
    verified_exemplar_ref TEXT UNIQUE,
    owner_absence_source_ref TEXT,
    exemplar_capture_digest TEXT,
    retirement_receipt_id TEXT UNIQUE,
    retirement_manifest_digest TEXT,
    retirement_outcome_digest TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    CHECK ((capture_role = 'initial_scan_lead') = (source_scan_id IS NOT NULL)),
    CHECK ((capture_ref IS NULL) = (candidate_id IS NULL)),
    CHECK ((proposal_ref IS NULL) = (profile_ref IS NULL)),
    CHECK (verified_receipt_id IS NULL OR verified_exemplar_ref IS NULL),
    CHECK ((verified_exemplar_ref IS NULL) = (owner_absence_source_ref IS NULL)),
    CHECK ((verified_exemplar_ref IS NULL) = (exemplar_capture_digest IS NULL)),
    CHECK (verified_exemplar_ref IS NULL OR capture_role = 'vulnerable_exemplar'),
    CHECK ((retirement_receipt_id IS NULL) = (retirement_manifest_digest IS NULL)),
    CHECK (retirement_receipt_id IS NULL OR (
        capture_role = 'initial_scan_lead' AND capture_ref IS NOT NULL
    )),
    CHECK (retirement_outcome_digest IS NULL OR capture_role = 'initial_scan_lead'),
    CHECK (capture_role != 'initial_scan_lead' OR (
        (state = 'verified') = (retirement_outcome_digest IS NOT NULL)
    )),
    CHECK (capture_role != 'initial_scan_lead' OR state != 'verified' OR (
        retirement_receipt_id IS NOT NULL AND
        verified_receipt_id IS NOT NULL AND
        retirement_receipt_id = verified_receipt_id
    )),
    CHECK ((state = 'verified') = (
        verified_receipt_id IS NOT NULL OR verified_exemplar_ref IS NOT NULL
    ))
);

INSERT INTO h1_owned_cleanup_obligations (
    id, obligation_ref, guided_session_ref, capture_role, source_scan_id,
    h1_program_handle, target_origin, owner_persona_id, member_persona_id,
    h1_review_digest, envelope_id, capture_ref, candidate_id, proposal_ref,
    profile_ref, state, verified_receipt_id, verified_exemplar_ref,
    owner_absence_source_ref, exemplar_capture_digest, created_at, updated_at
)
SELECT id, obligation_ref, guided_session_ref, capture_role, source_scan_id,
       h1_program_handle, target_origin, owner_persona_id, member_persona_id,
       h1_review_digest, envelope_id, capture_ref, candidate_id, proposal_ref,
       profile_ref, state, verified_receipt_id, verified_exemplar_ref,
       owner_absence_source_ref, exemplar_capture_digest, created_at, updated_at
FROM h1_owned_cleanup_obligations_v3;

DROP TABLE h1_owned_cleanup_obligations_v3;
CREATE INDEX idx_h1_owned_cleanup_pending
    ON h1_owned_cleanup_obligations(state, id DESC);

COMMIT;
