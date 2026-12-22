BEGIN IMMEDIATE;

DROP INDEX idx_h1_owned_cleanup_pending;
ALTER TABLE h1_owned_cleanup_obligations RENAME TO h1_owned_cleanup_obligations_v1;

CREATE TABLE h1_owned_cleanup_obligations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    obligation_ref TEXT NOT NULL UNIQUE,
    guided_session_ref TEXT NOT NULL UNIQUE,
    capture_role TEXT NOT NULL CHECK (capture_role IN (
        'secure_exemplar', 'vulnerable_exemplar', 'fresh_for_experiment'
    )),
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
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    CHECK ((capture_ref IS NULL) = (candidate_id IS NULL)),
    CHECK ((proposal_ref IS NULL) = (profile_ref IS NULL)),
    CHECK (verified_receipt_id IS NULL OR verified_exemplar_ref IS NULL),
    CHECK ((verified_exemplar_ref IS NULL) = (owner_absence_source_ref IS NULL)),
    CHECK ((verified_exemplar_ref IS NULL) = (exemplar_capture_digest IS NULL)),
    CHECK (verified_exemplar_ref IS NULL OR capture_role = 'vulnerable_exemplar'),
    CHECK ((state = 'verified') = (
        verified_receipt_id IS NOT NULL OR verified_exemplar_ref IS NOT NULL
    ))
);

INSERT INTO h1_owned_cleanup_obligations (
    id, obligation_ref, guided_session_ref, capture_role, h1_program_handle,
    target_origin, owner_persona_id, member_persona_id, h1_review_digest,
    envelope_id, capture_ref, candidate_id, proposal_ref, profile_ref, state,
    verified_receipt_id, created_at, updated_at
)
SELECT id, obligation_ref, guided_session_ref, capture_role, h1_program_handle,
       target_origin, owner_persona_id, member_persona_id, h1_review_digest,
       envelope_id, capture_ref, candidate_id, proposal_ref, profile_ref, state,
       verified_receipt_id, created_at, updated_at
FROM h1_owned_cleanup_obligations_v1;

DROP TABLE h1_owned_cleanup_obligations_v1;
CREATE INDEX idx_h1_owned_cleanup_pending
    ON h1_owned_cleanup_obligations(state, id DESC);

COMMIT;
