CREATE TABLE h1_owned_cleanup_obligations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    obligation_ref TEXT NOT NULL UNIQUE,
    guided_session_ref TEXT NOT NULL UNIQUE,
    capture_role TEXT NOT NULL CHECK (capture_role IN ('secure_exemplar', 'fresh_for_experiment')),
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
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    CHECK ((capture_ref IS NULL) = (candidate_id IS NULL)),
    CHECK ((proposal_ref IS NULL) = (profile_ref IS NULL)),
    CHECK ((state = 'verified') = (verified_receipt_id IS NOT NULL))
);

CREATE INDEX idx_h1_owned_cleanup_pending
    ON h1_owned_cleanup_obligations(state, id DESC);
