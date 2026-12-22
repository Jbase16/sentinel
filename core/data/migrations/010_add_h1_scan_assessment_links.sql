-- A promoted H1 derived finding keeps its own canonical assessment session.
-- This immutable relation lets an originating URL scan discover that session
-- without copying the finding into the scan's ledger or weakening its review.
CREATE TABLE h1_scan_assessment_links (
    link_ref TEXT PRIMARY KEY,
    parent_scan_id TEXT NOT NULL,
    child_assessment_session_id TEXT NOT NULL UNIQUE,
    lead_manifest_digest TEXT NOT NULL,
    original_candidate_id TEXT NOT NULL,
    effect_receipt_id TEXT NOT NULL UNIQUE,
    effect_receipt_digest TEXT NOT NULL,
    canonical_finding_id TEXT NOT NULL UNIQUE,
    h1_review_digest TEXT NOT NULL,
    target_origin TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (parent_scan_id, lead_manifest_digest, original_candidate_id),
    CHECK (parent_scan_id != child_assessment_session_id),
    FOREIGN KEY (parent_scan_id) REFERENCES sessions(id),
    FOREIGN KEY (child_assessment_session_id) REFERENCES sessions(id)
);

CREATE INDEX idx_h1_scan_assessment_links_parent
    ON h1_scan_assessment_links(parent_scan_id, created_at);
