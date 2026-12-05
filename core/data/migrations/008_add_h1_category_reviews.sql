CREATE TABLE h1_report_category_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    review_ref TEXT NOT NULL UNIQUE,
    review_json TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    FOREIGN KEY (session_id) REFERENCES sessions(id)
);

CREATE INDEX idx_h1_report_category_reviews_finding
    ON h1_report_category_reviews(session_id, finding_id, id);
