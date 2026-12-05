"""Read the durable H1 report hold before assembling a submission draft."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from core.base.config import get_config


def _read_h1_report_review(
    session_id: str, *, expected_review_digest: str | None = None,
) -> tuple[dict | None, Path]:
    """Read and validate the immutable H1 session snapshot from durable state.

    Scan sessions without an active H1 review retain their existing candidate
    behavior. New active H1 sessions persist this bounded record before the
    scan starts; this read-only check works after an application restart.
    """

    if not isinstance(session_id, str) or not session_id or session_id == "global_scan":
        raise ValueError("SubmissionCandidate session identity is invalid")
    if expected_review_digest is not None and (
        not isinstance(expected_review_digest, str)
        or len(expected_review_digest) != 64
        or any(char not in "0123456789abcdef" for char in expected_review_digest)
    ):
        raise ValueError("HackerOne report review digest is invalid")
    path = Path(get_config().storage.db_path)
    if not path.is_file():
        if expected_review_digest is not None:
            raise ValueError("HackerOne report review is unavailable")
        return None, path
    try:
        with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2) as conn:
            row = conn.execute(
                "SELECT h1_report_review FROM sessions WHERE id = ?", (session_id,),
            ).fetchone()
    except sqlite3.DatabaseError as exc:
        # Old databases cannot contain a new active H1 review because Scan
        # cannot persist one before migration 007 is applied.
        if isinstance(exc, sqlite3.OperationalError) and (
            "no such table" in str(exc).lower()
            or "no such column" in str(exc).lower()
        ):
            if expected_review_digest is not None:
                raise ValueError("HackerOne report review is unavailable") from exc
            return None, path
        raise ValueError("HackerOne report review is unavailable") from exc
    if row is None or row[0] is None:
        if expected_review_digest is not None:
            raise ValueError("HackerOne report review is unavailable")
        return None, path
    try:
        review = json.loads(row[0])
    except (TypeError, ValueError) as exc:
        raise ValueError("HackerOne report review is invalid") from exc
    if review is None:
        if expected_review_digest is not None:
            raise ValueError("HackerOne report review is unavailable")
        return None, path
    if (
        not isinstance(review, dict)
        or review.get("schema_version") != 1
        or review.get("source") != "h1_active_scope"
        or not isinstance(review.get("review_digest"), str)
        or len(review["review_digest"]) != 64
        or any(char not in "0123456789abcdef" for char in review["review_digest"])
        or type(review.get("report_prohibitions_count")) is not int
        or not 0 <= review["report_prohibitions_count"] <= 10_000
        or type(review.get("report_hold")) is not bool
        or review["report_hold"] != (review["report_prohibitions_count"] > 0)
        or review.get("automatic_report_eligible") is not False
        or review.get("automatic_submission_eligible") is not False
    ):
        raise ValueError("HackerOne report review is invalid")
    if expected_review_digest is not None and review["review_digest"] != expected_review_digest:
        raise ValueError("HackerOne report review digest mismatch")
    return review, path


def require_h1_report_review_present(
    session_id: str, *, expected_review_digest: str,
) -> None:
    """Canonical evidence may be recorded under a valid held report review."""

    _read_h1_report_review(
        session_id, expected_review_digest=expected_review_digest,
    )


def has_h1_category_review(session_id: str) -> bool:
    """Indicate whether per-finding review may release a held report route."""

    if not isinstance(session_id, str) or not session_id:
        return False
    path = Path(get_config().storage.db_path)
    if not path.is_file():
        return False
    try:
        with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2) as conn:
            return conn.execute(
                "SELECT 1 FROM h1_report_category_reviews WHERE session_id = ? LIMIT 1",
                (session_id,),
            ).fetchone() is not None
    except sqlite3.DatabaseError:
        return False


def require_h1_report_review_clear(
    session_id: str, *, expected_review_digest: str | None = None,
    finding_id: str | None = None, finding_commitment: str | None = None,
    original_envelope_id: str | None = None,
) -> None:
    """Refuse a draft unless each report exclusion has a signed clear decision."""

    review, path = _read_h1_report_review(
        session_id, expected_review_digest=expected_review_digest,
    )
    if review is None:
        return
    if not review["report_hold"]:
        if expected_review_digest is None:
            raise ValueError("HackerOne report review binding is missing")
        return
    if not all((finding_id, finding_commitment, original_envelope_id)):
        raise ValueError("HackerOne report prohibitions require review")
    try:
        with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2) as conn:
            row = conn.execute(
                "SELECT review_json FROM h1_report_category_reviews "
                "WHERE session_id = ? AND finding_id = ? ORDER BY id DESC LIMIT 1",
                (session_id, finding_id),
            ).fetchone()
    except sqlite3.DatabaseError as exc:
        raise ValueError("HackerOne report prohibitions require review") from exc
    if row is None:
        raise ValueError("HackerOne report prohibitions require review")
    try:
        from core.bounty.h1_category_review import (
            validate_h1_category_review_record,
        )

        record = json.loads(row[0])
        held = validate_h1_category_review_record(
            record,
            session_review_digest=review["review_digest"],
            session_prohibitions_count=review["report_prohibitions_count"],
            expected_session_id=session_id,
            expected_finding_id=finding_id,
            expected_finding_commitment=finding_commitment,
            expected_original_envelope_id=original_envelope_id,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("HackerOne category review is invalid") from exc
    if held:
        raise ValueError("HackerOne report prohibitions require review")


__all__ = [
    "has_h1_category_review", "require_h1_report_review_clear",
    "require_h1_report_review_present",
]
