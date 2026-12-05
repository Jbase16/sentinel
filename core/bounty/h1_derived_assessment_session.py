"""Persist the current H1 review before a derived finding can be promoted."""

from __future__ import annotations

import asyncio
import sqlite3
from dataclasses import dataclass, field

from core.base.scope import canonical_origin
from core.data.db import Database
from core.foundry.authorization import AuthorizationEnvelope

from .h1_active_admission import (
    H1ActiveAdmission,
    H1ActiveAdmissionError,
    H1ActiveSnapshot,
    recheck_h1_active_snapshot,
)
from .h1_client import HackerOneClient


class H1DerivedAssessmentSessionDenied(ValueError):
    """The H1 review or its durable assessment row is unavailable."""


@dataclass(frozen=True)
class H1DerivedAssessmentSession:
    session_id: str
    target_origin: str
    review_digest: str
    report_hold: bool
    admission: H1ActiveAdmission = field(repr=False, compare=False)


async def create_h1_derived_assessment_session(
    *,
    session_id: str,
    target_origin: str,
    snapshot: H1ActiveSnapshot,
    reviewed_envelope: AuthorizationEnvelope,
    client: HackerOneClient | None = None,
    database: Database | None = None,
) -> H1DerivedAssessmentSession:
    """Recheck current H1 authority, then commit a new report-review session.

    The caller must await this before canonical promotion. This helper grants
    no target traffic, finding authority, or report eligibility by itself.
    """

    origin = canonical_origin(target_origin)
    if (
        not isinstance(session_id, str)
        or not session_id.strip()
        or session_id != session_id.strip()
        or session_id == "global_scan"
        or len(session_id) > 128
        or origin is None
        or origin.as_url() != target_origin
        or not isinstance(snapshot, H1ActiveSnapshot)
        or snapshot.target_origin != target_origin
        or not isinstance(reviewed_envelope, AuthorizationEnvelope)
        or reviewed_envelope.authorized_origins != [target_origin]
    ):
        raise H1DerivedAssessmentSessionDenied("h1_derived_assessment_context_invalid")
    try:
        snapshot.admit(reviewed_envelope)
        fresh = await asyncio.to_thread(
            recheck_h1_active_snapshot,
            client if client is not None else HackerOneClient(), snapshot,
        )
        admission = fresh.admit(
            reviewed_envelope, expected_review_digest=snapshot.review_digest,
        )
        if not admission.allows(fresh.target_url):
            raise H1DerivedAssessmentSessionDenied(
                "h1_derived_assessment_target_not_admitted"
            )
    except H1ActiveAdmissionError as exc:
        raise H1DerivedAssessmentSessionDenied(str(exc)) from exc

    prohibition_count = fresh.report_prohibitions_count
    review = {
        "schema_version": 1,
        "source": "h1_active_scope",
        "review_digest": fresh.review_digest,
        "report_prohibitions_count": prohibition_count,
        "report_hold": fresh.report_hold,
        "automatic_report_eligible": False,
        "automatic_submission_eligible": False,
    }
    store = database if database is not None else Database.instance()
    try:
        await store.insert_h1_assessment_session(
            session_id=session_id, target_origin=target_origin, report_review=review,
        )
    except sqlite3.IntegrityError as exc:
        # A retry after a completed insert must keep the original review row.
        # No upsert is permitted: a different row at this ID is a collision.
        try:
            existing = await store.get_session(session_id)
        except Exception as read_exc:
            raise H1DerivedAssessmentSessionDenied(
                "h1_derived_assessment_persist_failed"
            ) from read_exc
        if (
            not isinstance(existing, dict)
            or existing.get("target") != target_origin
            or existing.get("h1_report_review") != review
        ):
            raise H1DerivedAssessmentSessionDenied(
                "h1_derived_assessment_collision"
            ) from exc
    except Exception as exc:
        raise H1DerivedAssessmentSessionDenied(
            "h1_derived_assessment_persist_failed"
        ) from exc
    return H1DerivedAssessmentSession(
        session_id=session_id,
        target_origin=target_origin,
        review_digest=fresh.review_digest,
        report_hold=review["report_hold"],
        admission=admission,
    )


__all__ = [
    "H1DerivedAssessmentSession",
    "H1DerivedAssessmentSessionDenied",
    "create_h1_derived_assessment_session",
]
