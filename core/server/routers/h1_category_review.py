"""Operator review of H1 report exclusions after a confirmed finding exists."""

from __future__ import annotations

import asyncio
import sqlite3
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from core.base.scope import canonical_origin
from core.bounty.h1_active_admission import (
    H1ActiveAdmissionError, fetch_h1_active_snapshot,
)
from core.bounty.h1_category_review import (
    H1CategoryReviewDenied, prepare_h1_category_review,
    validate_h1_category_review_record,
)
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_report_review import require_h1_report_review_present
from core.data.db import Database
from core.epistemic.ledger import load_canonical_session_read_model
from core.foundry.authorization import get_envelope
from core.server.routers.auth import verify_sensitive_token


router = APIRouter(tags=["foundry"])

_REVIEWABLE_FINDING_TOOLS = {
    "derived_artifact_stale_effect_v1": "derived_artifact_canonical_evidence",
    "derived_artifact_one_use_replay_v1": "derived_artifact_one_use_canonical_evidence",
}


class H1CategoryDecisionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    exclusion_id: str = Field(min_length=1, max_length=128)
    applicability: Literal["applicable", "inapplicable", "unknown"]
    reason: str = Field(min_length=1, max_length=280)


class H1CategoryReviewProposalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str = Field(min_length=1, max_length=128)
    finding_id: str = Field(pattern=r"^find-[0-9a-f]{64}$")
    h1_program_handle: str = Field(
        max_length=128, pattern=r"^[a-z0-9][a-z0-9_-]*$",
    )
    decisions: list[H1CategoryDecisionInput] = Field(max_length=256)


class H1CategoryReviewCommitRequest(H1CategoryReviewProposalRequest):
    review_ref: str = Field(pattern=r"^h1_report_category_review:[0-9a-f]{64}$")
    operator_envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


async def _proposal(
    req: H1CategoryReviewProposalRequest,
) -> tuple[str, dict[str, Any], bool, Any]:
    """Rebuild one canonical finding and recheck current H1 policy, read-only."""

    try:
        read_model = load_canonical_session_read_model(req.session_id)
        finding = next(
            item for item in read_model.findings if item.id == req.finding_id
        )
        if (
            finding.session_id != req.session_id
            or finding.confirmation_level != "confirmed"
            or finding.metadata.get("finding_class") not in _REVIEWABLE_FINDING_TOOLS
            or len(finding.citations) != 1
            or len(finding.active_proof) != 1
        ):
            raise ValueError("finding shape")
        observation = next(
            item for item in read_model.observations
            if item.id == finding.citations[0].observation_id
        )
        if (
            observation.id != finding.active_proof[0].observation_id
            or observation.tool.name != _REVIEWABLE_FINDING_TOOLS[
                finding.metadata["finding_class"]
            ]
            or observation.identity.session_id != req.session_id
        ):
            raise ValueError("finding source")
        origin = canonical_origin(observation.target)
        if origin is None or origin.as_url() != observation.identity.target_origin:
            raise ValueError("finding target")
        original = get_envelope(observation.identity.authorization_envelope_id)
        if (
            original is None
            or not original.is_approved()
            or original.envelope_id != observation.identity.authorization_envelope_id
            or original.attestation_signature
            != observation.identity.authorization_envelope_ref.removeprefix(
                "authorization_envelope:"
            )
            or original.authorized_origins != [origin.as_url()]
            or original.target_handle != req.h1_program_handle
        ):
            raise ValueError("finding authority")
        snapshot = await asyncio.to_thread(
            fetch_h1_active_snapshot, HackerOneClient(),
            handle=req.h1_program_handle, target_url=origin.as_url(),
        )
        admission = snapshot.admit(original)
        if not admission.allows(origin.as_url()) or not snapshot.report_hold:
            raise ValueError("report review not required or admitted")
        require_h1_report_review_present(
            req.session_id, expected_review_digest=snapshot.review_digest,
        )
        review_ref, material, held = prepare_h1_category_review(
            snapshot,
            session_id=req.session_id,
            finding_id=finding.id,
            finding_commitment=finding.commitment,
            finding_observed_at=observation.timestamp,
            original_envelope_id=original.envelope_id,
            decisions=[item.model_dump() for item in req.decisions],
        )
    except (
        StopIteration, TypeError, KeyError, ValueError, OSError,
        H1ActiveAdmissionError, H1CategoryReviewDenied,
    ) as exc:
        raise HTTPException(
            status_code=409, detail="h1_category_review_context_unavailable"
        ) from exc
    return review_ref, material, held, original


@router.post("/h1-report-category-review-proposal")
async def propose_h1_category_review(
    req: H1CategoryReviewProposalRequest, response: Response,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    review_ref, material, held, original = await _proposal(req)
    return {
        "status": "proposed", "review_ref": review_ref,
        "required_signed_workflow": review_ref,
        "finding_id": material["finding_id"],
        "finding_commitment": material["finding_commitment"],
        "target_origin": material["target_origin"],
        "h1_program_handle": material["handle"],
        "researcher_identity": original.researcher_identity,
        "required_authorization_basis_marker": (
            f"h1_active_review_sha256:{material['review_digest']}"
        ),
        "review_digest": material["review_digest"],
        "scope_digest": material["scope_digest"],
        "program_digest": material["program_digest"],
        "exclusions_digest": material["exclusions_digest"],
        "decisions": material["decisions"],
        "report_hold_if_recorded": held,
        "executable": False,
        "automatic_submission_eligible": False,
    }


@router.post("/h1-report-category-review")
async def record_h1_category_review(
    req: H1CategoryReviewCommitRequest, response: Response,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    review_ref, material, held, original = await _proposal(req)
    operator = get_envelope(req.operator_envelope_id)
    if operator is None or review_ref != req.review_ref:
        raise HTTPException(status_code=409, detail="h1_category_review_signature_unavailable")
    record = {
        "schema_version": 1,
        "review_ref": review_ref,
        "material": material,
        "operator_envelope_id": operator.envelope_id,
        "operator_envelope_signature": operator.attestation_signature,
        "operator_identity": operator.researcher_identity,
        "report_hold": held,
    }
    try:
        validate_h1_category_review_record(
            record,
            session_review_digest=material["review_digest"],
            session_prohibitions_count=material["report_prohibitions_count"],
            expected_session_id=req.session_id,
            expected_finding_id=req.finding_id,
            expected_finding_commitment=material["finding_commitment"],
            expected_original_envelope_id=original.envelope_id,
        )
        await Database.instance().insert_h1_category_review(record)
    except (ValueError, sqlite3.DatabaseError) as exc:
        raise HTTPException(
            status_code=409, detail="h1_category_review_record_refused"
        ) from exc
    return {
        "status": "recorded", "review_ref": review_ref,
        "finding_id": req.finding_id, "report_hold": held,
        "automatic_submission_eligible": False,
    }


__all__ = ["router"]
