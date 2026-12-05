"""Restore one audited H1 verified signup to its retained native window."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.base.scope import canonical_origin
from core.bounty.h1_active_admission import H1ActiveAdmissionError
from core.bounty.h1_attribution import required_per_request_header
from core.foundry.h1_verified_signup_receipt import load_verified_h1_receipt
from core.foundry.signup import SignupJob, SignupJobState, get_orchestrator
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.driver import (
    DriverUnavailable, PersonaWindowUnavailable, persona_session_binding,
)
from core.server.routers.h1_signup_verification import _review


router = APIRouter(tags=["foundry"])
_LOCK = asyncio.Lock()


class H1VerifiedSignupResumeRequest(BaseModel):
    job_id: str = Field(pattern=r"^[0-9a-f]{32}$")


@router.post("/signup/h1-verified-resume")
async def resume_h1_verified_signup_endpoint(
    req: H1VerifiedSignupResumeRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Reconstruct proven job state; make no request to the target site."""

    async with _LOCK:
        try:
            receipt = load_verified_h1_receipt(req.job_id)
            # The original pending ID participates in the signed verification
            # profile hash. It is used only to recheck that historical profile;
            # the actual window has already been rekeyed to the persona ID.
            historical = SignupJob(
                job_id=receipt["job_id"],
                recipe_id=receipt["recipe_id"],
                persona_id=receipt["persona_id"],
                service_handle=receipt["service_handle"],
                state=SignupJobState.UNVERIFIED,
                envelope_id=receipt["envelope_id"],
                native_session_id=receipt["native_session_id"],
                h1_attempt_id=receipt["attempt_id"],
                pending_window_id=receipt["pending_window_id"],
                h1_review_marker=receipt["review_marker"],
                h1_recipe_token=receipt["recipe_token"],
                h1_envelope_signature=receipt["envelope_signature"],
                h1_persona_email_hash=receipt["persona_email_hash"],
                h1_target_origin=receipt["target_origin"],
                h1_target_handle=receipt["target_handle"],
                h1_submit_at=receipt["submit_at"],
            )
            profile_ref, current, _, _ = await asyncio.to_thread(
                _review, historical,
                identity_url=receipt["verification_identity_url"],
                email_pointer=receipt["verification_email_pointer"],
                auth_mode=receipt["verification_auth_mode"],
            )
            if (
                profile_ref != receipt["verification_profile_ref"]
                or current.required_basis_marker != receipt["review_marker"]
                or current.target_origin != receipt["target_origin"]
                or required_per_request_header(
                    current.program.policy,
                    target_url=receipt["verification_identity_url"],
                ) is not None
            ):
                raise ValueError("H1 verified signup review changed")
            binding = await persona_session_binding(receipt["persona_id"])
            origin = canonical_origin(binding.current_url)
            if (
                binding.session_id != receipt["native_session_id"]
                or origin is None
                or origin.as_url() != receipt["target_origin"]
            ):
                raise ValueError("H1 verified native window changed")
            job = SignupJob(
                **{
                    field: getattr(historical, field)
                    for field in (
                        "job_id", "recipe_id", "persona_id", "service_handle",
                        "envelope_id", "native_session_id", "h1_attempt_id",
                        "h1_review_marker", "h1_recipe_token",
                        "h1_envelope_signature", "h1_persona_email_hash",
                        "h1_target_origin", "h1_target_handle", "h1_submit_at",
                    )
                },
                state=SignupJobState.VERIFIED,
                pending_window_id=None,
                h1_verified_resumed_from_receipt=True,
                verified_account_record_id=receipt["verified_account_record_id"],
                identity_provenance_root=receipt["identity_provenance_root"],
                identity_capsule_id=receipt["identity_capsule_id"],
                identity_capsule_sha256=receipt["identity_capsule_sha256"],
                verification_profile_ref=profile_ref,
                verification_envelope_id=receipt["verification_envelope_id"],
                verification_identity_url=receipt["verification_identity_url"],
                verification_email_pointer=receipt["verification_email_pointer"],
                verification_auth_mode=receipt["verification_auth_mode"],
            )
            get_orchestrator().register_h1_verified_resumed_job(job)
        except FileNotFoundError as exc:
            raise HTTPException(
                status_code=404, detail="h1_verified_signup_receipt_unavailable",
            ) from exc
        except (
            H1ActiveAdmissionError, OSError, ValueError, TypeError, KeyError,
            DriverUnavailable, PersonaWindowUnavailable,
        ) as exc:
            raise HTTPException(
                status_code=409, detail="h1_verified_signup_resume_unavailable",
            ) from exc
        return job.to_dict()


__all__ = ["router", "resume_h1_verified_signup_endpoint"]
