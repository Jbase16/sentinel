"""Rebind one submitted H1 signup to its retained native window after restart."""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.base.scope import canonical_origin
from core.bounty.h1_active_admission import (
    H1ActiveAdmissionError,
    fetch_h1_active_snapshot,
)
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_client import HackerOneClient
from core.foundry.authorization import get_envelope
from core.foundry.h1_pending_signup_receipt import load_pending_h1_receipt
from core.foundry.recipe_store import load_recipe
from core.foundry.signup import SignupJob, SignupJobState, get_orchestrator
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.driver import (
    DriverCommandError,
    DriverUnavailable,
    PersonaWindowUnavailable,
    node_manager,
    persona_session_binding,
)


router = APIRouter(tags=["foundry"])
_LOCK = asyncio.Lock()


class H1PendingSignupResumeRequest(BaseModel):
    job_id: str = Field(pattern=r"^[0-9a-f]{32}$")


@router.post("/signup/h1-pending-resume")
async def resume_h1_pending_signup_endpoint(
    req: H1PendingSignupResumeRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Restore local job state only; the account remains unverified."""

    async with _LOCK:
        try:
            receipt = load_pending_h1_receipt(req.job_id)
            recipe = load_recipe(receipt["recipe_id"])
            envelope = get_envelope(receipt["envelope_id"])
            if recipe is None or envelope is None:
                raise ValueError("H1 pending signup authority unavailable")
            client = HackerOneClient()
            username = client.credential_username()
            if username != envelope.researcher_identity:
                raise ValueError("H1 pending signup researcher changed")
            current = await asyncio.to_thread(
                fetch_h1_active_snapshot, client,
                handle=receipt["target_handle"],
                target_url=recipe.steps[0].url,
            )
            if (
                current.target_origin != receipt["target_origin"]
                or current.target_url != recipe.steps[0].url
                or current.required_basis_marker != receipt["review_marker"]
                or not current.admit(envelope).allows(recipe.steps[0].url)
                or required_per_request_header(
                    current.program.policy, target_url=recipe.steps[0].url,
                ) is not None
            ):
                raise ValueError("H1 pending signup review changed")
            pending_id = receipt["pending_window_id"]
            session_id = receipt["native_session_id"]
            resource_digest = recipe.provenance.get("native_resource_manifest_digest")
            before = await persona_session_binding(pending_id)
            if (
                before.session_id != session_id
                or getattr(before, "native_resource_manifest_digest", None) != resource_digest
                or canonical_origin(before.current_url) is None
                or canonical_origin(before.current_url).as_url()
                != receipt["target_origin"]
            ):
                raise ValueError("H1 pending signup native window changed")
            observed = await node_manager.send_command({
                "request_id": uuid.uuid4().hex,
                "command": "h1_signup_page_diagnostic",
                "session_id": session_id,
                "args": {
                    "persona": pending_id,
                    "expected_origin": receipt["target_origin"],
                },
            }, timeout=5.0)
            after = await persona_session_binding(pending_id)
            if (
                not isinstance(observed, dict)
                or before.session_id != after.session_id
                or before.current_url != after.current_url
                or getattr(after, "native_resource_manifest_digest", None) != resource_digest
            ):
                raise ValueError("H1 pending signup native window changed")
            job = SignupJob(
                job_id=receipt["job_id"],
                recipe_id=receipt["recipe_id"],
                persona_id=receipt["persona_id"],
                service_handle=receipt["service_handle"],
                state=SignupJobState.UNVERIFIED,
                envelope_id=receipt["envelope_id"],
                native_session_id=session_id,
                h1_attempt_id=receipt["attempt_id"],
                pending_window_id=pending_id,
                h1_review_marker=receipt["review_marker"],
                h1_recipe_token=receipt["recipe_token"],
                h1_envelope_signature=receipt["envelope_signature"],
                h1_persona_email_hash=receipt["persona_email_hash"],
                h1_target_origin=receipt["target_origin"],
                h1_target_handle=receipt["target_handle"],
                h1_submit_at=receipt["submit_at"],
                h1_resumed_from_receipt=True,
            )
            get_orchestrator().register_h1_resumed_job(job)
        except FileNotFoundError as exc:
            raise HTTPException(
                status_code=404, detail="h1_pending_signup_receipt_unavailable",
            ) from exc
        except (
            H1ActiveAdmissionError, OSError, ValueError, TypeError,
            DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
        ) as exc:
            raise HTTPException(
                status_code=409, detail="h1_pending_signup_resume_unavailable",
            ) from exc
        return job.to_dict()
