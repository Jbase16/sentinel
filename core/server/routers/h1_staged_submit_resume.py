"""Resume one counted H1 email-code signup after a proven pre-click bridge failure.

This route never reserves another account slot or accepts a caller-selected
browser command. It replays the stored marked submit and its reviewed suffix
in the original pending native window only.
"""

from __future__ import annotations

import asyncio
from copy import deepcopy
import json
import logging
import os
import re
import stat
import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.base.scope import canonical_origin
from core.bounty.h1_active_admission import H1ActiveAdmissionError, fetch_h1_active_snapshot
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_client import HackerOneClient
from core.foundry.authorization import get_envelope
from core.foundry.driver_native import GhostNativeDriver
from core.foundry.h1_pending_signup_receipt import load_pending_h1_receipt
from core.foundry.h1_staged_email_code import reviewed_h1_email_code_suffix
from core.foundry.h1_staged_signup import is_reviewed_h1_signup_recipe
from core.foundry.recipe import StepKind
from core.foundry.recipe_store import load_recipe
from core.foundry.replay import RecipeReplayer, ReplayState
from core.foundry.signup import SignupJobState, get_orchestrator
from core.foundry.vault import PersonaVault, _vault_dir
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.driver import (
    DriverCommandError, DriverUnavailable, PersonaWindowUnavailable,
    node_manager, persona_session_binding,
)
from core.server.routers.h1_pending_signup_resume import (
    H1PendingSignupResumeRequest, resume_h1_pending_signup_endpoint,
)


router = APIRouter(tags=["foundry"])
logger = logging.getLogger(__name__)
_LOCK = asyncio.Lock()
_PRECLICK_ERROR = (
    "DriverCommandError: Node execution failed: No active browser session"
)
_STATUS_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}\.json\Z")


class H1StagedSubmitResumeRequest(BaseModel):
    job_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    status_filename: str = Field(min_length=6, max_length=133)


def _private_status(filename: str) -> dict[str, Any]:
    """Read one operator-captured status beside this Foundry's private vault."""

    if _STATUS_NAME.fullmatch(filename) is None:
        raise ValueError("H1 pre-click status filename is invalid")
    path = _vault_dir().parent / filename
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or not 0 < info.st_size <= 8192
    ):
        raise ValueError("H1 pre-click status is not private")
    status = json.loads(path.read_text())
    if not isinstance(status, dict):
        raise ValueError("H1 pre-click status is malformed")
    return status


def _submit_index(recipe) -> int:
    indices = [
        index for index, step in enumerate(recipe.steps)
        if step.kind is StepKind.CLICK
        and step.metadata.get("account_creation_submit") is True
    ]
    if (
        len(indices) != 1
        or not reviewed_h1_email_code_suffix(recipe, indices[0])
    ):
        raise ValueError("H1 staged submit recipe changed")
    return indices[0]


def _validate_preclick_status(
    status: dict[str, Any], receipt: dict[str, Any], submit_index: int,
    vault: PersonaVault,
) -> None:
    fields = {
        "job_id": "job_id", "h1_attempt_id": "attempt_id",
        "recipe_id": "recipe_id", "persona_id": "persona_id",
        "service_handle": "service_handle", "envelope_id": "envelope_id",
        "native_session_id": "native_session_id",
        "pending_window_id": "pending_window_id",
    }
    if (
        receipt["source"] != "native_job"
        or any(status.get(key) != receipt[value] for key, value in fields.items())
        or status.get("state") != SignupJobState.UNVERIFIED.value
        or status.get("replay_state") != ReplayState.FAILED.value
        or status.get("steps_executed") != submit_index
        or status.get("error") != _PRECLICK_ERROR
        or status.get("audit_outcomes") != ["reserved", "submitted_unverified"]
        or not isinstance(status.get("created_at"), (int, float))
        or not isinstance(status.get("finished_at"), (int, float))
        or status["created_at"] > receipt["submit_at"]
        or status["finished_at"] < receipt["submit_at"]
        or status["finished_at"] > time.time() + 60
    ):
        raise ValueError("H1 staged pre-click failure does not match receipt")
    audit = vault.audit_records(persona_id=receipt["persona_id"])
    attempts = [
        record.outcome for record in audit
        if record.service_handle == receipt["service_handle"]
        and (record.record_id == receipt["attempt_id"]
             or record.attempt_of == receipt["attempt_id"])
    ]
    if attempts != ["reserved", "submitted_unverified"]:
        raise ValueError("H1 staged submit audit changed")


def _claim_once(job_id: str, attempt_id: str) -> None:
    root = _vault_dir().parent / "h1_staged_submit_claims"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("H1 staged submit claim store is not private")
    path = root / f"job-{job_id}.claim"
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(descriptor, "w") as stream:
        json.dump({"job_id": job_id, "attempt_id": attempt_id}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    directory_fd = os.open(root, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


async def _current_review(recipe, persona, envelope, receipt):
    client = HackerOneClient()
    username = client.credential_username()
    current = await asyncio.to_thread(
        fetch_h1_active_snapshot, client,
        handle=receipt["target_handle"], target_url=recipe.steps[0].url,
    )
    admission = current.admit(envelope)
    if (
        username != envelope.researcher_identity
        or current.target_origin != receipt["target_origin"]
        or current.target_url != recipe.steps[0].url
        or current.required_basis_marker != receipt["review_marker"]
        or required_per_request_header(
            current.program.policy, target_url=recipe.steps[0].url,
        ) is not None
        or not is_reviewed_h1_signup_recipe(
            recipe, persona, envelope, receipt["review_marker"],
            credential_username=username,
        )
        or any(
            not admission.allows(step.url)
            for step in recipe.steps if step.kind is StepKind.NAVIGATE
        )
    ):
        raise ValueError("H1 staged submit review changed")


async def _pending_register_window(receipt, signup_url: str) -> None:
    pending_id = receipt["pending_window_id"]
    session_id = receipt["native_session_id"]
    before = await persona_session_binding(pending_id)
    if (
        before.session_id != session_id
        or before.current_url != signup_url
        or canonical_origin(before.current_url) is None
        or canonical_origin(before.current_url).as_url()
        != receipt["target_origin"]
    ):
        raise ValueError("H1 staged submit native window changed")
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
        after != before
        or not isinstance(observed, dict)
        or observed.get("form_count") != 1
        or observed.get("email_input_count") != 1
        or observed.get("password_input_count") != 1
        or observed.get("visible_error_category") != "none"
        or observed.get("verification_prompt_visible") is not False
    ):
        raise ValueError("H1 staged submit form changed")


async def _continue_counted_attempt(job, recipe, persona, envelope, receipt, submit_index):
    orch = get_orchestrator()
    try:
        # This review is immediately before the first possible target mutation.
        await _current_review(recipe, persona, envelope, receipt)
        await _pending_register_window(receipt, recipe.steps[0].url)
        driver = await GhostNativeDriver.from_pending_window(
            receipt["native_session_id"], receipt["pending_window_id"],
        )
        suffix = deepcopy(recipe)
        suffix.steps = suffix.steps[submit_index:]
        outcome = await RecipeReplayer(driver).run(
            suffix, persona,
            challenge_handler=orch._get_bus().as_handler(),
            audit_account_creation=False,
        )
        outcome.steps_executed += submit_index
        job._outcome = outcome
        job.error = outcome.error
    except Exception as exc:
        job.error = f"{type(exc).__name__}: {exc}"
    finally:
        # A click or code transition alone never proves account identity.
        job.state = SignupJobState.UNVERIFIED
        job.finished_at = time.time()
        if job._outcome is not None and job._outcome.state is ReplayState.COMPLETED:
            from core.foundry.h1_post_confirm_receipt import (
                save_post_confirm_h1_receipt,
            )

            try:
                save_post_confirm_h1_receipt(job)
            except (OSError, ValueError, TypeError):
                logger.exception("H1 post-confirm receipt could not be saved")
        orch._tasks.pop(job.job_id, None)


@router.post("/signup/h1-staged-submit-resume")
async def resume_h1_staged_submit_endpoint(
    req: H1StagedSubmitResumeRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Continue only the original marked submit and email-code suffix once."""

    async with _LOCK:
        try:
            status = _private_status(req.status_filename)
            receipt = load_pending_h1_receipt(req.job_id)
            recipe = load_recipe(receipt["recipe_id"])
            envelope = get_envelope(receipt["envelope_id"])
            vault = PersonaVault()
            persona = vault.get_persona(receipt["persona_id"])
            if recipe is None or envelope is None or persona is None:
                raise ValueError("H1 staged submit authority unavailable")
            submit_index = _submit_index(recipe)
            _validate_preclick_status(status, receipt, submit_index, vault)
            job = get_orchestrator().get_job(req.job_id)
            if job is None:
                await resume_h1_pending_signup_endpoint(
                    H1PendingSignupResumeRequest(job_id=req.job_id), True,
                )
                job = get_orchestrator().get_job(req.job_id)
            if job is None:
                raise ValueError("H1 staged submit job unavailable")
            async with get_orchestrator().verification_lock(job.job_id):
                if (
                    job.state is not SignupJobState.UNVERIFIED
                    or job.h1_recovery
                    or any(getattr(job, key) != receipt[value] for key, value in {
                        "job_id": "job_id", "h1_attempt_id": "attempt_id",
                        "recipe_id": "recipe_id", "persona_id": "persona_id",
                        "service_handle": "service_handle", "envelope_id": "envelope_id",
                        "native_session_id": "native_session_id",
                        "pending_window_id": "pending_window_id",
                        "h1_review_marker": "review_marker",
                        "h1_recipe_token": "recipe_token",
                        "h1_envelope_signature": "envelope_signature",
                        "h1_persona_email_hash": "persona_email_hash",
                        "h1_target_origin": "target_origin",
                        "h1_target_handle": "target_handle",
                        "h1_submit_at": "submit_at",
                    }.items())
                    or job._outcome is not None and (
                        job._outcome.state is not ReplayState.FAILED
                        or job._outcome.steps_executed != submit_index
                        or job._outcome.error != _PRECLICK_ERROR
                    )
                ):
                    raise ValueError("H1 staged submit job changed")
                await _current_review(recipe, persona, envelope, receipt)
                await _pending_register_window(receipt, recipe.steps[0].url)
                _claim_once(job.job_id, receipt["attempt_id"])
                job.state = SignupJobState.RUNNING
                job.error = None
                task = asyncio.create_task(
                    _continue_counted_attempt(
                        job, recipe, persona, envelope, receipt, submit_index,
                    ),
                    name=f"h1-staged-resume-{job.job_id[:8]}",
                )
                get_orchestrator()._tasks[job.job_id] = task
        except HTTPException:
            raise
        except (
            H1ActiveAdmissionError, OSError, ValueError, TypeError,
            DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
        ) as exc:
            raise HTTPException(
                status_code=409, detail="h1_staged_submit_resume_unavailable",
            ) from exc
        return job.to_dict()
