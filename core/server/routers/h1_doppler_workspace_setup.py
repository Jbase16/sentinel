"""One owned free Doppler workspace after a reviewed H1 email-code signup.

This is a fixed native UI continuation, not a caller-defined recipe. The
original signup attempt is reused; workspace creation never reserves another
account slot or establishes account identity by itself.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import stat
import time
import uuid
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from core.base.scope import canonical_origin
from core.behavior.normalize import stable_hash
from core.bounty.h1_active_admission import H1ActiveAdmissionError, fetch_h1_active_snapshot
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_client import HackerOneClient
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.foundry.driver_native import GhostNativeDriver
from core.foundry.h1_pending_signup_receipt import load_pending_h1_receipt
from core.foundry.h1_post_confirm_receipt import load_post_confirm_h1_receipt
from core.foundry.recipe_store import load_recipe
from core.foundry.replay import ReplayState
from core.foundry.signup import SignupJobState, get_orchestrator
from core.foundry.vault import _vault_dir
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.driver import (
    DriverCommandError, DriverUnavailable, PersonaWindowUnavailable,
    persona_session_binding,
)


router = APIRouter(tags=["foundry"])
_LOCK = asyncio.Lock()
_ORIGIN = "https://dashboard.doppler.com"
_CREATE_URL = _ORIGIN + "/workplace/create"
_OWNED_PATH = re.compile(r"/workplace/[0-9a-f]{20}/getting-started\Z")
_WORKSPACE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{1,34}\Z")
_WORKFLOW_PREFIX = "h1_doppler_workspace_setup_v1:"
_SOURCE_TEXT = "HackerOne bug bounty research"
_SELECTORS = {
    "name": "[data-cy='workplace-name-input']",
    "next": "[data-cy='workplace-create-next-button']:not(:disabled)",
    "developer": "[data-cy='workplace-create-developer-button']",
    "source": "[data-cy='source-selections']",
    "source_other": "Other",
    "source_other_text": "[placeholder='How did you hear about us?']",
    "finish": "[data-cy='workplace-create-button']:not(:disabled)",
}
_FLOW_REF = stable_hash("h1_doppler_workspace_flow", {
    "version": 1,
    "create_url": _CREATE_URL,
    "selectors": _SELECTORS,
    "headings": (
        "Create your workplace", "Select your plan",
        "How did we get on your radar?",
    ),
    "developer_button": "Start for Free",
    "source_other_text": _SOURCE_TEXT,
    "finish_button": "Finish Set Up",
    "owned_path": _OWNED_PATH.pattern,
})


class WorkspaceReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    workspace_name: str = Field(min_length=2, max_length=35)


class WorkspaceCreateRequest(WorkspaceReviewRequest):
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    review_ref: str = Field(pattern=r"^h1_doppler_workspace_review:[0-9a-f]{64}$")


def _css(value: str) -> dict[str, str]:
    return {"by": "css", "value": value}


def _reviewed_job(job_id: str, workspace_name: str) -> tuple[Any, dict[str, Any], Any]:
    if _WORKSPACE_NAME.fullmatch(workspace_name) is None:
        raise ValueError("H1 Doppler workspace name is invalid")
    job = get_orchestrator().get_job(job_id)
    if (
        job is None
        or job.state is not SignupJobState.UNVERIFIED
        or job.h1_recovery
        or job.h1_target_handle != "doppler"
        or job.h1_target_origin != _ORIGIN
        or job.pending_window_id is None
        or job.native_session_id is None
        or job._outcome is not None
        and job._outcome.state is not ReplayState.COMPLETED
        or job.error is not None
    ):
        raise ValueError("H1 Doppler post-confirm job is unavailable")
    receipt = load_pending_h1_receipt(job_id)
    completion = load_post_confirm_h1_receipt(job_id)
    if any(completion[key] != receipt[key] for key in (
        "job_id", "attempt_id", "recipe_id", "persona_id",
        "service_handle", "envelope_id", "native_session_id",
        "pending_window_id", "review_marker", "recipe_token",
        "envelope_signature",
    )):
        raise ValueError("H1 Doppler post-confirm receipt changed")
    if any(getattr(job, key) != receipt[field] for key, field in {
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
    }.items()):
        raise ValueError("H1 Doppler pending receipt changed")
    recipe = load_recipe(receipt["recipe_id"])
    original = get_envelope(receipt["envelope_id"])
    if (
        recipe is None or original is None
        or original.attestation_signature != receipt["envelope_signature"]
        or recipe.origin != _ORIGIN
        or recipe.steps[0].url != _ORIGIN + "/register"
        or job._outcome is not None
        and job._outcome.steps_executed != len(recipe.steps)
    ):
        raise ValueError("H1 Doppler signup authority changed")
    return job, receipt, recipe


async def _current_review(job_id: str, workspace_name: str) -> tuple[Any, dict[str, Any], str, Any]:
    job, receipt, _recipe = _reviewed_job(job_id, workspace_name)
    client = HackerOneClient()
    username = client.credential_username()
    original = get_envelope(receipt["envelope_id"])
    current = await asyncio.to_thread(
        fetch_h1_active_snapshot, client,
        handle="doppler", target_url=_CREATE_URL,
    )
    if (
        username != original.researcher_identity
        or current.target_url != _CREATE_URL
        or current.target_origin != _ORIGIN
        or current.required_basis_marker != receipt["review_marker"]
        or required_per_request_header(
            current.program.policy, target_url=_CREATE_URL,
        ) is not None
        or not current.admit(original).allows(_CREATE_URL)
    ):
        raise ValueError("H1 Doppler current review changed")
    review_ref = stable_hash("h1_doppler_workspace_review", {
        "flow_ref": _FLOW_REF,
        "job_id": job_id,
        "attempt_id": receipt["attempt_id"],
        "persona_id": receipt["persona_id"],
        "pending_window_id": receipt["pending_window_id"],
        "native_session_id": receipt["native_session_id"],
        "original_envelope_signature": receipt["envelope_signature"],
        "review_marker": current.required_basis_marker,
        "workspace_name": workspace_name,
    })
    return job, receipt, review_ref, current


def _setup_envelope(envelope_id: str, review_ref: str, current: Any, username: str) -> Any:
    envelope = get_envelope(envelope_id)
    workflow = _WORKFLOW_PREFIX + review_ref
    if (
        envelope is None
        or envelope.researcher_identity != username
        or envelope.target_handle != "doppler"
        or envelope.authorized_origins != [_ORIGIN]
        or envelope.allowed_workflows != [workflow]
        or envelope.max_accounts_per_service != 0
        or envelope.provisioned_persona_ids_by_origin
        or envelope.signup_persona_ids_by_origin
        or envelope.signup_recipe_ids_by_origin
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or review_ref not in envelope.authorization_basis.split()
        or _FLOW_REF not in envelope.authorization_basis.split()
        or current.required_basis_marker not in envelope.authorization_basis.split()
    ):
        raise ValueError("H1 Doppler workspace envelope invalid")
    envelope.authorize_action(target_origin=_ORIGIN, workflow=workflow)
    if not current.admit(envelope).allows(_CREATE_URL):
        raise ValueError("H1 Doppler workspace path outside scope")
    return envelope


async def _exact_pending_window(receipt: dict[str, Any]) -> None:
    binding = await persona_session_binding(receipt["pending_window_id"])
    if (
        binding.session_id != receipt["native_session_id"]
        or binding.current_url != _CREATE_URL
    ):
        raise ValueError("H1 Doppler setup window changed")


def _store_dir() -> Path:
    return _vault_dir().parent / "h1_doppler_workspaces"


def _claim_once(receipt: dict[str, Any], review_ref: str, envelope: Any, workspace_name: str) -> None:
    """Commit a cleanup obligation before the possibly mutating final click."""

    root = _store_dir()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("H1 Doppler workspace obligation store is not private")
    path = root / f"job-{receipt['job_id']}.json"
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(descriptor, "w") as stream:
        json.dump({
            "version": 1, "job_id": receipt["job_id"],
            "attempt_id": receipt["attempt_id"],
            "persona_id": receipt["persona_id"],
            "pending_window_id": receipt["pending_window_id"],
            "native_session_id": receipt["native_session_id"],
            "review_ref": review_ref,
            "envelope_id": envelope.envelope_id,
            "envelope_signature": envelope.attestation_signature,
            "review_marker": receipt["review_marker"],
            "workspace_name": workspace_name,
            "cleanup_state": "open_submit_may_have_dispatched",
            "workspace_url": None, "created_at": time.time(),
        }, stream, sort_keys=True, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    directory_fd = os.open(root, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _record_created(job_id: str, workspace_url: str) -> None:
    path = _store_dir() / f"job-{job_id}.json"
    data = json.loads(path.read_text())
    if data["job_id"] != job_id or data["workspace_url"] is not None:
        raise ValueError("H1 Doppler workspace obligation changed")
    data["workspace_url"] = workspace_url
    data["cleanup_state"] = "open_created"
    temporary = path.parent / f".job-{job_id}-{uuid.uuid4().hex}.tmp"
    descriptor = os.open(
        temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(data, stream, sort_keys=True, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)


async def _heading(driver: GhostNativeDriver, expected: str) -> None:
    await driver.wait_for(_css("h1"), 10.0)
    if (await driver.extract(_css("h1"), "text")).strip() != expected:
        raise ValueError("H1 Doppler workspace flow changed")


async def _run_fixed_setup(driver: GhostNativeDriver, workspace_name: str,
                           receipt: dict[str, Any]) -> str:
    await _exact_pending_window(receipt)
    await _heading(driver, "Create your workplace")
    await driver.wait_for(_css(_SELECTORS["name"]), 10.0)
    await driver.fill(_css(_SELECTORS["name"]), workspace_name)
    if await driver.extract(_css(_SELECTORS["name"]), "value") != workspace_name:
        raise ValueError("H1 Doppler workspace name did not fill")
    await driver.wait_for(_css(_SELECTORS["next"]), 10.0)
    await driver.click(_css(_SELECTORS["next"]))
    await _heading(driver, "Select your plan")
    await driver.wait_for(_css(_SELECTORS["developer"]), 10.0)
    if (await driver.extract(_css(_SELECTORS["developer"]), "text")).strip() != "Start for Free":
        raise ValueError("H1 Doppler free plan changed")
    await driver.click(_css(_SELECTORS["developer"]))
    await _heading(driver, "How did we get on your radar?")
    await driver.wait_for(_css(_SELECTORS["source"]), 10.0)
    await driver.click({"by": "text", "value": _SELECTORS["source_other"]})
    await driver.wait_for(_css(_SELECTORS["source_other_text"]), 10.0)
    await driver.fill(_css(_SELECTORS["source_other_text"]), _SOURCE_TEXT)
    if await driver.extract(_css(_SELECTORS["source_other_text"]), "value") != _SOURCE_TEXT:
        raise ValueError("H1 Doppler discovery source did not fill")
    await driver.wait_for(_css(_SELECTORS["finish"]), 10.0)
    if (await driver.extract(_css(_SELECTORS["finish"]), "text")).strip() != "Finish Set Up":
        raise ValueError("H1 Doppler final setup control changed")
    await _exact_pending_window(receipt)
    return await driver.current_url()


@router.post("/signup/{job_id}/doppler-workspace/review")
async def review_doppler_workspace_endpoint(
    job_id: str, req: WorkspaceReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    try:
        _job, receipt, review_ref, _current = await _current_review(
            job_id, req.workspace_name,
        )
        await _exact_pending_window(receipt)
    except (H1ActiveAdmissionError, AuthorizationDenied, OSError, ValueError, TypeError,
            DriverUnavailable, DriverCommandError, PersonaWindowUnavailable) as exc:
        raise HTTPException(status_code=409, detail="h1_doppler_workspace_review_unavailable") from exc
    return {
        "review_ref": review_ref, "flow_ref": _FLOW_REF,
        "review_marker": receipt["review_marker"],
        "workflow": _WORKFLOW_PREFIX + review_ref,
        "create_url": _CREATE_URL, "workspace_name": req.workspace_name,
        "plan": "free_developer", "account_attempt_reserved": False,
        "target_mutation_sent": False,
    }


@router.post("/signup/{job_id}/doppler-workspace/create")
async def create_doppler_workspace_endpoint(
    job_id: str, req: WorkspaceCreateRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    async with _LOCK, get_orchestrator().verification_lock(job_id):
        try:
            _job, receipt, review_ref, current = await _current_review(
                job_id, req.workspace_name,
            )
            if review_ref != req.review_ref:
                raise ValueError("H1 Doppler workspace review changed")
            username = HackerOneClient().credential_username()
            envelope = _setup_envelope(req.envelope_id, review_ref, current, username)
            await _exact_pending_window(receipt)
            driver = await GhostNativeDriver.from_pending_window(
                receipt["native_session_id"], receipt["pending_window_id"],
            )
            await _run_fixed_setup(driver, req.workspace_name, receipt)
            # No command following this durable obligation may submit twice.
            _claim_once(receipt, review_ref, envelope, req.workspace_name)
            await driver.click(_css(_SELECTORS["finish"]))
            for _ in range(20):
                observed_url = await driver.current_url()
                if (
                    canonical_origin(observed_url) is not None
                    and canonical_origin(observed_url).as_url() == _ORIGIN
                    and _OWNED_PATH.fullmatch(observed_url.removeprefix(_ORIGIN))
                    and current.admit(envelope).allows(observed_url)
                ):
                    _record_created(job_id, observed_url)
                    return {
                        "status": "owned_workspace_created_unverified_account",
                        "workspace_url": observed_url,
                        "cleanup_obligation": "open", "review_ref": review_ref,
                        "account_attempt_reserved": False,
                        "account_verified": False,
                    }
                await asyncio.sleep(0.5)
            raise ValueError("H1 Doppler workspace creation outcome unknown")
        except (H1ActiveAdmissionError, AuthorizationDenied, OSError, ValueError, TypeError,
                DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
                RuntimeError, TimeoutError) as exc:
            raise HTTPException(
                status_code=409, detail="h1_doppler_workspace_create_unavailable",
            ) from exc
