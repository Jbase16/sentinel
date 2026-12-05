"""Review the two owned Doppler pilot workspaces before bounded cleanup.

The shape step reads an exact retained native persona window and saves a
private screenshot. It does not submit the irreversible delete action.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import stat
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from core.base.scope import canonical_origin
from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    COMPLETED, BehavioralReceiptStore, ReceiptStoreError,
    redacted_receipt_context,
)
from core.bounty.h1_active_admission import H1ActiveAdmissionError, fetch_h1_active_snapshot
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_client import HackerOneClient
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.foundry.driver_native import GhostNativeDriver
from core.foundry.h1_verified_signup_receipt import load_verified_h1_receipt
from core.foundry.signup import SignupJobState, get_orchestrator
from core.foundry.vault import PersonaVault, _vault_dir
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.driver import (
    DriverCommandError, DriverUnavailable, PersonaWindowUnavailable,
    _persona_interaction_controls, persona_session_binding,
)


router = APIRouter(tags=["foundry"])
logger = logging.getLogger(__name__)
_LOCK = asyncio.Lock()
_ORIGIN = "https://dashboard.doppler.com"
_OWNED_URL = re.compile(r"https://dashboard\.doppler\.com/workplace/([0-9a-f]{20})/getting-started\Z")
_WORKSPACE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{1,34}\Z")
_FLOW_REF = stable_hash("h1_doppler_workspace_cleanup_shape_flow", {
    "version": 1, "target_origin": _ORIGIN,
    "settings_path": "/workplace/{owned_id}/settings",
    "native_observation": "retained_persona_controls_and_private_png",
})
_SHAPE_WORKFLOW_PREFIX = "h1_doppler_workspace_cleanup_shape_v1:"
_DELETE_OPENER_TEXT = "Delete Workplace"
_MODAL_FLOW_REF = stable_hash("h1_doppler_workspace_cleanup_modal_flow", {
    "version": 1,
    "opener_text": _DELETE_OPENER_TEXT,
    "opener_is_non_submit_button": True,
    "opener_selector": "unique_saved_main_suffix_with_live_text_and_type",
    "settings_documentation": "https://docs.doppler.com/docs/workplace-settings",
    "documentation_confirms_name_and_reason_after_opener": True,
    "final_confirmation_authorized": False,
})
_MODAL_WORKFLOW_PREFIX = "h1_doppler_workspace_cleanup_modal_shape_v1:"
_MODAL_RETRY_WORKFLOW_PREFIX = "h1_doppler_workspace_cleanup_modal_retry_v1:"
_ADVANCE_FLOW_REF = stable_hash("h1_doppler_workspace_cleanup_advance_flow", {
    "version": 1, "button_text": "Continue",
    "button_selector": "unique_full_root_locator",
    "current_own_user_identity_required": True,
    "final_confirmation_authorized": False,
})
_ADVANCE_WORKFLOW_PREFIX = "h1_doppler_workspace_cleanup_advance_v1:"
_FINAL_FORM = "form:has(textarea):has(input[type='checkbox'])"
_FINAL_REASON = "Authorized security research test workspace cleanup."
_FINAL_FILL_FLOW_REF = stable_hash("h1_doppler_workspace_cleanup_final_fill_flow", {
    "version": 1, "fields": ["exact_owned_workspace_name", "reason"],
    "account_delete_checkbox": "must_remain_unchecked",
    "final_confirmation_authorized": False,
})
_FINAL_FILL_WORKFLOW_PREFIX = "h1_doppler_workspace_cleanup_final_fill_v1:"
_FINAL_DELETE_FLOW_REF = stable_hash("h1_doppler_workspace_cleanup_final_delete_flow", {
    "version": 1, "action": "one_use_final_submit",
    "account_delete_checkbox": "must_remain_unchecked",
    "workspace_cleanup_closes_on_submit": False,
})
_FINAL_DELETE_WORKFLOW_PREFIX = "h1_doppler_workspace_cleanup_final_delete_v1:"
_REAUTH_URL = _ORIGIN + "/login/reauth"
_RECOVERED_MFA_SETUP_URL = _ORIGIN + "/login/mfa/setup"
_REAUTH_QUERY_KEYS = frozenset({
    "hasGitHubAuth", "hasGoogleAuth", "isGitHubAuthRequired",
    "isGoogleAuthRequired", "usingSAML",
})
_REAUTH_FLOW_REF = stable_hash("h1_doppler_reauth_shape_flow", {
    "version": 1, "target_url": _REAUTH_URL,
    "native_observation": "retained_verified_persona_controls_and_private_png",
})
_REAUTH_WORKFLOW_PREFIX = "h1_doppler_reauth_shape_v1:"
_REAUTH_FORM = "form:has(input[type='password'])"
_REAUTH_PASSWORD = _REAUTH_FORM + " input[type='password']"
_REAUTH_BUTTON = _REAUTH_FORM + " button"
_REAUTH_ACTION_FLOW_REF = stable_hash("h1_doppler_reauth_one_shot_flow", {
    "version": 1, "form": _REAUTH_FORM,
    "password_input": _REAUTH_PASSWORD,
    "submit_button": _REAUTH_BUTTON,
    "expected_method": "post", "expected_action": "/login/reauth",
    "expected_input_name": "password",
    "expected_button_text": "Reauthenticate",
    "claim_before_password_and_submit": True,
})
_REAUTH_ACTION_WORKFLOW_PREFIX = "h1_doppler_reauth_once_v1:"
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


class WorkspaceCleanupReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    peer_job_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    capture_envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    capture_receipt_id: str = Field(pattern=r"^behavioral-[0-9a-f]{64}$")
    active_session_ref: str | None = Field(
        default=None, pattern=r"^h1_doppler_owned_session:[0-9a-f]{64}$",
    )


class WorkspaceCleanupShapeRequest(WorkspaceCleanupReviewRequest):
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    review_ref: str = Field(pattern=r"^h1_doppler_workspace_cleanup_review:[0-9a-f]{64}$")


class WorkspaceCleanupModalShapeRequest(WorkspaceCleanupShapeRequest):
    settings_shape_ref: str = Field(
        pattern=r"^h1_doppler_workspace_cleanup_shape:[0-9a-f]{64}$",
    )


class WorkspaceCleanupOpenerReviewRequest(WorkspaceCleanupReviewRequest):
    review_ref: str = Field(pattern=r"^h1_doppler_workspace_cleanup_review:[0-9a-f]{64}$")
    settings_shape_ref: str = Field(
        pattern=r"^h1_doppler_workspace_cleanup_shape:[0-9a-f]{64}$",
    )


class WorkspaceCleanupModalRetryReviewRequest(WorkspaceCleanupOpenerReviewRequest):
    identity_recheck_envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class WorkspaceCleanupModalRetryOnceRequest(WorkspaceCleanupModalRetryReviewRequest):
    retry_review_ref: str = Field(
        pattern=r"^h1_doppler_workspace_cleanup_modal_retry_review:[0-9a-f]{64}$",
    )
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class WorkspaceCleanupAdvanceReviewRequest(WorkspaceCleanupOpenerReviewRequest):
    modal_shape_ref: str = Field(
        pattern=r"^h1_doppler_workspace_cleanup_modal_shape:[0-9a-f]{64}$",
    )
    identity_recheck_envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class WorkspaceCleanupAdvanceOnceRequest(WorkspaceCleanupAdvanceReviewRequest):
    advance_review_ref: str = Field(
        pattern=r"^h1_doppler_workspace_cleanup_advance_review:[0-9a-f]{64}$",
    )
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class WorkspaceCleanupFinalReviewRequest(WorkspaceCleanupAdvanceOnceRequest):
    advance_shape_ref: str = Field(
        pattern=r"^h1_doppler_workspace_cleanup_advance_shape:[0-9a-f]{64}$",
    )


class WorkspaceCleanupFinalFillRequest(WorkspaceCleanupFinalReviewRequest):
    form_ref: str = Field(pattern=r"^h1_doppler_workspace_cleanup_final_form:[0-9a-f]{64}$")
    fill_envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class WorkspaceCleanupFinalDeleteRequest(WorkspaceCleanupFinalFillRequest):
    fill_ref: str = Field(pattern=r"^h1_doppler_workspace_cleanup_final_fill:[0-9a-f]{64}$")
    delete_envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    approved_workspace_name: str = Field(min_length=2, max_length=35)
    confirm_permanent_workspace_deletion: bool
    confirm_account_must_remain: bool


class DopplerReauthShapeRequest(WorkspaceCleanupReviewRequest):
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    review_ref: str = Field(pattern=r"^h1_doppler_reauth_review:[0-9a-f]{64}$")


class DopplerReauthFormReviewRequest(WorkspaceCleanupReviewRequest):
    review_ref: str = Field(pattern=r"^h1_doppler_reauth_review:[0-9a-f]{64}$")
    shape_ref: str = Field(pattern=r"^h1_doppler_reauth_shape:[0-9a-f]{64}$")


class DopplerReauthOnceRequest(DopplerReauthFormReviewRequest):
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    form_ref: str = Field(pattern=r"^h1_doppler_reauth_form:[0-9a-f]{64}$")


@dataclass(frozen=True)
class _Review:
    job_id: str
    persona_id: str
    native_session_id: str
    workspace_name: str
    workspace_url: str
    settings_url: str
    review_ref: str
    capture_receipt_id: str
    current: Any
    username: str
    active_session_ref: str | None = None


@dataclass(frozen=True)
class _ReauthReview:
    owned: _Review
    review_ref: str
    current: Any
    reauth_url: str
    reauth_url_ref: str


class _OpenerEvidenceError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class _FinalFormSettleError(ValueError):
    def __init__(self, code: str, last_code: str = "none"):
        super().__init__("Doppler final form did not settle")
        self.code = code
        self.last_code = last_code


class _FinalFormDescriptorError(ValueError):
    def __init__(self, code: str):
        if code not in {
            "attribute_format", "method", "name_type", "name_placeholder",
            "reason_placeholder", "checkbox_unchecked", "cancel_text",
            "submit_text", "action_url",
        }:
            code = "attribute_format"
        super().__init__(
            "Doppler final form action changed" if code == "action_url"
            else "Doppler final form descriptor changed"
        )
        self.code = code


def _css(value: str) -> dict[str, str]:
    return {"by": "css", "value": value}


def _private_json(path: Path) -> dict[str, Any]:
    parent = path.parent.lstat()
    info = path.lstat()
    if (
        not stat.S_ISDIR(parent.st_mode)
        or parent.st_uid != os.geteuid()
        or stat.S_IMODE(parent.st_mode) != 0o700
        or path.is_symlink()
        or not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or not 0 < info.st_size <= 8192
    ):
        raise ValueError("Doppler cleanup obligation is not private")
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise ValueError("Doppler cleanup obligation is malformed")
    return value


def _owned_obligation(job_id: str, verified: dict[str, Any]) -> tuple[str, str]:
    persona_id = verified["persona_id"]
    workspace_url = verified["verification_identity_url"]
    match = _OWNED_URL.fullmatch(workspace_url)
    if match is None:
        raise ValueError("Doppler owned workspace URL is invalid")
    workspace_id = match.group(1)
    root = _vault_dir().parent
    current_path = root / "h1_doppler_workspaces" / f"job-{job_id}.json"
    if current_path.exists():
        record = _private_json(current_path)
        if (
            record.get("version") != 1
            or record.get("job_id") != job_id
            or record.get("persona_id") != persona_id
            or record.get("attempt_id") != verified["attempt_id"]
            or record.get("native_session_id") != verified["native_session_id"]
            or record.get("review_marker") != verified["review_marker"]
            or record.get("workspace_url") != workspace_url
            or record.get("cleanup_state") != "open_created"
            or not isinstance(record.get("workspace_name"), str)
            or _WORKSPACE_NAME.fullmatch(record["workspace_name"]) is None
        ):
            raise ValueError("Doppler owned workspace obligation changed")
        original = get_envelope(record["envelope_id"])
        if (
            original is None or not original.signature_is_valid()
            or original.attestation_signature != record["envelope_signature"]
        ):
            raise ValueError("Doppler owned workspace setup authority changed")
        return record["workspace_name"], workspace_url
    legacy = []
    for path in root.glob("*-owned-workspace-cleanup.json"):
        record = _private_json(path)
        if (
            record.get("origin") == _ORIGIN
            and record.get("owner_persona_id") == persona_id
            and record.get("workspace_path") == f"/workplace/{workspace_id}"
        ):
            legacy.append(record)
    if len(legacy) != 1:
        raise ValueError("Doppler owned workspace obligation unavailable")
    record = legacy[0]
    if (
        set(record) != {
            "cleanup_requirement", "creation_observation", "origin",
            "owner_persona_id", "plan", "program", "state",
            "workspace_name", "workspace_path",
        }
        or record["state"] != "open"
        or record["program"] != "doppler"
        or not isinstance(record["workspace_name"], str)
        or _WORKSPACE_NAME.fullmatch(record["workspace_name"]) is None
    ):
        raise ValueError("Doppler legacy owned workspace obligation changed")
    return record["workspace_name"], workspace_url


def _completed_capture(
    envelope_id: str, receipt_id: str,
    owner: dict[str, Any], peer: dict[str, Any],
) -> Any:
    envelope = get_envelope(envelope_id)
    owner_id = owner["persona_id"]
    peer_id = peer["persona_id"]
    owner_url = owner["verification_identity_url"]
    peer_url = peer["verification_identity_url"]
    if (
        envelope is None or not envelope.signature_is_valid()
        or envelope.target_handle != "doppler"
        or envelope.authorized_origins != [_ORIGIN]
        or owner_id == peer_id or owner_url == peer_url
        or envelope.h1_capture_urls_by_origin_and_persona != {
            _ORIGIN: {owner_id: owner_url, peer_id: peer_url}
        }
    ):
        raise ValueError("Doppler owned capture authority changed")
    receipt = BehavioralReceiptStore().load(receipt_id.removeprefix("behavioral-"))
    if receipt is None:
        raise ValueError("Doppler owned capture receipt unavailable")
    pair = receipt.outcome.get("capture_pair") if receipt.outcome else None
    lineage = receipt.outcome.get("native_artifact_lineage") if receipt.outcome else None
    contexts = {
        redacted_receipt_context(
            target_origin=_ORIGIN, envelope_id=envelope_id,
            source_persona_id=source, peer_persona_id=other,
        )
        for source, other in ((owner_id, peer_id), (peer_id, owner_id))
    }
    if (
        receipt.receipt_id != receipt_id
        or receipt.state != COMPLETED
        or receipt.context not in contexts
        or not isinstance(receipt.outcome, dict)
        or receipt.outcome.get("status") != "captured_no_proposal"
        or receipt.outcome.get("finding") is not None
        or receipt.outcome.get("finding_authority") is not False
        or receipt.outcome.get("finding_confirmed") is not False
        or receipt.outcome.get("proposal_count") != 0
        or receipt.outcome.get("proposal_refs") != []
        or not isinstance(lineage, dict)
        or lineage.get("status") != "analyzed"
        or lineage.get("candidate_count") != 0
        or not isinstance(pair, dict)
        or any(
            not isinstance(pair.get(role), dict)
            or pair[role].get("records", 0) < 1
            or pair[role].get("limit_reached") is not False
            for role in ("source", "peer")
        )
    ):
        raise ValueError("Doppler owned capture receipt changed")
    return envelope


async def _current_review(job_id: str, req: WorkspaceCleanupReviewRequest) -> _Review:
    if job_id == req.peer_job_id:
        raise ValueError("Doppler cleanup requires two distinct verified owners")
    verified = load_verified_h1_receipt(job_id)
    peer = load_verified_h1_receipt(req.peer_job_id)
    if (
        peer["target_origin"] != _ORIGIN
        or peer["target_handle"] != "doppler"
        or peer["review_marker"] != verified["review_marker"]
    ):
        raise ValueError("Doppler peer verified account changed")
    job = get_orchestrator().get_job(job_id)
    owner_id = verified["persona_id"]
    if verified["target_origin"] != _ORIGIN or verified["target_handle"] != "doppler":
        raise ValueError("Doppler owned verified account changed")
    active_session_id = verified["native_session_id"]
    active_review_marker = verified["review_marker"]
    if req.active_session_ref is None:
        if (
            job is None or job.state is not SignupJobState.VERIFIED
            or job.h1_recovery or job.pending_window_id is not None
            or job.persona_id != owner_id
            or job.native_session_id != verified["native_session_id"]
            or job.verified_account_record_id != verified["verified_account_record_id"]
            or job.h1_target_origin != _ORIGIN
            or job.h1_target_handle != "doppler"
        ):
            raise ValueError("Doppler owned verified account changed")
    else:
        from core.server.routers.h1_doppler_owned_session_recovery import (
            load_recovered_doppler_owned_session,
        )
        recovered = await asyncio.to_thread(
            load_recovered_doppler_owned_session,
            req.active_session_ref, job_id=job_id,
        )
        active_session_id = recovered["native_session_id"]
        active_review_marker = recovered["review_marker"]
        if (
            active_session_id == verified["native_session_id"]
            or recovered["persona_id"] != owner_id
            or recovered["verified_account_record_id"]
            != verified["verified_account_record_id"]
            or not 0 <= time.time() - recovered["verified_at"] <= 6 * 3600
        ):
            raise ValueError("Doppler recovered account binding changed")
        binding = await persona_session_binding(owner_id)
        if binding.session_id != active_session_id:
            raise ValueError("Doppler recovered native window changed")
    name, workspace_url = _owned_obligation(job_id, verified)
    _owned_obligation(req.peer_job_id, peer)
    capture_envelope = _completed_capture(
        req.capture_envelope_id, req.capture_receipt_id, verified, peer,
    )
    workspace_id = _OWNED_URL.fullmatch(workspace_url).group(1)
    settings_url = f"{_ORIGIN}/workplace/{workspace_id}/settings"
    client = HackerOneClient()
    username = client.credential_username()
    current = await asyncio.to_thread(
        fetch_h1_active_snapshot, client,
        handle="doppler", target_url=settings_url,
    )
    if (
        username != capture_envelope.researcher_identity
        or current.target_url != settings_url
        or current.target_origin != _ORIGIN
        or current.required_basis_marker != active_review_marker
        or verified["review_marker"] not in capture_envelope.authorization_basis.split()
        or required_per_request_header(current.program.policy, target_url=settings_url) is not None
    ):
        raise ValueError("Doppler owned current H1 review changed")
    review_binding = {
        "flow_ref": _FLOW_REF, "job_id": job_id,
        "peer_job_id": req.peer_job_id,
        "persona_id": owner_id, "native_session_id": active_session_id,
        "peer_persona_id": peer["persona_id"],
        "peer_workspace_url": peer["verification_identity_url"],
        "workspace_name": name, "workspace_url": workspace_url,
        "settings_url": settings_url,
        "capture_envelope_id": req.capture_envelope_id,
        "capture_receipt_id": req.capture_receipt_id,
        "capture_envelope_signature": capture_envelope.attestation_signature,
        "review_marker": current.required_basis_marker,
    }
    if req.active_session_ref is not None:
        review_binding["active_session_ref"] = req.active_session_ref
    review_ref = stable_hash("h1_doppler_workspace_cleanup_review", review_binding)
    return _Review(
        job_id, owner_id, active_session_id, name,
        workspace_url, settings_url, review_ref, req.capture_receipt_id,
        current, username, req.active_session_ref,
    )


def _shape_envelope(envelope_id: str, reviewed: _Review) -> Any:
    envelope = get_envelope(envelope_id)
    workflow = _SHAPE_WORKFLOW_PREFIX + reviewed.review_ref
    if (
        envelope is None
        or envelope.researcher_identity != reviewed.username
        or envelope.target_handle != "doppler"
        or envelope.authorized_origins != [_ORIGIN]
        or envelope.allowed_workflows != [workflow]
        or envelope.max_accounts_per_service != 0
        or envelope.provisioned_persona_ids_by_origin
        or envelope.signup_persona_ids_by_origin
        or envelope.signup_recipe_ids_by_origin
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or reviewed.review_ref not in envelope.authorization_basis.split()
        or _FLOW_REF not in envelope.authorization_basis.split()
        or reviewed.capture_receipt_id not in envelope.authorization_basis.split()
        or reviewed.current.required_basis_marker not in envelope.authorization_basis.split()
    ):
        raise ValueError("Doppler cleanup shape envelope invalid")
    envelope.authorize_action(target_origin=_ORIGIN, workflow=workflow)
    if not reviewed.current.admit(envelope).allows(reviewed.settings_url):
        raise ValueError("Doppler cleanup settings outside scope")
    return envelope


async def _reauth_review(job_id: str, req: WorkspaceCleanupReviewRequest) -> _ReauthReview:
    owned = await _current_review(job_id, req)
    reauth_url = await _validated_reauth_window(owned)
    reauth_url_ref = stable_hash("h1_doppler_reauth_url", reauth_url)
    client = HackerOneClient()
    current = await asyncio.to_thread(
        fetch_h1_active_snapshot, client,
        handle="doppler", target_url=reauth_url,
    )
    if (
        client.credential_username() != owned.username
        or current.target_url != reauth_url
        or current.target_origin != _ORIGIN
        or current.required_basis_marker != owned.current.required_basis_marker
        or required_per_request_header(
            current.program.policy, target_url=reauth_url,
        ) is not None
    ):
        raise ValueError("Doppler reauth current H1 review changed")
    review_ref = stable_hash("h1_doppler_reauth_review", {
        "flow_ref": _REAUTH_FLOW_REF,
        "owned_review_ref": owned.review_ref,
        "reauth_url_ref": reauth_url_ref,
        "review_marker": current.required_basis_marker,
    })
    return _ReauthReview(owned, review_ref, current, reauth_url, reauth_url_ref)


def _reauth_envelope(envelope_id: str, reviewed: _ReauthReview) -> Any:
    envelope = get_envelope(envelope_id)
    workflow = _REAUTH_WORKFLOW_PREFIX + reviewed.review_ref
    if (
        envelope is None
        or envelope.researcher_identity != reviewed.owned.username
        or envelope.target_handle != "doppler"
        or envelope.authorized_origins != [_ORIGIN]
        or envelope.allowed_workflows != [workflow]
        or envelope.max_accounts_per_service != 0
        or envelope.provisioned_persona_ids_by_origin
        or envelope.signup_persona_ids_by_origin
        or envelope.signup_recipe_ids_by_origin
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or reviewed.review_ref not in envelope.authorization_basis.split()
        or reviewed.owned.review_ref not in envelope.authorization_basis.split()
        or reviewed.reauth_url_ref not in envelope.authorization_basis.split()
        or _REAUTH_FLOW_REF not in envelope.authorization_basis.split()
        or reviewed.owned.capture_receipt_id not in envelope.authorization_basis.split()
        or reviewed.current.required_basis_marker not in envelope.authorization_basis.split()
    ):
        raise ValueError("Doppler reauth shape envelope invalid")
    envelope.authorize_action(target_origin=_ORIGIN, workflow=workflow)
    if not reviewed.current.admit(envelope).allows(reviewed.reauth_url):
        raise ValueError("Doppler reauth path outside scope")
    return envelope


async def _validated_reauth_window(owned: _Review) -> str:
    binding = await persona_session_binding(owned.persona_id)
    parsed = urlsplit(binding.current_url)
    if (
        binding.session_id != owned.native_session_id
        or canonical_origin(binding.current_url) is None
        or canonical_origin(binding.current_url).as_url() != _ORIGIN
        or parsed.path != "/login/reauth"
        or parsed.fragment
        or not 1 <= len(parsed.query) <= 256
    ):
        raise ValueError("Doppler reauth native owner window changed")
    pairs = [part.split("=", 1) for part in parsed.query.split("&")]
    if (
        len(pairs) != len(_REAUTH_QUERY_KEYS)
        or any(len(pair) != 2 for pair in pairs)
        or {pair[0] for pair in pairs} != _REAUTH_QUERY_KEYS
        or len({pair[0] for pair in pairs}) != len(pairs)
        or any(pair[1] not in {"true", "false"} for pair in pairs)
    ):
        raise ValueError("Doppler reauth query changed")
    return binding.current_url


async def _exact_reauth_window(reviewed: _ReauthReview) -> None:
    if await _validated_reauth_window(reviewed.owned) != reviewed.reauth_url:
        raise ValueError("Doppler reauth native URL changed")


def _window_location(reviewed: _Review, current_url: str) -> tuple[str, str]:
    if current_url == reviewed.workspace_url:
        return "workspace", "-"
    if current_url == reviewed.settings_url:
        return "settings", "-"
    origin = canonical_origin(current_url)
    if origin is None or origin.as_url() != _ORIGIN:
        return "cross_origin", "-"
    path = urlsplit(current_url).path
    if path in {"/login", "/sign-in", "/signin"}:
        return "login", "-"
    own_settings = urlsplit(reviewed.settings_url).path
    if path.startswith(own_settings + "/"):
        section = path[len(own_settings) + 1:]
        if re.fullmatch(r"[a-z][a-z-]{0,31}", section):
            return "own_settings_child", section
    if path.startswith("/workplace/"):
        return "workplace_other", "-"
    return "same_origin_other", "-"


def _recovered_window_location(reviewed: _Review, current_url: str) -> str:
    if current_url == _RECOVERED_MFA_SETUP_URL:
        return "mfa_setup"
    if current_url == reviewed.workspace_url:
        return "owned_workspace"
    if current_url == reviewed.settings_url:
        return "owned_settings"
    origin = canonical_origin(current_url)
    if origin is None or origin.as_url() != _ORIGIN:
        return "cross_origin"
    if urlsplit(current_url).path == "/login":
        return "login"
    return "other_same_origin"


def _recovered_path_variant(reviewed: _Review, current_url: str) -> str:
    origin = canonical_origin(current_url)
    if origin is None or origin.as_url() != _ORIGIN:
        return "other"
    path = urlsplit(current_url).path
    if path == "/login/mfa/setup":
        return "mfa_setup"
    if path == "/login/mfa/email":
        return "mfa_email"
    if path == "/login/mfa/otp":
        return "mfa_otp"
    if path == urlsplit(reviewed.workspace_url).path:
        return "owned_workspace"
    if path == urlsplit(reviewed.settings_url).path:
        return "owned_settings"
    if path == "/login":
        return "login"
    return "other"


@router.post("/signup/{job_id}/doppler-workspace-cleanup/recovered-window-state")
async def doppler_workspace_cleanup_recovered_window_state_endpoint(
    job_id: str, req: WorkspaceCleanupReviewRequest, response: Response,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Read only the proven recovered owner's native location after a redirect."""

    response.headers["Cache-Control"] = "no-store"
    try:
        if req.active_session_ref is None:
            raise ValueError("Doppler cleanup recovered session required")
        reviewed = await _current_review(job_id, req)
        binding = await persona_session_binding(reviewed.persona_id)
        if binding.session_id != reviewed.native_session_id:
            raise ValueError("Doppler recovered native owner changed")
        driver = await GhostNativeDriver.from_pending_window(
            reviewed.native_session_id, reviewed.persona_id,
        )
        current_url = await driver.current_url()
        rebound = await persona_session_binding(reviewed.persona_id)
        if (
            not isinstance(current_url, str)
            or not 1 <= len(current_url) <= 4096
            or binding.current_url != current_url
            or rebound.session_id != reviewed.native_session_id
            or rebound.current_url != current_url
            or await driver.current_url() != current_url
        ):
            raise ValueError("Doppler recovered native URL changed")
    except (
        H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
        OSError, ValueError, TypeError, KeyError, RuntimeError, TimeoutError,
        DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
    ) as exc:
        raise HTTPException(
            status_code=409, detail="h1_doppler_recovered_window_state_unavailable",
        ) from exc
    return {
        "location": _recovered_window_location(reviewed, current_url),
        "path_variant": _recovered_path_variant(reviewed, current_url),
        "query_present": bool(urlsplit(current_url).query),
        "fragment_present": bool(urlsplit(current_url).fragment),
        "url_sha256": hashlib.sha256(current_url.encode()).hexdigest(),
        "identity_proof_bound": True,
    }


@router.get("/signup/{job_id}/doppler-workspace-cleanup/window-path")
async def doppler_workspace_cleanup_window_path_endpoint(
    job_id: str, response: Response,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Expose only the retained verified owner's current path for diagnosis."""

    response.headers["Cache-Control"] = "no-store"
    try:
        verified = load_verified_h1_receipt(job_id)
        job = get_orchestrator().get_job(job_id)
        if (
            job is None or job.state is not SignupJobState.VERIFIED
            or job.h1_recovery or job.pending_window_id is not None
            or job.persona_id != verified["persona_id"]
            or job.native_session_id != verified["native_session_id"]
            or job.verified_account_record_id != verified["verified_account_record_id"]
            or verified["target_origin"] != _ORIGIN
            or verified["target_handle"] != "doppler"
        ):
            raise ValueError("Doppler cleanup verified owner changed")
        binding = await persona_session_binding(verified["persona_id"])
        origin = canonical_origin(binding.current_url)
        parsed = urlsplit(binding.current_url)
        path = parsed.path
        if (
            binding.session_id != verified["native_session_id"]
            or origin is None or origin.as_url() != _ORIGIN
            or not 1 <= len(path) <= 256 or not path.startswith("/")
            or any(ord(character) < 33 or ord(character) > 126 for character in path)
            or len(parsed.query) > 1024
        ):
            raise ValueError("Doppler cleanup owner path unavailable")
        query_keys = sorted({
            key for key, _value in parse_qsl(
                parsed.query, keep_blank_values=True, max_num_fields=8,
            )
        })
        if any(re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,31}", key) is None for key in query_keys):
            raise ValueError("Doppler cleanup query keys unavailable")
    except (
        OSError, ValueError, TypeError, KeyError,
        DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
    ) as exc:
        raise HTTPException(
            status_code=409, detail="h1_doppler_workspace_cleanup_window_path_unavailable",
        ) from exc
    return {
        "path": path, "target_origin": _ORIGIN,
        "query_keys": query_keys,
        "fragment_present": bool(parsed.fragment),
        "exact_reauth_url_match": binding.current_url == _REAUTH_URL,
        "session_match": True, "target_traffic_sent": False,
    }


async def _exact_window(
    reviewed: _Review, *, allow_settings: bool = False,
    allow_recovered_setup: bool = False,
) -> None:
    binding = await persona_session_binding(reviewed.persona_id)
    allowed = {reviewed.workspace_url}
    if allow_settings:
        allowed.add(reviewed.settings_url)
    if allow_recovered_setup and reviewed.active_session_ref is not None:
        allowed.add(_RECOVERED_MFA_SETUP_URL)
    if (
        binding.session_id != reviewed.native_session_id
        or binding.current_url not in allowed
    ):
        location, section = _window_location(reviewed, binding.current_url)
        logger.warning(
            "H1 Doppler cleanup owner window mismatch location=%s section=%s session=%s",
            location, section,
            "match" if binding.session_id == reviewed.native_session_id else "changed",
        )
        raise ValueError("Doppler cleanup native owner window changed")


def _private_shape_store(reviewed: _Review, controls: tuple[dict[str, Any], ...],
                         png: bytes) -> tuple[str, Path]:
    if not _PNG_SIGNATURE == png[:8] or not 8 < len(png) <= 4 * 1024 * 1024:
        raise ValueError("Doppler cleanup screenshot unavailable")
    screenshot_sha256 = hashlib.sha256(png).hexdigest()
    shape_ref = stable_hash("h1_doppler_workspace_cleanup_shape", {
        "review_ref": reviewed.review_ref,
        "settings_url": reviewed.settings_url,
        "controls": controls,
        "screenshot_sha256": screenshot_sha256,
    })
    root = _vault_dir().parent / "h1_doppler_workspace_cleanup_shapes"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("Doppler cleanup shape store is not private")
    path = root / f"shape-{shape_ref.removeprefix('h1_doppler_workspace_cleanup_shape:')}.png"
    metadata_path = path.with_suffix(".json")
    metadata = json.dumps({
        "version": 1, "shape_ref": shape_ref,
        "review_ref": reviewed.review_ref,
        "job_id": reviewed.job_id,
        "persona_id": reviewed.persona_id,
        "native_session_id": reviewed.native_session_id,
        "settings_url": reviewed.settings_url,
        "workspace_name": reviewed.workspace_name,
        "capture_receipt_id": reviewed.capture_receipt_id,
        "screenshot_sha256": screenshot_sha256,
        "controls": controls,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    _write_private_once(path, png, maximum_bytes=4 * 1024 * 1024)
    _write_private_once(metadata_path, metadata, maximum_bytes=256 * 1024)
    directory_fd = os.open(root, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return shape_ref, path


def _write_private_once(path: Path, payload: bytes, *, maximum_bytes: int) -> None:
    if not 0 < len(payload) <= maximum_bytes:
        raise ValueError("Doppler cleanup shape artifact exceeds limit")
    try:
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
    except FileExistsError:
        descriptor = os.open(
            path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
        )
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
                or not 0 < info.st_size <= maximum_bytes
                or stream.read(maximum_bytes + 1) != payload
            ):
                raise ValueError("Doppler cleanup shape artifact changed")
        return
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())


def _saved_settings_shape(reviewed: _Review, shape_ref: str) -> tuple[dict[str, Any], ...]:
    digest = shape_ref.removeprefix("h1_doppler_workspace_cleanup_shape:")
    if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise ValueError("Doppler settings shape reference invalid")
    root = _vault_dir().parent / "h1_doppler_workspace_cleanup_shapes"
    metadata_path = root / f"shape-{digest}.json"
    metadata = json.loads(_read_private_bytes(metadata_path, maximum_bytes=256 * 1024))
    if (
        not isinstance(metadata, dict)
        or set(metadata) != {
            "version", "shape_ref", "review_ref", "job_id", "persona_id",
            "native_session_id", "settings_url", "workspace_name",
            "capture_receipt_id", "screenshot_sha256", "controls",
        }
        or metadata["version"] != 1
        or metadata["shape_ref"] != shape_ref
        or metadata["review_ref"] != reviewed.review_ref
        or metadata["job_id"] != reviewed.job_id
        or metadata["persona_id"] != reviewed.persona_id
        or metadata["native_session_id"] != reviewed.native_session_id
        or metadata["settings_url"] != reviewed.settings_url
        or metadata["workspace_name"] != reviewed.workspace_name
        or metadata["capture_receipt_id"] != reviewed.capture_receipt_id
        or not isinstance(metadata["controls"], list)
        or not isinstance(metadata["screenshot_sha256"], str)
    ):
        raise ValueError("Doppler settings saved shape changed")
    png = _read_private_bytes(
        metadata_path.with_suffix(".png"), maximum_bytes=4 * 1024 * 1024,
    )
    if (
        png[:8] != _PNG_SIGNATURE
        or hashlib.sha256(png).hexdigest() != metadata["screenshot_sha256"]
        or stable_hash("h1_doppler_workspace_cleanup_shape", {
            "review_ref": reviewed.review_ref,
            "settings_url": reviewed.settings_url,
            "controls": metadata["controls"],
            "screenshot_sha256": metadata["screenshot_sha256"],
        }) != shape_ref
    ):
        raise ValueError("Doppler settings saved screenshot changed")
    return tuple(metadata["controls"])


def _saved_modal_shape(
    reviewed: _Review, settings_shape_ref: str, modal_shape_ref: str,
    settings_controls: tuple[dict[str, Any], ...],
) -> tuple[dict[str, Any], ...]:
    digest = modal_shape_ref.removeprefix("h1_doppler_workspace_cleanup_modal_shape:")
    if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise ValueError("Doppler modal shape reference invalid")
    root = _vault_dir().parent / "h1_doppler_workspace_cleanup_modal_shapes"
    path = root / f"shape-{digest}.json"
    metadata = json.loads(_read_private_bytes(path, maximum_bytes=256 * 1024))
    if (
        not isinstance(metadata, dict)
        or set(metadata) != {
            "version", "modal_shape_ref", "review_ref", "settings_shape_ref",
            "job_id", "persona_id", "native_session_id", "settings_url",
            "workspace_name", "screenshot_sha256", "opener_index",
            "opener_selector", "opener_type", "controls",
        }
        or metadata["version"] != 1
        or metadata["modal_shape_ref"] != modal_shape_ref
        or metadata["review_ref"] != reviewed.review_ref
        or metadata["settings_shape_ref"] != settings_shape_ref
        or metadata["job_id"] != reviewed.job_id
        or metadata["persona_id"] != reviewed.persona_id
        or metadata["native_session_id"] != reviewed.native_session_id
        or metadata["settings_url"] != reviewed.settings_url
        or metadata["workspace_name"] != reviewed.workspace_name
        or not isinstance(metadata["controls"], list)
        or not isinstance(metadata["opener_index"], int)
        or isinstance(metadata["opener_index"], bool)
        or metadata["opener_index"] != _opener_control(settings_controls)
        or metadata["opener_selector"] != _unique_main_opener_css(
            settings_controls, metadata["opener_index"],
        )
        or metadata["opener_type"] != "button"
        or not isinstance(metadata["screenshot_sha256"], str)
    ):
        raise ValueError("Doppler saved modal shape changed")
    png = _read_private_bytes(path.with_suffix(".png"), maximum_bytes=4 * 1024 * 1024)
    if (
        png[:8] != _PNG_SIGNATURE
        or hashlib.sha256(png).hexdigest() != metadata["screenshot_sha256"]
        or stable_hash("h1_doppler_workspace_cleanup_modal_shape", {
            "review_ref": reviewed.review_ref,
            "settings_shape_ref": settings_shape_ref,
            "settings_url": reviewed.settings_url,
            "controls": metadata["controls"],
            "screenshot_sha256": metadata["screenshot_sha256"],
            "opener_index": metadata["opener_index"],
            "opener_selector": metadata["opener_selector"],
            "opener_type": metadata["opener_type"],
        }) != modal_shape_ref
    ):
        raise ValueError("Doppler saved modal screenshot changed")
    return tuple(metadata["controls"])


def _identity_recheck_result(reviewed: _Review, envelope_id: str) -> str:
    if reviewed.active_session_ref is not None:
        from core.server.routers.h1_doppler_owned_session_recovery import (
            load_recovered_doppler_owned_session,
        )
        active = load_recovered_doppler_owned_session(
            reviewed.active_session_ref, job_id=reviewed.job_id,
        )
        if (
            active["verify_envelope_id"] != envelope_id
            or active["native_session_id"] != reviewed.native_session_id
            or active["review_marker"] != reviewed.current.required_basis_marker
            or not 0 <= time.time() - active["verified_at"] <= 6 * 3600
        ):
            raise ValueError("Doppler recovered current identity proof changed")
        return active["identity_ref"]
    path = (
        _vault_dir().parent / "h1_verified_identity_rechecks"
        / f"result-{envelope_id}.json"
    )
    result = _private_json(path)
    verified = load_verified_h1_receipt(reviewed.job_id)
    envelope = get_envelope(envelope_id)
    age = time.time() - path.stat().st_mtime
    if (
        set(result) != {
            "version", "state", "proof_kind", "reauth_completion_proven",
            "job_id", "verified_account_record_id", "review_ref",
            "review_marker", "envelope_id", "envelope_signature",
            "native_session_id", "anonymous_control", "authenticated_status",
            "identity_body_hash", "identity_provenance_root",
            "identity_capsule_id", "identity_capsule_sha256",
        }
        or result["version"] != 1
        or result["state"] != "verified"
        or result["proof_kind"] != "current_own_user_identity"
        or result["reauth_completion_proven"] is not False
        or result["job_id"] != reviewed.job_id
        or verified["persona_id"] != reviewed.persona_id
        or verified["native_session_id"] != reviewed.native_session_id
        or result["verified_account_record_id"] != verified["verified_account_record_id"]
        or result["review_marker"] != reviewed.current.required_basis_marker
        or result["native_session_id"] != reviewed.native_session_id
        or result["envelope_id"] != envelope_id
        or result["anonymous_control"] != "xhr_json_login"
        or result["authenticated_status"] != 200
        or not 0 <= age <= 6 * 3600
        or any(not isinstance(result[key], str) or not result[key] for key in (
            "review_ref", "identity_body_hash", "identity_provenance_root",
            "identity_capsule_id", "identity_capsule_sha256",
        ))
        or envelope is None
        or not envelope.signature_is_valid()
        or envelope.attestation_signature != result["envelope_signature"]
        or envelope.researcher_identity != reviewed.username
        or envelope.target_handle != "doppler"
        or envelope.authorized_origins != [_ORIGIN]
        or envelope.allowed_workflows != [
            "h1_verified_identity_recheck_v1:" + result["review_ref"]
        ]
        or envelope.max_accounts_per_service != 0
        or envelope.provisioned_persona_ids_by_origin
        or envelope.signup_persona_ids_by_origin
        or envelope.signup_recipe_ids_by_origin
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or reviewed.current.required_basis_marker not in envelope.authorization_basis.split()
        or result["review_ref"] not in envelope.authorization_basis.split()
    ):
        raise ValueError("Doppler current identity proof changed")
    return stable_hash("h1_verified_identity_recheck_result", result)


def _session_claim_path(root: Path, reviewed: _Review) -> Path:
    if reviewed.active_session_ref is None:
        return root / f"job-{reviewed.job_id}.json"
    suffix = reviewed.active_session_ref.split(":", 1)[1]
    return root / f"job-{reviewed.job_id}-session-{suffix}.json"


def _modal_envelope(envelope_id: str, reviewed: _Review, shape_ref: str) -> Any:
    envelope = get_envelope(envelope_id)
    workflow = _MODAL_WORKFLOW_PREFIX + shape_ref
    if (
        envelope is None
        or envelope.researcher_identity != reviewed.username
        or envelope.target_handle != "doppler"
        or envelope.authorized_origins != [_ORIGIN]
        or envelope.allowed_workflows != [workflow]
        or envelope.max_accounts_per_service != 0
        or envelope.provisioned_persona_ids_by_origin
        or envelope.signup_persona_ids_by_origin
        or envelope.signup_recipe_ids_by_origin
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or any(token not in envelope.authorization_basis.split() for token in (
            reviewed.review_ref, shape_ref, _MODAL_FLOW_REF,
            reviewed.capture_receipt_id, reviewed.current.required_basis_marker,
        ))
    ):
        raise ValueError("Doppler modal shape envelope invalid")
    envelope.authorize_action(target_origin=_ORIGIN, workflow=workflow)
    if not reviewed.current.admit(envelope).allows(reviewed.settings_url):
        raise ValueError("Doppler modal settings outside scope")
    return envelope


async def _exact_settings_window(reviewed: _Review) -> None:
    binding = await persona_session_binding(reviewed.persona_id)
    if (
        binding.session_id != reviewed.native_session_id
        or binding.current_url != reviewed.settings_url
    ):
        raise ValueError("Doppler modal owner settings window changed")


def _opener_control(controls: tuple[dict[str, Any], ...]) -> int:
    if not controls:
        raise _OpenerEvidenceError("control_unavailable")
    control = controls[-1]
    if (
        control.get("tag") != "button"
        or control.get("visible") is not True
        or control.get("disabled") is not False
        or control.get("form_method") != "none"
        or control.get("destination") != "none"
        or control.get("submitter") is not False
        or control.get("sensitive_form") is not False
        or control.get("scripted_handler") is not False
    ):
        raise _OpenerEvidenceError("control_changed")
    return len(controls) - 1


def _main_locator_suffix(control: dict[str, Any]) -> tuple[tuple[str, int], ...] | None:
    locator = control.get("locator")
    if not isinstance(locator, list) or not 2 <= len(locator) <= 16:
        return None
    main_positions = [
        index for index, segment in enumerate(locator)
        if isinstance(segment, dict) and segment.get("tag") == "main"
    ]
    if len(main_positions) != 1:
        return None
    suffix = locator[main_positions[0]:]
    if not 2 <= len(suffix) <= 10:
        return None
    parts = []
    for segment in suffix:
        if not isinstance(segment, dict) or set(segment) != {"tag", "sibling_index"}:
            return None
        tag = segment["tag"]
        sibling_index = segment["sibling_index"]
        if (
            not isinstance(tag, str)
            or re.fullmatch(r"[a-z][a-z0-9]{0,31}", tag) is None
            or isinstance(sibling_index, bool)
            or not isinstance(sibling_index, int)
            or not 1 <= sibling_index <= 4096
        ):
            return None
        parts.append((tag, sibling_index))
    return tuple(parts)


def _unique_main_opener_css(
    controls: tuple[dict[str, Any], ...], index: int,
) -> str:
    control = controls[index]
    suffix = _main_locator_suffix(control)
    if (
        control.get("locator_truncated") is not True
        or suffix is None
        or suffix[-1][0] != "button"
        or sum(_main_locator_suffix(other) == suffix for other in controls) != 1
    ):
        raise _OpenerEvidenceError("main_suffix_not_unique")
    return " > ".join(
        f"{tag}:nth-child({sibling_index})" for tag, sibling_index in suffix
    )


async def _delete_opener_observation(
    driver: GhostNativeDriver, controls: tuple[dict[str, Any], ...],
) -> tuple[int, str, str]:
    index = _opener_control(controls)
    css = _unique_main_opener_css(controls, index)
    selector = {"by": "css", "value": css}
    if (await driver.extract(selector, "text")).strip() != _DELETE_OPENER_TEXT:
        raise _OpenerEvidenceError("exact_text_unavailable")
    control_type = (await driver.extract(selector, "attr:type")).strip().lower()
    if len(control_type) > 32 or any(
        ord(character) < 33 or ord(character) > 126 for character in control_type
    ):
        raise _OpenerEvidenceError("type_invalid")
    return index, css, control_type


async def _reviewed_delete_opener(
    driver: GhostNativeDriver, controls: tuple[dict[str, Any], ...],
) -> tuple[int, str, str]:
    index, selector, control_type = await _delete_opener_observation(driver, controls)
    if control_type != "button":
        raise ValueError("Doppler delete opener is not an explicit button")
    return index, selector, control_type


def _full_root_button_css(control: dict[str, Any]) -> str:
    locator = control.get("locator")
    if (
        control.get("locator_truncated") is not False
        or not isinstance(locator, list)
        or not 3 <= len(locator) <= 12
        or locator[0] != {"tag": "html", "sibling_index": 1}
        or locator[1] != {"tag": "body", "sibling_index": 2}
        or not isinstance(locator[-1], dict)
        or locator[-1].get("tag") != "button"
    ):
        raise ValueError("Doppler Continue full locator unavailable")
    parts = []
    for segment in locator:
        if not isinstance(segment, dict) or set(segment) != {"tag", "sibling_index"}:
            raise ValueError("Doppler Continue locator changed")
        tag = segment["tag"]
        sibling_index = segment["sibling_index"]
        if (
            not isinstance(tag, str)
            or re.fullmatch(r"[a-z][a-z0-9]{0,31}", tag) is None
            or isinstance(sibling_index, bool)
            or not isinstance(sibling_index, int)
            or not 1 <= sibling_index <= 4096
        ):
            raise ValueError("Doppler Continue locator changed")
        parts.append(f"{tag}:nth-child({sibling_index})")
    return " > ".join(parts)


async def _reviewed_continue_button(
    driver: GhostNativeDriver, controls: tuple[dict[str, Any], ...],
) -> tuple[int, str, str]:
    candidates = [
        (index, control) for index, control in enumerate(controls)
        if index >= len(controls) - 8
        and control.get("tag") == "button"
        and control.get("visible") is True
        and control.get("disabled") is False
        and control.get("submitter") is False
        and control.get("form_method") == "none"
        and control.get("destination") == "none"
        and control.get("sensitive_form") is False
        and control.get("scripted_handler") is False
        and control.get("locator_truncated") is False
    ]
    if not 1 <= len(candidates) <= 8:
        raise ValueError("Doppler Continue candidates unavailable")
    matches = []
    for index, control in candidates:
        css = _full_root_button_css(control)
        if sum(other.get("locator") == control["locator"] for other in controls) != 1:
            raise ValueError("Doppler Continue locator not unique")
        selector = {"by": "css", "value": css}
        if (await driver.extract(selector, "text")).strip() == "Continue":
            control_type = (await driver.extract(selector, "attr:type")).strip().lower()
            if control_type != "button":
                raise ValueError("Doppler Continue is not an explicit button")
            matches.append((index, css, control_type))
    if len(matches) != 1:
        raise ValueError("Doppler Continue button not unique")
    return matches[0]


def _advance_review_ref(
    reviewed: _Review, settings_shape_ref: str, modal_shape_ref: str,
    identity_ref: str, continue_index: int, continue_css: str,
) -> str:
    return stable_hash("h1_doppler_workspace_cleanup_advance_review", {
        "flow_ref": _ADVANCE_FLOW_REF,
        "review_ref": reviewed.review_ref,
        "settings_shape_ref": settings_shape_ref,
        "modal_shape_ref": modal_shape_ref,
        "identity_ref": identity_ref,
        "continue_index": continue_index,
        "continue_css": continue_css,
        "review_marker": reviewed.current.required_basis_marker,
    })


def _advance_envelope(
    envelope_id: str, reviewed: _Review, advance_review_ref: str,
    modal_shape_ref: str, identity_ref: str,
) -> Any:
    envelope = get_envelope(envelope_id)
    workflow = _ADVANCE_WORKFLOW_PREFIX + advance_review_ref
    if (
        envelope is None
        or envelope.researcher_identity != reviewed.username
        or envelope.target_handle != "doppler"
        or envelope.authorized_origins != [_ORIGIN]
        or envelope.allowed_workflows != [workflow]
        or envelope.max_accounts_per_service != 0
        or envelope.provisioned_persona_ids_by_origin
        or envelope.signup_persona_ids_by_origin
        or envelope.signup_recipe_ids_by_origin
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or any(token not in envelope.authorization_basis.split() for token in (
            _ADVANCE_FLOW_REF, advance_review_ref, reviewed.review_ref,
            modal_shape_ref, identity_ref, reviewed.capture_receipt_id,
            reviewed.current.required_basis_marker,
        ))
    ):
        raise ValueError("Doppler Continue envelope invalid")
    envelope.authorize_action(target_origin=_ORIGIN, workflow=workflow)
    if not reviewed.current.admit(envelope).allows(reviewed.settings_url):
        raise ValueError("Doppler Continue settings outside scope")
    return envelope


def _claim_advance_once(
    reviewed: _Review, modal_shape_ref: str, identity_ref: str,
    advance_review_ref: str, envelope: Any,
) -> None:
    root = _vault_dir().parent / "h1_doppler_workspace_advance_claims"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("Doppler Continue claim store is not private")
    path = _session_claim_path(root, reviewed)
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(descriptor, "w") as stream:
        json.dump({
            "version": 1, "job_id": reviewed.job_id,
            "persona_id": reviewed.persona_id,
            "native_session_id": reviewed.native_session_id,
            "active_session_ref": reviewed.active_session_ref,
            "modal_shape_ref": modal_shape_ref,
            "identity_ref": identity_ref,
            "advance_review_ref": advance_review_ref,
            "envelope_id": envelope.envelope_id,
            "envelope_signature": envelope.attestation_signature,
            "state": "continue_click_may_have_dispatched",
            "created_at": time.time(),
        }, stream, sort_keys=True, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    directory_fd = os.open(root, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _claim_modal_shape_once(reviewed: _Review, shape_ref: str, envelope: Any) -> None:
    root = _vault_dir().parent / "h1_doppler_workspace_modal_claims"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("Doppler modal claim store is not private")
    path = _session_claim_path(root, reviewed)
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(descriptor, "w") as stream:
        json.dump({
            "version": 1, "job_id": reviewed.job_id,
            "persona_id": reviewed.persona_id,
            "native_session_id": reviewed.native_session_id,
            "active_session_ref": reviewed.active_session_ref,
            "review_ref": reviewed.review_ref,
            "settings_shape_ref": shape_ref,
            "envelope_id": envelope.envelope_id,
            "envelope_signature": envelope.attestation_signature,
            "state": "opener_click_may_have_dispatched",
            "created_at": time.time(),
        }, stream, sort_keys=True, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    directory_fd = os.open(root, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _prior_modal_claim(
    reviewed: _Review, new_shape_ref: str,
) -> tuple[str, tuple[dict[str, Any], ...]]:
    if reviewed.active_session_ref is None:
        raise ValueError("Doppler modal retry requires recovered owner")
    root = _vault_dir().parent / "h1_doppler_workspace_modal_claims"
    claim = _private_json(_session_claim_path(root, reviewed))
    if (
        set(claim) != {
            "version", "job_id", "persona_id", "native_session_id",
            "active_session_ref", "review_ref", "settings_shape_ref",
            "envelope_id", "envelope_signature", "state", "created_at",
        }
        or claim["version"] != 1
        or any(claim[key] != getattr(reviewed, key) for key in (
            "job_id", "persona_id", "native_session_id",
            "active_session_ref", "review_ref",
        ))
        or claim["state"] != "opener_click_may_have_dispatched"
        or claim["settings_shape_ref"] == new_shape_ref
        or not isinstance(claim["created_at"], (int, float))
        or isinstance(claim["created_at"], bool)
        or not 0 <= time.time() - claim["created_at"] <= 6 * 3600
    ):
        raise ValueError("Doppler prior modal claim changed")
    original_envelope = get_envelope(claim["envelope_id"])
    original_workflow = _MODAL_WORKFLOW_PREFIX + claim["settings_shape_ref"]
    if (
        original_envelope is None
        or not original_envelope.signature_is_valid()
        or original_envelope.attestation_signature != claim["envelope_signature"]
        or original_envelope.researcher_identity != reviewed.username
        or original_envelope.target_handle != "doppler"
        or original_envelope.authorized_origins != [_ORIGIN]
        or original_envelope.allowed_workflows != [original_workflow]
        or original_envelope.max_accounts_per_service != 0
        or original_envelope.provisioned_persona_ids_by_origin
        or original_envelope.signup_persona_ids_by_origin
        or original_envelope.signup_recipe_ids_by_origin
        or original_envelope.signup_recipe_ids_by_origin_and_persona
        or original_envelope.h1_capture_urls_by_origin_and_persona
        or any(token not in original_envelope.authorization_basis.split() for token in (
            reviewed.review_ref, claim["settings_shape_ref"], _MODAL_FLOW_REF,
            reviewed.capture_receipt_id,
        ))
    ):
        raise ValueError("Doppler prior modal authority changed")
    original_envelope.authorize_action(target_origin=_ORIGIN, workflow=original_workflow)
    old_controls = _saved_settings_shape(reviewed, claim["settings_shape_ref"])
    new_controls = _saved_settings_shape(reviewed, new_shape_ref)
    if new_controls != old_controls:
        raise ValueError("Doppler post-scroll settings controls changed")
    return stable_hash("h1_doppler_workspace_spent_modal_claim", claim), new_controls


def _modal_retry_review_ref(
    reviewed: _Review, new_shape_ref: str, prior_claim_ref: str,
    identity_ref: str, opener_index: int, opener_selector: str,
) -> str:
    return stable_hash("h1_doppler_workspace_cleanup_modal_retry_review", {
        "version": 1, "review_ref": reviewed.review_ref,
        "active_session_ref": reviewed.active_session_ref,
        "settings_shape_ref": new_shape_ref,
        "prior_claim_ref": prior_claim_ref,
        "identity_ref": identity_ref,
        "opener_index": opener_index,
        "opener_selector": opener_selector,
        "opener_type": "button",
        "review_marker": reviewed.current.required_basis_marker,
    })


def _modal_retry_envelope(
    envelope_id: str, reviewed: _Review, shape_ref: str,
    prior_claim_ref: str, identity_ref: str, retry_review_ref: str,
) -> Any:
    envelope = get_envelope(envelope_id)
    workflow = _MODAL_RETRY_WORKFLOW_PREFIX + retry_review_ref
    if (
        envelope is None
        or not envelope.signature_is_valid()
        or envelope.researcher_identity != reviewed.username
        or envelope.target_handle != "doppler"
        or envelope.authorized_origins != [_ORIGIN]
        or envelope.allowed_workflows != [workflow]
        or envelope.max_accounts_per_service != 0
        or envelope.provisioned_persona_ids_by_origin
        or envelope.signup_persona_ids_by_origin
        or envelope.signup_recipe_ids_by_origin
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or any(token not in envelope.authorization_basis.split() for token in (
            reviewed.review_ref, shape_ref, prior_claim_ref, identity_ref,
            retry_review_ref, reviewed.capture_receipt_id,
            reviewed.current.required_basis_marker,
        ))
    ):
        raise ValueError("Doppler modal retry envelope invalid")
    envelope.authorize_action(target_origin=_ORIGIN, workflow=workflow)
    if not reviewed.current.admit(envelope).allows(reviewed.settings_url):
        raise ValueError("Doppler modal retry settings outside scope")
    return envelope


def _claim_modal_retry_once(
    reviewed: _Review, shape_ref: str, prior_claim_ref: str,
    identity_ref: str, retry_review_ref: str, envelope: Any,
) -> None:
    root = _vault_dir().parent / "h1_doppler_workspace_modal_retry_claims"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("Doppler modal retry claim store is not private")
    path = _session_claim_path(root, reviewed)
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(descriptor, "w") as stream:
        json.dump({
            "version": 1, "job_id": reviewed.job_id,
            "persona_id": reviewed.persona_id,
            "native_session_id": reviewed.native_session_id,
            "active_session_ref": reviewed.active_session_ref,
            "review_ref": reviewed.review_ref,
            "settings_shape_ref": shape_ref,
            "prior_claim_ref": prior_claim_ref,
            "identity_ref": identity_ref,
            "retry_review_ref": retry_review_ref,
            "envelope_id": envelope.envelope_id,
            "envelope_signature": envelope.attestation_signature,
            "state": "opener_retry_may_have_dispatched",
            "created_at": time.time(),
        }, stream, sort_keys=True, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    directory_fd = os.open(root, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _private_modal_shape_store(
    reviewed: _Review, settings_shape_ref: str,
    controls: tuple[dict[str, Any], ...], png: bytes,
    opener_index: int, opener_selector: str, opener_type: str,
) -> tuple[str, Path]:
    if png[:8] != _PNG_SIGNATURE or not 8 < len(png) <= 4 * 1024 * 1024:
        raise ValueError("Doppler modal screenshot unavailable")
    screenshot_sha256 = hashlib.sha256(png).hexdigest()
    modal_shape_ref = stable_hash("h1_doppler_workspace_cleanup_modal_shape", {
        "review_ref": reviewed.review_ref,
        "settings_shape_ref": settings_shape_ref,
        "settings_url": reviewed.settings_url,
        "controls": controls,
        "screenshot_sha256": screenshot_sha256,
        "opener_index": opener_index,
        "opener_selector": opener_selector,
        "opener_type": opener_type,
    })
    root = _vault_dir().parent / "h1_doppler_workspace_cleanup_modal_shapes"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("Doppler modal shape store is not private")
    path = root / f"shape-{modal_shape_ref.removeprefix('h1_doppler_workspace_cleanup_modal_shape:')}.png"
    metadata = json.dumps({
        "version": 1, "modal_shape_ref": modal_shape_ref,
        "review_ref": reviewed.review_ref,
        "settings_shape_ref": settings_shape_ref,
        "job_id": reviewed.job_id,
        "persona_id": reviewed.persona_id,
        "native_session_id": reviewed.native_session_id,
        "settings_url": reviewed.settings_url,
        "workspace_name": reviewed.workspace_name,
        "screenshot_sha256": screenshot_sha256,
        "opener_index": opener_index,
        "opener_selector": opener_selector,
        "opener_type": opener_type,
        "controls": controls,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    _write_private_once(path, png, maximum_bytes=4 * 1024 * 1024)
    _write_private_once(path.with_suffix(".json"), metadata, maximum_bytes=256 * 1024)
    directory_fd = os.open(root, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return modal_shape_ref, path


def _private_advance_shape_store(
    reviewed: _Review, modal_shape_ref: str, identity_ref: str,
    advance_review_ref: str, controls: tuple[dict[str, Any], ...], png: bytes,
    continue_index: int, continue_css: str,
) -> tuple[str, Path]:
    if png[:8] != _PNG_SIGNATURE or not 8 < len(png) <= 4 * 1024 * 1024:
        raise ValueError("Doppler advanced form screenshot unavailable")
    screenshot_sha256 = hashlib.sha256(png).hexdigest()
    advance_shape_ref = stable_hash("h1_doppler_workspace_cleanup_advance_shape", {
        "advance_review_ref": advance_review_ref,
        "modal_shape_ref": modal_shape_ref,
        "identity_ref": identity_ref,
        "settings_url": reviewed.settings_url,
        "controls": controls,
        "screenshot_sha256": screenshot_sha256,
        "continue_index": continue_index,
        "continue_css": continue_css,
    })
    root = _vault_dir().parent / "h1_doppler_workspace_cleanup_advance_shapes"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("Doppler advanced form store is not private")
    path = root / f"shape-{advance_shape_ref.removeprefix('h1_doppler_workspace_cleanup_advance_shape:')}.png"
    metadata = json.dumps({
        "version": 1, "advance_shape_ref": advance_shape_ref,
        "advance_review_ref": advance_review_ref,
        "modal_shape_ref": modal_shape_ref,
        "identity_ref": identity_ref,
        "job_id": reviewed.job_id,
        "persona_id": reviewed.persona_id,
        "native_session_id": reviewed.native_session_id,
        "settings_url": reviewed.settings_url,
        "workspace_name": reviewed.workspace_name,
        "screenshot_sha256": screenshot_sha256,
        "continue_index": continue_index,
        "continue_css": continue_css,
        "controls": controls,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    _write_private_once(path, png, maximum_bytes=4 * 1024 * 1024)
    _write_private_once(path.with_suffix(".json"), metadata, maximum_bytes=256 * 1024)
    directory_fd = os.open(root, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return advance_shape_ref, path


def _saved_advance_shape(
    reviewed: _Review, req: WorkspaceCleanupFinalReviewRequest,
    modal_controls: tuple[dict[str, Any], ...], identity_ref: str,
) -> tuple[dict[str, Any], ...]:
    digest = req.advance_shape_ref.removeprefix(
        "h1_doppler_workspace_cleanup_advance_shape:",
    )
    if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise ValueError("Doppler final form shape reference invalid")
    root = _vault_dir().parent / "h1_doppler_workspace_cleanup_advance_shapes"
    path = root / f"shape-{digest}.json"
    metadata = json.loads(_read_private_bytes(path, maximum_bytes=256 * 1024))
    if (
        not isinstance(metadata, dict)
        or set(metadata) != {
            "version", "advance_shape_ref", "advance_review_ref",
            "modal_shape_ref", "identity_ref", "job_id", "persona_id",
            "native_session_id", "settings_url", "workspace_name",
            "screenshot_sha256", "continue_index", "continue_css", "controls",
        }
        or metadata["version"] != 1
        or metadata["advance_shape_ref"] != req.advance_shape_ref
        or metadata["modal_shape_ref"] != req.modal_shape_ref
        or metadata["identity_ref"] != identity_ref
        or metadata["job_id"] != reviewed.job_id
        or metadata["persona_id"] != reviewed.persona_id
        or metadata["native_session_id"] != reviewed.native_session_id
        or metadata["settings_url"] != reviewed.settings_url
        or metadata["workspace_name"] != reviewed.workspace_name
        or not isinstance(metadata["controls"], list)
        or not isinstance(metadata["continue_index"], int)
        or isinstance(metadata["continue_index"], bool)
        or not 0 <= metadata["continue_index"] < len(modal_controls)
        or metadata["continue_css"] != _full_root_button_css(
            modal_controls[metadata["continue_index"]],
        )
        or metadata["advance_review_ref"] != _advance_review_ref(
            reviewed, req.settings_shape_ref, req.modal_shape_ref,
            identity_ref, metadata["continue_index"], metadata["continue_css"],
        )
        or metadata["advance_review_ref"] != req.advance_review_ref
        or not isinstance(metadata["screenshot_sha256"], str)
    ):
        raise ValueError("Doppler saved final form changed")
    png = _read_private_bytes(path.with_suffix(".png"), maximum_bytes=4 * 1024 * 1024)
    if (
        png[:8] != _PNG_SIGNATURE
        or hashlib.sha256(png).hexdigest() != metadata["screenshot_sha256"]
        or stable_hash("h1_doppler_workspace_cleanup_advance_shape", {
            "advance_review_ref": req.advance_review_ref,
            "modal_shape_ref": req.modal_shape_ref,
            "identity_ref": identity_ref,
            "settings_url": reviewed.settings_url,
            "controls": metadata["controls"],
            "screenshot_sha256": metadata["screenshot_sha256"],
            "continue_index": metadata["continue_index"],
            "continue_css": metadata["continue_css"],
        }) != req.advance_shape_ref
    ):
        raise ValueError("Doppler saved final form screenshot changed")
    return tuple(metadata["controls"])


def _advance_claim_lineage(
    reviewed: _Review, req: WorkspaceCleanupFinalReviewRequest, identity_ref: str,
) -> dict[str, Any]:
    metadata_path = (
        _vault_dir().parent / "h1_doppler_workspace_cleanup_advance_shapes"
        / f"shape-{req.advance_shape_ref.split(':', 1)[1]}.json"
    )
    metadata = json.loads(_read_private_bytes(metadata_path, maximum_bytes=256 * 1024))
    envelope = _advance_envelope(
        req.envelope_id, reviewed, req.advance_review_ref,
        req.modal_shape_ref, identity_ref,
    )
    claim_path = _session_claim_path(
        _vault_dir().parent / "h1_doppler_workspace_advance_claims", reviewed,
    )
    claim = _private_json(claim_path)
    if (
        set(claim) != {
            "version", "job_id", "persona_id", "native_session_id",
            "active_session_ref", "modal_shape_ref", "identity_ref",
            "advance_review_ref", "envelope_id", "envelope_signature",
            "state", "created_at",
        }
        or claim["version"] != 1
        or claim["job_id"] != reviewed.job_id
        or claim["persona_id"] != reviewed.persona_id
        or claim["native_session_id"] != reviewed.native_session_id
        or claim["active_session_ref"] != reviewed.active_session_ref
        or claim["modal_shape_ref"] != req.modal_shape_ref
        or claim["identity_ref"] != identity_ref
        or claim["advance_review_ref"] != req.advance_review_ref
        or claim["envelope_id"] != req.envelope_id
        or claim["envelope_signature"] != envelope.attestation_signature
        or claim["state"] != "continue_click_may_have_dispatched"
        or not isinstance(claim["created_at"], (int, float))
        or isinstance(claim["created_at"], bool)
        or not isinstance(metadata, dict)
        or metadata["advance_review_ref"] != req.advance_review_ref
    ):
        raise ValueError("Doppler final form Continue lineage changed")
    return metadata


def _final_form_selectors(
    controls: tuple[dict[str, Any], ...], *, filled: bool,
) -> dict[str, str]:
    textareas = [i for i, control in enumerate(controls)
                 if control.get("tag") == "textarea" and control.get("visible") is True]
    if len(textareas) != 1:
        raise ValueError("Doppler final form textarea changed")
    index = textareas[0]
    if index < 1 or index + 3 >= len(controls):
        raise ValueError("Doppler final form control order changed")
    names = ("name", "reason", "account_checkbox", "cancel", "submit")
    selected = dict(zip(names, controls[index - 1:index + 4], strict=True))
    expected = {
        "name": ("input", "text", False, False),
        "reason": ("textarea", "", False, False),
        "account_checkbox": ("input", "checkbox", False, False),
        "cancel": ("button", "", False, False),
        "submit": ("button", "", not filled, True),
    }
    selectors = {}
    for name, control in selected.items():
        tag, input_type, disabled, submitter = expected[name]
        if (
            control.get("tag") != tag
            or control.get("input_type") != input_type
            or control.get("visible") is not True
            or control.get("disabled") is not disabled
            or control.get("submitter") is not submitter
            or control.get("form_method") != "post"
            or control.get("destination") != "same_origin"
            or control.get("sensitive_form") is not False
            or control.get("scripted_handler") is not False
        ):
            raise ValueError("Doppler final form control changed")
        locator = control.get("locator")
        if not isinstance(locator, list):
            raise ValueError("Doppler final form locator changed")
        form_indices = [i for i, segment in enumerate(locator)
                        if isinstance(segment, dict) and segment.get("tag") == "form"]
        if len(form_indices) != 1 or form_indices[0] == len(locator) - 1:
            raise ValueError("Doppler final form locator changed")
        segments = locator[form_indices[0] + 1:]
        if any(
            not isinstance(segment, dict)
            or re.fullmatch(r"[a-z][a-z0-9-]{0,31}", str(segment.get("tag"))) is None
            or not isinstance(segment.get("sibling_index"), int)
            or isinstance(segment.get("sibling_index"), bool)
            or not 1 <= segment["sibling_index"] <= 256
            for segment in segments
        ) or segments[-1]["tag"] != tag:
            raise ValueError("Doppler final form locator changed")
        selectors[name] = _FINAL_FORM + " > " + " > ".join(
            f"{segment['tag']}:nth-child({segment['sibling_index']})"
            for segment in segments
        )
    if len(set(selectors.values())) != len(selectors):
        raise ValueError("Doppler final form selectors changed")
    return selectors


async def _native_final_form(
    driver: GhostNativeDriver, reviewed: _Review, selectors: dict[str, str],
) -> tuple[dict[str, str], str]:
    descriptor = {
        "method": (await driver.extract(_css(_FINAL_FORM), "attr:method")).strip().lower(),
        "action": (await driver.extract(_css(_FINAL_FORM), "attr:action")).strip(),
        "name_type": (await driver.extract(_css(selectors["name"]), "attr:type")).strip().lower(),
        "name_placeholder": (await driver.extract(
            _css(selectors["name"]), "attr:placeholder",
        )).strip(),
        "reason_placeholder": (await driver.extract(
            _css(selectors["reason"]), "attr:placeholder",
        )).strip(),
        "checkbox_type": (await driver.extract(
            _css(selectors["account_checkbox"] + ":not(:checked)"), "attr:type",
        )).strip().lower(),
        "cancel_text": (await driver.extract(_css(selectors["cancel"]), "text")).strip(),
        "submit_text": (await driver.extract(_css(selectors["submit"]), "text")).strip(),
    }
    if any(
        len(value) > 256 or any(ord(char) < 32 or ord(char) == 127 for char in value)
        for value in descriptor.values()
    ):
        raise _FinalFormDescriptorError("attribute_format")
    expected = {
        "method": "post",
        "name_placeholder": reviewed.workspace_name,
        "reason_placeholder": "I no longer need Doppler.",
        "checkbox_type": "checkbox",
        "cancel_text": "Cancel",
        "submit_text": "Delete Workplace",
    }
    if descriptor["name_type"] not in {"", "text"}:
        raise _FinalFormDescriptorError("name_type")
    for field, value in expected.items():
        if descriptor[field] != value:
            raise _FinalFormDescriptorError(
                "checkbox_unchecked" if field == "checkbox_type" else field,
            )
    action = urljoin(reviewed.settings_url, descriptor["action"] or reviewed.settings_url)
    parsed = urlsplit(action)
    workspace_path = urlsplit(reviewed.workspace_url).path.removesuffix("/getting-started")
    if (
        parsed.scheme != "https" or parsed.netloc != "dashboard.doppler.com"
        or parsed.username is not None or parsed.password is not None
        or parsed.query or parsed.fragment
        or any(value in parsed.path for value in ("%", ";", "\\", "//"))
        or any(part in {".", ".."} for part in parsed.path.split("/"))
        or not (
            action == reviewed.settings_url
            or parsed.path.startswith(workspace_path + "/")
            and parsed.path.rsplit("/", 1)[-1] in {"delete", "destroy"}
        )
    ):
        raise _FinalFormDescriptorError("action_url")
    return descriptor, action


async def _settled_final_form_observation(
    reviewed: _Review, driver: GhostNativeDriver,
) -> tuple[tuple[dict[str, Any], ...], bytes]:
    """Observe a stable, unchecked final form without another target action."""

    last_code = "none"
    previous_controls: tuple[dict[str, Any], ...] | None = None
    try:
        async with asyncio.timeout(45):
            for attempt in range(4):
                await _exact_settings_window(reviewed)
                if await driver.current_url() != reviewed.settings_url:
                    raise _FinalFormSettleError("url_changed")
                controls = await _persona_interaction_controls(reviewed.persona_id)
                if not controls:
                    last_code = "empty_catalog"
                    previous_controls = None
                elif len(controls) >= 256:
                    last_code = "catalog_capped"
                    previous_controls = None
                else:
                    try:
                        selectors = _final_form_selectors(controls, filled=False)
                    except ValueError:
                        last_code = "selector_mismatch"
                        previous_controls = None
                    else:
                        if previous_controls == controls:
                            png = await driver.screenshot()
                            await _exact_settings_window(reviewed)
                            if (
                                await driver.current_url() != reviewed.settings_url
                                or await _persona_interaction_controls(reviewed.persona_id)
                                != controls
                            ):
                                raise _FinalFormSettleError("catalog_changed_after_capture")
                            try:
                                await _native_final_form(driver, reviewed, selectors)
                            except ValueError as exc:
                                field_code = (
                                    exc.code if isinstance(exc, _FinalFormDescriptorError)
                                    else "unknown_descriptor"
                                )
                                raise _FinalFormSettleError(
                                    "descriptor_mismatch", field_code,
                                ) from exc
                            return controls, png
                        last_code = "catalog_waiting_for_second_match"
                        previous_controls = controls
                if attempt < 3:
                    await asyncio.sleep(0.25)
    except TimeoutError as exc:
        raise _FinalFormSettleError("observation_timeout", last_code) from exc
    raise _FinalFormSettleError(last_code)


async def _final_context(
    job_id: str, req: WorkspaceCleanupFinalReviewRequest,
) -> tuple[_Review, tuple[dict[str, Any], ...], str, GhostNativeDriver,
           dict[str, str], dict[str, str], str, str]:
    reviewed = await _current_review(job_id, req)
    if reviewed.review_ref != req.review_ref or reviewed.active_session_ref is None:
        raise ValueError("Doppler final form review changed")
    settings_controls = _saved_settings_shape(reviewed, req.settings_shape_ref)
    modal_controls = _saved_modal_shape(
        reviewed, req.settings_shape_ref, req.modal_shape_ref, settings_controls,
    )
    identity_ref = _identity_recheck_result(
        reviewed, req.identity_recheck_envelope_id,
    )
    advance_controls = _saved_advance_shape(
        reviewed, req, modal_controls, identity_ref,
    )
    _advance_claim_lineage(reviewed, req, identity_ref)
    selectors = _final_form_selectors(advance_controls, filled=False)
    await _exact_settings_window(reviewed)
    driver = await GhostNativeDriver.from_pending_window(
        reviewed.native_session_id, reviewed.persona_id,
    )
    if await driver.current_url() != reviewed.settings_url:
        raise ValueError("Doppler final form settings URL changed")
    descriptor, action = await _native_final_form(driver, reviewed, selectors)
    await _exact_settings_window(reviewed)
    form_ref = stable_hash("h1_doppler_workspace_cleanup_final_form", {
        "review_ref": reviewed.review_ref,
        "advance_shape_ref": req.advance_shape_ref,
        "identity_ref": identity_ref,
        "selectors": selectors, "descriptor": descriptor,
        "action_url": action,
    })
    return (
        reviewed, advance_controls, identity_ref, driver,
        selectors, descriptor, action, form_ref,
    )


def _final_envelope(
    envelope_id: str, reviewed: _Review, req: WorkspaceCleanupFinalReviewRequest,
    identity_ref: str, form_ref: str, *, fill_ref: str | None = None,
) -> Any:
    envelope = get_envelope(envelope_id)
    workflow = (
        _FINAL_DELETE_WORKFLOW_PREFIX + fill_ref if fill_ref is not None
        else _FINAL_FILL_WORKFLOW_PREFIX + form_ref
    )
    basis = (
        reviewed.current.required_basis_marker, reviewed.review_ref,
        reviewed.capture_receipt_id, req.settings_shape_ref,
        req.modal_shape_ref, req.advance_review_ref, req.advance_shape_ref,
        identity_ref, form_ref,
        _FINAL_DELETE_FLOW_REF if fill_ref is not None else _FINAL_FILL_FLOW_REF,
    ) + ((fill_ref,) if fill_ref is not None else ())
    if (
        envelope is None or not envelope.signature_is_valid()
        or envelope.researcher_identity != reviewed.username
        or envelope.target_handle != "doppler"
        or envelope.authorized_origins != [_ORIGIN]
        or envelope.allowed_workflows != [workflow]
        or envelope.max_accounts_per_service != 0
        or envelope.provisioned_persona_ids_by_origin
        or envelope.signup_persona_ids_by_origin
        or envelope.signup_recipe_ids_by_origin
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or any(token not in envelope.authorization_basis.split() for token in basis)
    ):
        raise ValueError("Doppler final form envelope invalid")
    envelope.authorize_action(target_origin=_ORIGIN, workflow=workflow)
    return envelope


async def _current_final_action_admission(
    reviewed: _Review, action: str, envelope: Any,
) -> Any:
    client = HackerOneClient()
    current = await asyncio.to_thread(
        fetch_h1_active_snapshot, client,
        handle="doppler", target_url=action,
    )
    if (
        client.credential_username() != reviewed.username
        or current.target_url != action
        or current.target_origin != _ORIGIN
        or current.required_basis_marker != reviewed.current.required_basis_marker
        or required_per_request_header(current.program.policy, target_url=action)
        is not None
    ):
        raise ValueError("Doppler final form H1 admission changed")
    admission = current.admit(envelope)
    if not admission.allows(action):
        raise ValueError("Doppler final form action outside scope")
    return admission


def _claim_final_once(
    reviewed: _Review, *, stage: str, req: WorkspaceCleanupFinalReviewRequest,
    form_ref: str, envelope: Any, fill_ref: str | None = None,
) -> None:
    if stage not in {"fill", "delete"}:
        raise ValueError("Doppler final claim stage invalid")
    root = _vault_dir().parent / f"h1_doppler_workspace_final_{stage}_claims"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("Doppler final claim store is not private")
    if stage == "delete":
        workspace = _OWNED_URL.fullmatch(reviewed.workspace_url)
        if workspace is None:
            raise ValueError("Doppler final claim workspace changed")
        # A recovered browser session can be replaced; an unknown deletion
        # outcome still spends the one action for this owned workspace.
        path = root / f"job-{reviewed.job_id}-workspace-{workspace.group(1)}.json"
        if (root / f"job-{reviewed.job_id}.json").exists() or any(
            root.glob(f"job-{reviewed.job_id}-session-*.json")
        ):
            raise FileExistsError("Doppler final deletion already claimed")
    else:
        path = _session_claim_path(root, reviewed)
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(descriptor, "w") as stream:
        json.dump({
            "version": 1, "stage": stage, "job_id": reviewed.job_id,
            "persona_id": reviewed.persona_id,
            "native_session_id": reviewed.native_session_id,
            "active_session_ref": reviewed.active_session_ref,
            "advance_shape_ref": req.advance_shape_ref,
            "form_ref": form_ref, "fill_ref": fill_ref,
            "envelope_id": envelope.envelope_id,
            "envelope_signature": envelope.attestation_signature,
            "state": "field_events_may_have_dispatched" if stage == "fill"
                     else "final_submit_may_have_dispatched",
            "created_at": time.time(),
        }, stream, sort_keys=True, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    directory_fd = os.open(root, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _private_final_fill_store(
    reviewed: _Review, req: WorkspaceCleanupFinalFillRequest,
    identity_ref: str, action: str,
    controls: tuple[dict[str, Any], ...], png: bytes,
) -> tuple[str, Path]:
    if png[:8] != _PNG_SIGNATURE or not 8 < len(png) <= 4 * 1024 * 1024:
        raise ValueError("Doppler filled final form screenshot unavailable")
    screenshot_sha256 = hashlib.sha256(png).hexdigest()
    fields = {
        "review_ref": reviewed.review_ref,
        "advance_shape_ref": req.advance_shape_ref,
        "identity_ref": identity_ref,
        "form_ref": req.form_ref,
        "action_url": action,
        "reason": _FINAL_REASON,
        "controls": controls,
        "screenshot_sha256": screenshot_sha256,
    }
    fill_ref = stable_hash("h1_doppler_workspace_cleanup_final_fill", fields)
    root = _vault_dir().parent / "h1_doppler_workspace_final_fills"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("Doppler filled form store is not private")
    path = root / f"fill-{fill_ref.split(':', 1)[1]}.png"
    metadata = {
        "version": 1, "fill_ref": fill_ref, "job_id": reviewed.job_id,
        "persona_id": reviewed.persona_id,
        "native_session_id": reviewed.native_session_id,
        "active_session_ref": reviewed.active_session_ref,
        "workspace_name": reviewed.workspace_name,
        **fields,
    }
    _write_private_once(path, png, maximum_bytes=4 * 1024 * 1024)
    _write_private_once(
        path.with_suffix(".json"),
        json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        maximum_bytes=256 * 1024,
    )
    return fill_ref, path


def _saved_final_fill(
    reviewed: _Review, req: WorkspaceCleanupFinalDeleteRequest,
    identity_ref: str, action: str,
) -> tuple[dict[str, Any], ...]:
    digest = req.fill_ref.removeprefix("h1_doppler_workspace_cleanup_final_fill:")
    if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise ValueError("Doppler filled final form reference invalid")
    root = _vault_dir().parent / "h1_doppler_workspace_final_fills"
    path = root / f"fill-{digest}.json"
    metadata = json.loads(_read_private_bytes(path, maximum_bytes=256 * 1024))
    if (
        not isinstance(metadata, dict)
        or set(metadata) != {
            "version", "fill_ref", "job_id", "persona_id",
            "native_session_id", "active_session_ref", "workspace_name",
            "review_ref", "advance_shape_ref", "identity_ref", "form_ref",
            "action_url", "reason", "controls", "screenshot_sha256",
        }
        or metadata["version"] != 1
        or metadata["fill_ref"] != req.fill_ref
        or metadata["job_id"] != reviewed.job_id
        or metadata["persona_id"] != reviewed.persona_id
        or metadata["native_session_id"] != reviewed.native_session_id
        or metadata["active_session_ref"] != reviewed.active_session_ref
        or metadata["workspace_name"] != reviewed.workspace_name
        or metadata["review_ref"] != reviewed.review_ref
        or metadata["advance_shape_ref"] != req.advance_shape_ref
        or metadata["identity_ref"] != identity_ref
        or metadata["form_ref"] != req.form_ref
        or metadata["action_url"] != action
        or metadata["reason"] != _FINAL_REASON
        or not isinstance(metadata["controls"], list)
        or not isinstance(metadata["screenshot_sha256"], str)
    ):
        raise ValueError("Doppler filled final form changed")
    png = _read_private_bytes(path.with_suffix(".png"), maximum_bytes=4 * 1024 * 1024)
    fields = {
        key: metadata[key] for key in (
            "review_ref", "advance_shape_ref", "identity_ref", "form_ref",
            "action_url", "reason", "controls", "screenshot_sha256",
        )
    }
    if (
        png[:8] != _PNG_SIGNATURE
        or hashlib.sha256(png).hexdigest() != metadata["screenshot_sha256"]
        or stable_hash("h1_doppler_workspace_cleanup_final_fill", fields)
        != req.fill_ref
    ):
        raise ValueError("Doppler filled final form screenshot changed")
    envelope = _final_envelope(
        req.fill_envelope_id, reviewed, req, identity_ref, req.form_ref,
    )
    claim = _private_json(_session_claim_path(
        _vault_dir().parent / "h1_doppler_workspace_final_fill_claims", reviewed,
    ))
    if (
        set(claim) != {
            "version", "stage", "job_id", "persona_id", "native_session_id",
            "active_session_ref", "advance_shape_ref", "form_ref", "fill_ref",
            "envelope_id", "envelope_signature", "state", "created_at",
        }
        or claim["version"] != 1 or claim["stage"] != "fill"
        or claim["job_id"] != reviewed.job_id
        or claim["persona_id"] != reviewed.persona_id
        or claim["native_session_id"] != reviewed.native_session_id
        or claim["active_session_ref"] != reviewed.active_session_ref
        or claim["advance_shape_ref"] != req.advance_shape_ref
        or claim["form_ref"] != req.form_ref
        or claim["fill_ref"] is not None
        or claim["envelope_id"] != req.fill_envelope_id
        or claim["envelope_signature"] != envelope.attestation_signature
        or claim["state"] != "field_events_may_have_dispatched"
        or not isinstance(claim["created_at"], (int, float))
        or isinstance(claim["created_at"], bool)
    ):
        raise ValueError("Doppler filled form one-use lineage changed")
    controls = tuple(metadata["controls"])
    _final_form_selectors(controls, filled=True)
    return controls


def _private_reauth_shape_store(
    reviewed: _ReauthReview, controls: tuple[dict[str, Any], ...], png: bytes,
) -> tuple[str, Path]:
    if png[:8] != _PNG_SIGNATURE or not 8 < len(png) <= 4 * 1024 * 1024:
        raise ValueError("Doppler reauth screenshot unavailable")
    screenshot_sha256 = hashlib.sha256(png).hexdigest()
    shape_ref = stable_hash("h1_doppler_reauth_shape", {
        "review_ref": reviewed.review_ref,
        "reauth_url_ref": reviewed.reauth_url_ref,
        "controls": controls,
        "screenshot_sha256": screenshot_sha256,
    })
    root = _vault_dir().parent / "h1_doppler_reauth_shapes"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("Doppler reauth shape store is not private")
    path = root / f"shape-{shape_ref.removeprefix('h1_doppler_reauth_shape:')}.png"
    metadata = json.dumps({
        "version": 1, "shape_ref": shape_ref,
        "review_ref": reviewed.review_ref,
        "owned_review_ref": reviewed.owned.review_ref,
        "job_id": reviewed.owned.job_id,
        "persona_id": reviewed.owned.persona_id,
        "native_session_id": reviewed.owned.native_session_id,
        "reauth_url_ref": reviewed.reauth_url_ref,
        "screenshot_sha256": screenshot_sha256,
        "controls": controls,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    _write_private_once(path, png, maximum_bytes=4 * 1024 * 1024)
    _write_private_once(path.with_suffix(".json"), metadata, maximum_bytes=256 * 1024)
    directory_fd = os.open(root, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    return shape_ref, path


def _read_private_bytes(path: Path, *, maximum_bytes: int) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(descriptor, "rb") as stream:
        parent = path.parent.lstat()
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISDIR(parent.st_mode)
            or parent.st_uid != os.geteuid()
            or stat.S_IMODE(parent.st_mode) != 0o700
            or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or not 0 < info.st_size <= maximum_bytes
        ):
            raise ValueError("Doppler private artifact changed")
        return stream.read(maximum_bytes + 1)


def _saved_reauth_shape(reviewed: _ReauthReview, shape_ref: str) -> tuple[dict[str, Any], ...]:
    digest = shape_ref.removeprefix("h1_doppler_reauth_shape:")
    if re.fullmatch(r"[0-9a-f]{64}", digest) is None:
        raise ValueError("Doppler reauth shape reference invalid")
    root = _vault_dir().parent / "h1_doppler_reauth_shapes"
    metadata_path = root / f"shape-{digest}.json"
    metadata = _private_json(metadata_path)
    expected_fields = {
        "version", "shape_ref", "review_ref", "owned_review_ref",
        "job_id", "persona_id", "native_session_id", "reauth_url_ref",
        "screenshot_sha256", "controls",
    }
    if (
        set(metadata) != expected_fields
        or metadata["version"] != 1
        or metadata["shape_ref"] != shape_ref
        or metadata["review_ref"] != reviewed.review_ref
        or metadata["owned_review_ref"] != reviewed.owned.review_ref
        or metadata["job_id"] != reviewed.owned.job_id
        or metadata["persona_id"] != reviewed.owned.persona_id
        or metadata["native_session_id"] != reviewed.owned.native_session_id
        or metadata["reauth_url_ref"] != reviewed.reauth_url_ref
        or not isinstance(metadata["controls"], list)
        or not isinstance(metadata["screenshot_sha256"], str)
    ):
        raise ValueError("Doppler reauth saved shape changed")
    png = _read_private_bytes(
        metadata_path.with_suffix(".png"), maximum_bytes=4 * 1024 * 1024,
    )
    if (
        png[:8] != _PNG_SIGNATURE
        or hashlib.sha256(png).hexdigest() != metadata["screenshot_sha256"]
        or stable_hash("h1_doppler_reauth_shape", {
            "review_ref": reviewed.review_ref,
            "reauth_url_ref": reviewed.reauth_url_ref,
            "controls": metadata["controls"],
            "screenshot_sha256": metadata["screenshot_sha256"],
        }) != shape_ref
    ):
        raise ValueError("Doppler reauth saved screenshot changed")
    return tuple(metadata["controls"])


def _password_form_controls(controls: tuple[dict[str, Any], ...], *, filled: bool) -> None:
    if len(controls) != 2:
        raise ValueError("Doppler reauth form controls changed")
    input_control, submit_control = controls
    if (
        input_control.get("tag") != "input"
        or input_control.get("input_type") != "password"
        or input_control.get("visible") is not True
        or input_control.get("disabled") is not False
        or input_control.get("form_method") != "post"
        or input_control.get("destination") != "same_origin"
        or input_control.get("sensitive_form") is not True
        or input_control.get("submitter") is not False
        or submit_control.get("tag") != "button"
        or submit_control.get("visible") is not True
        or submit_control.get("disabled") is not (not filled)
        or submit_control.get("form_method") != "post"
        or submit_control.get("destination") != "same_origin"
        or submit_control.get("sensitive_form") is not True
        or submit_control.get("submitter") is not True
    ):
        raise ValueError("Doppler reauth password form changed")


async def _native_reauth_form(driver: GhostNativeDriver) -> dict[str, str]:
    await driver.wait_for(_css(_REAUTH_PASSWORD), 5.0)
    descriptor = {
        "heading": (await driver.extract(_css("h1"), "text")).strip(),
        "method": (await driver.extract(_css(_REAUTH_FORM), "attr:method")).strip(),
        "action": (await driver.extract(_css(_REAUTH_FORM), "attr:action")).strip(),
        "input_name": (await driver.extract(_css(_REAUTH_PASSWORD), "attr:name")).strip(),
        "input_type": (await driver.extract(_css(_REAUTH_PASSWORD), "attr:type")).strip(),
        "button_text": (await driver.extract(_css(_REAUTH_BUTTON), "text")).strip(),
        "button_type": (await driver.extract(_css(_REAUTH_BUTTON), "attr:type")).strip(),
    }
    if any(
        len(value) > 256 or any(ord(character) < 32 or ord(character) == 127 for character in value)
        for value in descriptor.values()
    ):
        raise ValueError("Doppler reauth form descriptor invalid")
    return descriptor


def _reauth_form_eligible(descriptor: dict[str, str]) -> bool:
    return (
        descriptor["heading"] == "Please reauthenticate"
        and descriptor["method"].lower() == "post"
        and descriptor["action"] in {"/login/reauth", _REAUTH_URL}
        and descriptor["input_name"] == "password"
        and descriptor["input_type"].lower() == "password"
        and descriptor["button_text"] == "Reauthenticate"
        and descriptor["button_type"].lower() in {"", "submit"}
    )


def _reauth_form_ref(reviewed: _ReauthReview, shape_ref: str,
                     descriptor: dict[str, str]) -> str:
    return stable_hash("h1_doppler_reauth_form", {
        "review_ref": reviewed.review_ref,
        "shape_ref": shape_ref,
        "reauth_url_ref": reviewed.reauth_url_ref,
        "descriptor": descriptor,
    })


def _reauth_action_envelope(envelope_id: str, reviewed: _ReauthReview,
                            shape_ref: str, form_ref: str) -> Any:
    envelope = get_envelope(envelope_id)
    workflow = _REAUTH_ACTION_WORKFLOW_PREFIX + form_ref
    if (
        envelope is None
        or envelope.researcher_identity != reviewed.owned.username
        or envelope.target_handle != "doppler"
        or envelope.authorized_origins != [_ORIGIN]
        or envelope.allowed_workflows != [workflow]
        or envelope.max_accounts_per_service != 0
        or envelope.provisioned_persona_ids_by_origin
        or envelope.signup_persona_ids_by_origin
        or envelope.signup_recipe_ids_by_origin
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or any(token not in envelope.authorization_basis.split() for token in (
            reviewed.review_ref, reviewed.owned.review_ref,
            reviewed.reauth_url_ref, shape_ref, form_ref,
            _REAUTH_ACTION_FLOW_REF, reviewed.owned.capture_receipt_id,
            reviewed.current.required_basis_marker,
        ))
    ):
        raise ValueError("Doppler reauth action envelope invalid")
    envelope.authorize_action(target_origin=_ORIGIN, workflow=workflow)
    admission = reviewed.current.admit(envelope)
    if not all(admission.allows(url) for url in (reviewed.reauth_url, _REAUTH_URL)):
        raise ValueError("Doppler reauth action outside scope")
    return envelope


async def _current_reauth_post_admission(reviewed: _ReauthReview, envelope: Any) -> Any:
    client = HackerOneClient()
    current = await asyncio.to_thread(
        fetch_h1_active_snapshot, client,
        handle="doppler", target_url=_REAUTH_URL,
    )
    if (
        client.credential_username() != reviewed.owned.username
        or current.target_url != _REAUTH_URL
        or current.target_origin != _ORIGIN
        or current.required_basis_marker != reviewed.current.required_basis_marker
        or required_per_request_header(
            current.program.policy, target_url=_REAUTH_URL,
        ) is not None
    ):
        raise ValueError("Doppler reauth POST H1 review changed")
    admission = current.admit(envelope)
    if not admission.allows(_REAUTH_URL):
        raise ValueError("Doppler reauth POST outside scope")
    return admission


def _vault_password(reviewed: _ReauthReview) -> str:
    persona_id = reviewed.owned.persona_id
    stored = _private_json(_vault_dir() / f"persona-{persona_id}.json")
    persona = PersonaVault().get_persona(persona_id)
    if (
        persona is None or persona.persona_id != persona_id
        or not isinstance(persona.password, str)
        or not 1 <= len(persona.password) <= 512
        or not hmac.compare_digest(persona.password, stored.get("password", ""))
    ):
        raise ValueError("Doppler reauth vault credential unavailable")
    return persona.password


def _claim_reauth_once(reviewed: _ReauthReview, shape_ref: str,
                       form_ref: str, envelope: Any) -> None:
    root = _vault_dir().parent / "h1_doppler_reauth_claims"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("Doppler reauth claim store is not private")
    path = _session_claim_path(root, reviewed.owned)
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(descriptor, "w") as stream:
        json.dump({
            "version": 1, "job_id": reviewed.owned.job_id,
            "persona_id": reviewed.owned.persona_id,
            "native_session_id": reviewed.owned.native_session_id,
            "active_session_ref": reviewed.owned.active_session_ref,
            "review_ref": reviewed.review_ref,
            "reauth_url_ref": reviewed.reauth_url_ref,
            "shape_ref": shape_ref, "form_ref": form_ref,
            "envelope_id": envelope.envelope_id,
            "envelope_signature": envelope.attestation_signature,
            "state": "submit_may_have_dispatched",
            "created_at": time.time(),
        }, stream, sort_keys=True, separators=(",", ":"))
        stream.flush()
        os.fsync(stream.fileno())
    directory_fd = os.open(root, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


@router.post("/signup/{job_id}/doppler-workspace-cleanup/review")
async def review_doppler_workspace_cleanup_endpoint(
    job_id: str, req: WorkspaceCleanupReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    try:
        reviewed = await _current_review(job_id, req)
        await _exact_window(
            reviewed, allow_settings=True, allow_recovered_setup=True,
        )
    except (
        H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
        OSError, ValueError, TypeError, KeyError, DriverUnavailable,
        DriverCommandError, PersonaWindowUnavailable,
    ) as exc:
        raise HTTPException(
            status_code=409, detail="h1_doppler_workspace_cleanup_review_unavailable",
        ) from exc
    return {
        "review_ref": reviewed.review_ref, "flow_ref": _FLOW_REF,
        "review_marker": reviewed.current.required_basis_marker,
        "workflow": _SHAPE_WORKFLOW_PREFIX + reviewed.review_ref,
        "workspace_name": reviewed.workspace_name,
        "workspace_url": reviewed.workspace_url,
        "settings_url": reviewed.settings_url,
        "capture_receipt_id": reviewed.capture_receipt_id,
        "account_deletion_authorized": False,
        "target_mutation_sent": False,
    }


@router.post("/signup/{job_id}/doppler-workspace-cleanup/shape")
async def shape_doppler_workspace_cleanup_endpoint(
    job_id: str, req: WorkspaceCleanupShapeRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    async with _LOCK:
        stage = "review"
        try:
            reviewed = await _current_review(job_id, req)
            stage = "review_ref"
            if reviewed.review_ref != req.review_ref:
                raise ValueError("Doppler cleanup review changed")
            stage = "shape_envelope"
            _shape_envelope(req.envelope_id, reviewed)
            stage = "owner_window_before"
            await _exact_window(
                reviewed, allow_settings=True, allow_recovered_setup=True,
            )
            stage = "adopt_native_window"
            driver = await GhostNativeDriver.from_pending_window(
                reviewed.native_session_id, reviewed.persona_id,
            )
            stage = "attach_researcher"
            driver.set_h1_research_username(reviewed.username)
            stage = "current_url_before"
            if await driver.current_url() != reviewed.settings_url:
                stage = "navigate_settings"
                await driver.navigate(reviewed.settings_url)
            stage = "current_url_after"
            if await driver.current_url() != reviewed.settings_url:
                raise ValueError("Doppler cleanup settings redirected")
            stage = "owner_window_after"
            await _exact_window(reviewed, allow_settings=True)
            stage = "snapshot_controls"
            controls = await _persona_interaction_controls(reviewed.persona_id)
            if not controls or len(controls) > 256:
                raise ValueError("Doppler cleanup settings controls unavailable")
            stage = "capture_screenshot"
            png = await driver.screenshot()
            stage = "owner_window_final"
            await _exact_window(reviewed, allow_settings=True)
            stage = "store_shape"
            shape_ref, path = _private_shape_store(reviewed, controls, png)
        except (
            H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
            OSError, ValueError, TypeError, KeyError, RuntimeError,
            DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
            TimeoutError,
        ) as exc:
            logger.warning(
                "H1 Doppler workspace cleanup shape stopped stage=%s error_type=%s",
                stage, type(exc).__name__,
            )
            raise HTTPException(
                status_code=409, detail="h1_doppler_workspace_cleanup_shape_unavailable",
            ) from exc
    return {
        "shape_ref": shape_ref, "review_ref": reviewed.review_ref,
        "settings_url": reviewed.settings_url,
        "screenshot_sha256": hashlib.sha256(png).hexdigest(),
        "private_screenshot_path": str(path),
        "visible_control_count": sum(control["visible"] for control in controls),
        "account_deletion_authorized": False,
        "target_mutation_sent": False,
    }


@router.post("/signup/{job_id}/doppler-workspace-cleanup/modal-opener-review")
async def review_doppler_workspace_delete_opener_endpoint(
    job_id: str, req: WorkspaceCleanupOpenerReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Inspect the exact owned settings opener without clicking it."""

    stage = "review"
    try:
        reviewed = await _current_review(job_id, req)
        stage = "review_ref"
        if reviewed.review_ref != req.review_ref:
            raise ValueError("Doppler opener review changed")
        stage = "settings_shape"
        saved_controls = _saved_settings_shape(reviewed, req.settings_shape_ref)
        stage = "owner_settings"
        await _exact_settings_window(reviewed)
        stage = "adopt_native_window"
        driver = await GhostNativeDriver.from_pending_window(
            reviewed.native_session_id, reviewed.persona_id,
        )
        if await driver.current_url() != reviewed.settings_url:
            raise ValueError("Doppler opener settings URL changed")
        stage = "live_settings_controls"
        if await _persona_interaction_controls(reviewed.persona_id) != saved_controls:
            raise ValueError("Doppler opener settings controls changed")
        stage = "opener_observation"
        opener_index, _selector, opener_type = await _delete_opener_observation(
            driver, saved_controls,
        )
        stage = "owner_window_final"
        await _exact_settings_window(reviewed)
    except (
        H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
        OSError, ValueError, TypeError, KeyError, RuntimeError,
        DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
        TimeoutError,
    ) as exc:
        logger.warning(
            "H1 Doppler modal opener review stopped stage=%s error_type=%s opener_code=%s",
            stage, type(exc).__name__,
            exc.code if isinstance(exc, _OpenerEvidenceError) else "other",
        )
        raise HTTPException(
            status_code=409, detail="h1_doppler_modal_opener_review_unavailable",
        ) from exc
    return {
        "review_ref": reviewed.review_ref,
        "settings_shape_ref": req.settings_shape_ref,
        "modal_flow_ref": _MODAL_FLOW_REF,
        "modal_workflow": _MODAL_WORKFLOW_PREFIX + req.settings_shape_ref,
        "review_marker": reviewed.current.required_basis_marker,
        "capture_receipt_id": reviewed.capture_receipt_id,
        "opener_control_index": opener_index,
        "opener_selector_kind": "unique_saved_main_suffix",
        "opener_type": (
            opener_type if opener_type in {"", "button", "submit", "reset"}
            else "other"
        ),
        "opener_eligible": opener_type == "button",
        "target_mutation_sent": False,
    }


@router.post("/signup/{job_id}/doppler-workspace-cleanup/modal-shape")
async def shape_doppler_workspace_delete_modal_endpoint(
    job_id: str, req: WorkspaceCleanupModalShapeRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Open the reviewed confirmation dialog, without filling or submitting it."""

    async with _LOCK:
        stage = "review"
        try:
            reviewed = await _current_review(job_id, req)
            stage = "review_ref"
            if reviewed.review_ref != req.review_ref:
                raise ValueError("Doppler modal review changed")
            stage = "settings_shape"
            saved_controls = _saved_settings_shape(reviewed, req.settings_shape_ref)
            stage = "modal_envelope"
            envelope = _modal_envelope(req.envelope_id, reviewed, req.settings_shape_ref)
            stage = "owner_settings"
            await _exact_settings_window(reviewed)
            stage = "adopt_native_window"
            driver = await GhostNativeDriver.from_pending_window(
                reviewed.native_session_id, reviewed.persona_id,
            )
            if await driver.current_url() != reviewed.settings_url:
                raise ValueError("Doppler modal settings URL changed")
            stage = "live_settings_controls"
            if await _persona_interaction_controls(reviewed.persona_id) != saved_controls:
                raise ValueError("Doppler modal settings controls changed")
            stage = "visible_owned_workspace"
            if (await driver.extract(
                {"by": "text", "value": reviewed.workspace_name}, "text",
            )).strip() != reviewed.workspace_name:
                raise ValueError("Doppler modal workspace name changed")
            if (await driver.extract(
                {"by": "text", "value": "Danger Zone"}, "text",
            )).strip() != "Danger Zone":
                raise ValueError("Doppler modal Danger Zone unavailable")
            stage = "reviewed_opener"
            opener_index, opener_selector, opener_type = await _reviewed_delete_opener(
                driver, saved_controls,
            )
            stage = "scroll_opener_into_view"
            await driver.scroll_into_view(_css(opener_selector))
            stage = "scrolled_opener_recheck"
            await _exact_settings_window(reviewed)
            if (
                await driver.current_url() != reviewed.settings_url
                or await _persona_interaction_controls(reviewed.persona_id)
                != saved_controls
                or await _reviewed_delete_opener(driver, saved_controls)
                != (opener_index, opener_selector, opener_type)
            ):
                raise ValueError("Doppler delete opener changed after scroll")
            stage = "owner_preclaim"
            await _exact_settings_window(reviewed)
            stage = "one_shot_claim"
            _claim_modal_shape_once(reviewed, req.settings_shape_ref, envelope)
            stage = "opener_recheck"
            if await _persona_interaction_controls(reviewed.persona_id) != saved_controls:
                raise ValueError("Doppler delete opener controls changed before click")
            if await _reviewed_delete_opener(driver, saved_controls) != (
                opener_index, opener_selector, opener_type,
            ):
                raise ValueError("Doppler delete opener changed before click")
            await _exact_settings_window(reviewed)
            stage = "open_modal_once"
            await driver.click({"by": "css", "value": opener_selector})
            stage = "observe_modal"
            if await driver.current_url() != reviewed.settings_url:
                raise ValueError("Doppler modal navigation changed")
            await _exact_settings_window(reviewed)
            modal_controls = await _persona_interaction_controls(reviewed.persona_id)
            if (
                not modal_controls or len(modal_controls) > 256
                or modal_controls == saved_controls
                or not any(
                    control.get("visible") is True
                    and control.get("disabled") is False
                    and control.get("tag") in {"input", "textarea"}
                    for control in modal_controls
                )
            ):
                raise ValueError("Doppler delete confirmation modal unavailable")
            stage = "capture_modal_screenshot"
            png = await driver.screenshot()
            stage = "owner_window_final"
            await _exact_settings_window(reviewed)
            stage = "store_modal_shape"
            modal_shape_ref, path = _private_modal_shape_store(
                reviewed, req.settings_shape_ref, modal_controls, png,
                opener_index, opener_selector, opener_type,
            )
        except (
            H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
            OSError, ValueError, TypeError, KeyError, RuntimeError,
            DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
            TimeoutError,
        ) as exc:
            logger.warning(
                "H1 Doppler delete modal shape stopped stage=%s error_type=%s",
                stage, type(exc).__name__,
            )
            raise HTTPException(
                status_code=409, detail="h1_doppler_delete_modal_shape_unavailable",
            ) from exc
    return {
        "modal_shape_ref": modal_shape_ref,
        "settings_shape_ref": req.settings_shape_ref,
        "review_ref": reviewed.review_ref,
        "settings_url": reviewed.settings_url,
        "screenshot_sha256": hashlib.sha256(png).hexdigest(),
        "private_screenshot_path": str(path),
        "visible_control_count": sum(control["visible"] for control in modal_controls),
        "opener_clicked_once": True,
        "final_confirmation_submitted": False,
        "workspace_deletion_confirmed": False,
    }


async def _modal_retry_context(
    job_id: str, req: WorkspaceCleanupModalRetryReviewRequest,
) -> tuple[_Review, tuple[dict[str, Any], ...], str, str, int, str,
           GhostNativeDriver, str]:
    reviewed = await _current_review(job_id, req)
    if reviewed.review_ref != req.review_ref:
        raise ValueError("Doppler modal retry owner review changed")
    prior_claim_ref, controls = _prior_modal_claim(
        reviewed, req.settings_shape_ref,
    )
    identity_ref = _identity_recheck_result(
        reviewed, req.identity_recheck_envelope_id,
    )
    retry_root = _vault_dir().parent / "h1_doppler_workspace_modal_retry_claims"
    if _session_claim_path(retry_root, reviewed).exists():
        raise ValueError("Doppler modal retry already claimed")
    await _exact_settings_window(reviewed)
    driver = await GhostNativeDriver.from_pending_window(
        reviewed.native_session_id, reviewed.persona_id,
    )
    if (
        await driver.current_url() != reviewed.settings_url
        or await _persona_interaction_controls(reviewed.persona_id) != controls
        or (await driver.extract(
            {"by": "text", "value": reviewed.workspace_name}, "text",
        )).strip() != reviewed.workspace_name
        or (await driver.extract(
            {"by": "text", "value": "Danger Zone"}, "text",
        )).strip() != "Danger Zone"
    ):
        raise ValueError("Doppler modal retry settings page changed")
    opener_index, opener_selector, opener_type = await _reviewed_delete_opener(
        driver, controls,
    )
    if opener_type != "button":
        raise ValueError("Doppler modal retry opener changed")
    await _exact_settings_window(reviewed)
    retry_review_ref = _modal_retry_review_ref(
        reviewed, req.settings_shape_ref, prior_claim_ref,
        identity_ref, opener_index, opener_selector,
    )
    return (
        reviewed, controls, prior_claim_ref, identity_ref,
        opener_index, opener_selector, driver, retry_review_ref,
    )


@router.post("/signup/{job_id}/doppler-workspace-cleanup/modal-retry-review")
async def review_doppler_workspace_modal_retry_endpoint(
    job_id: str, req: WorkspaceCleanupModalRetryReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Review a spent opener claim and a fresh, still-closed owned settings page."""

    try:
        (reviewed, _controls, prior_claim_ref, identity_ref,
         opener_index, _selector, _driver, retry_review_ref) = (
            await _modal_retry_context(job_id, req)
        )
    except (
        H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
        OSError, ValueError, TypeError, KeyError, RuntimeError, TimeoutError,
        DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
    ) as exc:
        raise HTTPException(
            status_code=409, detail="h1_doppler_modal_retry_review_unavailable",
        ) from exc
    return {
        "retry_review_ref": retry_review_ref,
        "retry_workflow": _MODAL_RETRY_WORKFLOW_PREFIX + retry_review_ref,
        "review_ref": reviewed.review_ref,
        "settings_shape_ref": req.settings_shape_ref,
        "prior_claim_ref": prior_claim_ref,
        "identity_ref": identity_ref,
        "opener_control_index": opener_index,
        "opener_type": "button",
        "prior_click_outcome_ambiguous": True,
        "final_confirmation_authorized": False,
        "target_mutation_sent": False,
    }


@router.post("/signup/{job_id}/doppler-workspace-cleanup/modal-retry-once")
async def retry_doppler_workspace_delete_modal_once_endpoint(
    job_id: str, req: WorkspaceCleanupModalRetryOnceRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Retry only the non-submit opener once after a separately signed review."""

    async with _LOCK:
        stage = "review"
        try:
            (reviewed, saved_controls, prior_claim_ref, identity_ref,
             opener_index, opener_selector, driver, retry_review_ref) = (
                await _modal_retry_context(job_id, req)
            )
            stage = "retry_review_ref"
            if req.retry_review_ref != retry_review_ref:
                raise ValueError("Doppler modal retry review changed")
            stage = "retry_envelope"
            envelope = _modal_retry_envelope(
                req.envelope_id, reviewed, req.settings_shape_ref,
                prior_claim_ref, identity_ref, retry_review_ref,
            )
            stage = "one_shot_retry_claim"
            _claim_modal_retry_once(
                reviewed, req.settings_shape_ref, prior_claim_ref,
                identity_ref, retry_review_ref, envelope,
            )
            stage = "opener_recheck"
            if (
                await _persona_interaction_controls(reviewed.persona_id)
                != saved_controls
                or await _reviewed_delete_opener(driver, saved_controls)
                != (opener_index, opener_selector, "button")
            ):
                raise ValueError("Doppler modal retry opener changed before click")
            await _exact_settings_window(reviewed)
            stage = "open_modal_once"
            await driver.click(_css(opener_selector))
            stage = "observe_modal"
            if await driver.current_url() != reviewed.settings_url:
                raise ValueError("Doppler modal retry navigation changed")
            await _exact_settings_window(reviewed)
            modal_controls = await _persona_interaction_controls(reviewed.persona_id)
            if (
                not modal_controls or len(modal_controls) > 256
                or modal_controls == saved_controls
                or not any(
                    control.get("visible") is True
                    and control.get("disabled") is False
                    and control.get("tag") in {"input", "textarea"}
                    for control in modal_controls
                )
            ):
                raise ValueError("Doppler delete confirmation modal unavailable")
            stage = "capture_modal_screenshot"
            png = await driver.screenshot()
            stage = "owner_window_final"
            await _exact_settings_window(reviewed)
            stage = "store_modal_shape"
            modal_shape_ref, path = _private_modal_shape_store(
                reviewed, req.settings_shape_ref, modal_controls, png,
                opener_index, opener_selector, "button",
            )
        except (
            H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
            OSError, ValueError, TypeError, KeyError, RuntimeError,
            DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
            TimeoutError,
        ) as exc:
            logger.warning(
                "H1 Doppler modal retry stopped stage=%s error_type=%s",
                stage, type(exc).__name__,
            )
            raise HTTPException(
                status_code=409, detail="h1_doppler_modal_retry_unavailable",
            ) from exc
    return {
        "modal_shape_ref": modal_shape_ref,
        "settings_shape_ref": req.settings_shape_ref,
        "retry_review_ref": retry_review_ref,
        "screenshot_sha256": hashlib.sha256(png).hexdigest(),
        "private_screenshot_path": str(path),
        "opener_retry_clicked_once": True,
        "final_confirmation_submitted": False,
        "workspace_deletion_confirmed": False,
    }


async def _advance_context(
    job_id: str, req: WorkspaceCleanupAdvanceReviewRequest,
) -> tuple[_Review, tuple[dict[str, Any], ...], str, GhostNativeDriver, int, str, str]:
    reviewed = await _current_review(job_id, req)
    if reviewed.review_ref != req.review_ref:
        raise ValueError("Doppler Continue review changed")
    settings_controls = _saved_settings_shape(reviewed, req.settings_shape_ref)
    modal_controls = _saved_modal_shape(
        reviewed, req.settings_shape_ref, req.modal_shape_ref, settings_controls,
    )
    identity_ref = _identity_recheck_result(
        reviewed, req.identity_recheck_envelope_id,
    )
    await _exact_settings_window(reviewed)
    driver = await GhostNativeDriver.from_pending_window(
        reviewed.native_session_id, reviewed.persona_id,
    )
    if await driver.current_url() != reviewed.settings_url:
        raise ValueError("Doppler Continue settings URL changed")
    if await _persona_interaction_controls(reviewed.persona_id) != modal_controls:
        raise ValueError("Doppler Continue modal controls changed")
    if (await driver.extract(
        {"by": "text", "value": reviewed.workspace_name}, "text",
    )).strip() != reviewed.workspace_name:
        raise ValueError("Doppler Continue workspace identity changed")
    continue_index, continue_css, _ = await _reviewed_continue_button(
        driver, modal_controls,
    )
    await _exact_settings_window(reviewed)
    advance_review_ref = _advance_review_ref(
        reviewed, req.settings_shape_ref, req.modal_shape_ref,
        identity_ref, continue_index, continue_css,
    )
    return (
        reviewed, modal_controls, identity_ref, driver,
        continue_index, continue_css, advance_review_ref,
    )


@router.post("/signup/{job_id}/doppler-workspace-cleanup/advance-review")
async def review_doppler_workspace_continue_endpoint(
    job_id: str, req: WorkspaceCleanupAdvanceReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Review the first dialog's Continue button without clicking it."""

    try:
        (
            reviewed, _controls, identity_ref, _driver,
            continue_index, _css, advance_review_ref,
        ) = await _advance_context(job_id, req)
    except (
        H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
        OSError, ValueError, TypeError, KeyError, RuntimeError,
        DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
        TimeoutError,
    ) as exc:
        logger.warning(
            "H1 Doppler Continue review stopped error_type=%s", type(exc).__name__,
        )
        raise HTTPException(
            status_code=409, detail="h1_doppler_continue_review_unavailable",
        ) from exc
    return {
        "advance_review_ref": advance_review_ref,
        "advance_flow_ref": _ADVANCE_FLOW_REF,
        "advance_workflow": _ADVANCE_WORKFLOW_PREFIX + advance_review_ref,
        "review_ref": reviewed.review_ref,
        "modal_shape_ref": req.modal_shape_ref,
        "identity_ref": identity_ref,
        "review_marker": reviewed.current.required_basis_marker,
        "capture_receipt_id": reviewed.capture_receipt_id,
        "continue_control_index": continue_index,
        "continue_selector_kind": "unique_full_root_locator",
        "continue_type": "button",
        "target_mutation_sent": False,
    }


@router.post("/signup/{job_id}/doppler-workspace-cleanup/advance-once")
async def advance_doppler_workspace_delete_dialog_once_endpoint(
    job_id: str, req: WorkspaceCleanupAdvanceOnceRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Click the reviewed Continue once and privately capture the next dialog."""

    async with _LOCK:
        stage = "review"
        try:
            (
                reviewed, modal_controls, identity_ref, driver,
                continue_index, continue_css, advance_review_ref,
            ) = await _advance_context(job_id, req)
            stage = "advance_review_ref"
            if req.advance_review_ref != advance_review_ref:
                raise ValueError("Doppler Continue review reference changed")
            stage = "advance_envelope"
            envelope = _advance_envelope(
                req.envelope_id, reviewed, advance_review_ref,
                req.modal_shape_ref, identity_ref,
            )
            stage = "owner_preclaim"
            await _exact_settings_window(reviewed)
            stage = "one_shot_claim"
            _claim_advance_once(
                reviewed, req.modal_shape_ref, identity_ref,
                advance_review_ref, envelope,
            )
            stage = "continue_recheck"
            if await _persona_interaction_controls(reviewed.persona_id) != modal_controls:
                raise ValueError("Doppler Continue controls changed before click")
            if await _reviewed_continue_button(driver, modal_controls) != (
                continue_index, continue_css, "button",
            ):
                raise ValueError("Doppler Continue button changed before click")
            await _exact_settings_window(reviewed)
            stage = "continue_click_once"
            await driver.click({"by": "css", "value": continue_css})
            stage = "settle_final_form"
            advanced_controls, png = await _settled_final_form_observation(
                reviewed, driver,
            )
            if advanced_controls == modal_controls:
                raise ValueError("Doppler final form controls did not change")
            stage = "store_advanced_shape"
            advance_shape_ref, path = _private_advance_shape_store(
                reviewed, req.modal_shape_ref, identity_ref, advance_review_ref,
                advanced_controls, png, continue_index, continue_css,
            )
        except (
            H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
            OSError, ValueError, TypeError, KeyError, RuntimeError,
            DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
            TimeoutError,
        ) as exc:
            logger.warning(
                "H1 Doppler Continue once stopped stage=%s error_type=%s reason=%s last=%s",
                stage, type(exc).__name__,
                exc.code if isinstance(exc, _FinalFormSettleError) else "none",
                exc.last_code if isinstance(exc, _FinalFormSettleError) else "none",
            )
            raise HTTPException(
                status_code=409, detail="h1_doppler_continue_once_unavailable",
            ) from exc
    return {
        "advance_shape_ref": advance_shape_ref,
        "advance_review_ref": advance_review_ref,
        "modal_shape_ref": req.modal_shape_ref,
        "identity_ref": identity_ref,
        "settings_url": reviewed.settings_url,
        "screenshot_sha256": hashlib.sha256(png).hexdigest(),
        "private_screenshot_path": str(path),
        "visible_control_count": sum(control["visible"] for control in advanced_controls),
        "control_shape_changed": advanced_controls != modal_controls,
        "continue_clicked_once": True,
        "final_confirmation_submitted": False,
        "workspace_deletion_confirmed": False,
    }


@router.post("/signup/{job_id}/doppler-workspace-cleanup/advance-settle")
async def settle_doppler_workspace_final_form_endpoint(
    job_id: str, req: WorkspaceCleanupFinalReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Reconcile a spent Continue click from the retained final form, without clicking."""

    async with _LOCK:
        stage = "review"
        try:
            reviewed = await _current_review(job_id, req)
            if reviewed.review_ref != req.review_ref or reviewed.active_session_ref is None:
                raise ValueError("Doppler final form owner review changed")
            stage = "saved_shapes"
            settings_controls = _saved_settings_shape(reviewed, req.settings_shape_ref)
            modal_controls = _saved_modal_shape(
                reviewed, req.settings_shape_ref, req.modal_shape_ref,
                settings_controls,
            )
            identity_ref = _identity_recheck_result(
                reviewed, req.identity_recheck_envelope_id,
            )
            original_controls = _saved_advance_shape(
                reviewed, req, modal_controls, identity_ref,
            )
            if original_controls != modal_controls:
                raise ValueError("Doppler Continue already changed control shape")
            stage = "spent_continue_claim"
            metadata = _advance_claim_lineage(reviewed, req, identity_ref)
            stage = "owner_settings"
            await _exact_settings_window(reviewed)
            driver = await GhostNativeDriver.from_pending_window(
                reviewed.native_session_id, reviewed.persona_id,
            )
            stage = "settle_final_form"
            advanced_controls, png = await _settled_final_form_observation(
                reviewed, driver,
            )
            if advanced_controls == original_controls:
                raise ValueError("Doppler final form controls did not change")
            stage = "store_advanced_shape"
            advance_shape_ref, path = _private_advance_shape_store(
                reviewed, req.modal_shape_ref, identity_ref,
                req.advance_review_ref, advanced_controls, png,
                metadata["continue_index"], metadata["continue_css"],
            )
        except (
            H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
            OSError, ValueError, TypeError, KeyError, RuntimeError,
            DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
            TimeoutError,
        ) as exc:
            logger.warning(
                "H1 Doppler Continue settle stopped stage=%s error_type=%s reason=%s last=%s",
                stage, type(exc).__name__,
                exc.code if isinstance(exc, _FinalFormSettleError) else "none",
                exc.last_code if isinstance(exc, _FinalFormSettleError) else "none",
            )
            raise HTTPException(
                status_code=409, detail="h1_doppler_continue_settle_unavailable",
            ) from exc
    return {
        "advance_shape_ref": advance_shape_ref,
        "prior_advance_shape_ref": req.advance_shape_ref,
        "advance_review_ref": req.advance_review_ref,
        "identity_ref": identity_ref,
        "screenshot_sha256": hashlib.sha256(png).hexdigest(),
        "private_screenshot_path": str(path),
        "visible_control_count": sum(control["visible"] for control in advanced_controls),
        "final_form_observed": True,
        "continue_clicked_again": False,
        "final_confirmation_submitted": False,
        "workspace_deletion_confirmed": False,
    }


@router.post("/signup/{job_id}/doppler-workspace-cleanup/reauth-review")
async def review_doppler_reauth_shape_endpoint(
    job_id: str, req: WorkspaceCleanupReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    stage = "reauth_context"
    try:
        reviewed = await _reauth_review(job_id, req)
        stage = "owner_window"
        await _exact_reauth_window(reviewed)
    except (
        H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
        OSError, ValueError, TypeError, KeyError, DriverUnavailable,
        DriverCommandError, PersonaWindowUnavailable,
    ) as exc:
        logger.warning(
            "H1 Doppler reauth review stopped stage=%s error_type=%s",
            stage, type(exc).__name__,
        )
        raise HTTPException(
            status_code=409, detail="h1_doppler_reauth_shape_review_unavailable",
        ) from exc
    return {
        "review_ref": reviewed.review_ref,
        "owned_review_ref": reviewed.owned.review_ref,
        "flow_ref": _REAUTH_FLOW_REF,
        "review_marker": reviewed.current.required_basis_marker,
        "workflow": _REAUTH_WORKFLOW_PREFIX + reviewed.review_ref,
        "reauth_path": "/login/reauth",
        "reauth_url_ref": reviewed.reauth_url_ref,
        "capture_receipt_id": reviewed.owned.capture_receipt_id,
        "credential_entry_authorized": False,
        "target_mutation_sent": False,
    }


@router.post("/signup/{job_id}/doppler-workspace-cleanup/reauth-shape")
async def shape_doppler_reauth_endpoint(
    job_id: str, req: DopplerReauthShapeRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    async with _LOCK:
        stage = "review"
        try:
            reviewed = await _reauth_review(job_id, req)
            stage = "review_ref"
            if reviewed.review_ref != req.review_ref:
                raise ValueError("Doppler reauth shape review changed")
            stage = "shape_envelope"
            _reauth_envelope(req.envelope_id, reviewed)
            stage = "owner_window_before"
            await _exact_reauth_window(reviewed)
            stage = "adopt_native_window"
            driver = await GhostNativeDriver.from_pending_window(
                reviewed.owned.native_session_id, reviewed.owned.persona_id,
            )
            stage = "confirm_reauth_url"
            if await driver.current_url() != reviewed.reauth_url:
                raise ValueError("Doppler reauth page changed")
            stage = "snapshot_controls"
            controls = await _persona_interaction_controls(reviewed.owned.persona_id)
            if not controls or len(controls) > 256:
                raise ValueError("Doppler reauth controls unavailable")
            stage = "capture_screenshot"
            png = await driver.screenshot()
            stage = "owner_window_final"
            await _exact_reauth_window(reviewed)
            stage = "store_shape"
            shape_ref, path = _private_reauth_shape_store(reviewed, controls, png)
        except (
            H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
            OSError, ValueError, TypeError, KeyError, RuntimeError,
            DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
            TimeoutError,
        ) as exc:
            logger.warning(
                "H1 Doppler reauth shape stopped stage=%s error_type=%s",
                stage, type(exc).__name__,
            )
            raise HTTPException(
                status_code=409, detail="h1_doppler_reauth_shape_unavailable",
            ) from exc
    return {
        "shape_ref": shape_ref, "review_ref": reviewed.review_ref,
        "reauth_path": "/login/reauth",
        "reauth_url_ref": reviewed.reauth_url_ref,
        "screenshot_sha256": hashlib.sha256(png).hexdigest(),
        "private_screenshot_path": str(path),
        "visible_control_count": sum(control["visible"] for control in controls),
        "credential_entry_authorized": False,
        "target_mutation_sent": False,
    }


@router.post("/signup/{job_id}/doppler-workspace-cleanup/reauth-form-review")
async def review_doppler_reauth_form_endpoint(
    job_id: str, req: DopplerReauthFormReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    stage = "review"
    try:
        reviewed = await _reauth_review(job_id, req)
        stage = "review_ref"
        if reviewed.review_ref != req.review_ref:
            raise ValueError("Doppler reauth review changed")
        stage = "saved_shape"
        controls = _saved_reauth_shape(reviewed, req.shape_ref)
        _password_form_controls(controls, filled=False)
        stage = "owner_window"
        await _exact_reauth_window(reviewed)
        stage = "adopt_native_window"
        driver = await GhostNativeDriver.from_pending_window(
            reviewed.owned.native_session_id, reviewed.owned.persona_id,
        )
        stage = "live_controls"
        if await _persona_interaction_controls(reviewed.owned.persona_id) != controls:
            raise ValueError("Doppler reauth controls changed")
        stage = "form_descriptor"
        descriptor = await _native_reauth_form(driver)
        stage = "owner_window_final"
        await _exact_reauth_window(reviewed)
        form_ref = _reauth_form_ref(reviewed, req.shape_ref, descriptor)
    except (
        H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
        OSError, ValueError, TypeError, KeyError, RuntimeError,
        DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
        TimeoutError,
    ) as exc:
        logger.warning(
            "H1 Doppler reauth form review stopped stage=%s error_type=%s",
            stage, type(exc).__name__,
        )
        raise HTTPException(
            status_code=409, detail="h1_doppler_reauth_form_review_unavailable",
        ) from exc
    eligible = _reauth_form_eligible(descriptor)
    return {
        "form_ref": form_ref,
        "shape_ref": req.shape_ref,
        "review_ref": reviewed.review_ref,
        "reauth_url_ref": reviewed.reauth_url_ref,
        "action_flow_ref": _REAUTH_ACTION_FLOW_REF,
        "action_workflow": _REAUTH_ACTION_WORKFLOW_PREFIX + form_ref,
        "method": descriptor["method"].lower(),
        "action_attribute": (
            descriptor["action"] if descriptor["action"] in {
                "/login/reauth", _REAUTH_URL,
            } else "other"
        ),
        "input_name": (
            descriptor["input_name"]
            if re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", descriptor["input_name"])
            else "other"
        ),
        "input_type": descriptor["input_type"].lower(),
        "button_text": (
            descriptor["button_text"]
            if re.fullmatch(r"[A-Za-z ]{1,64}", descriptor["button_text"])
            else "other"
        ),
        "button_type": descriptor["button_type"].lower(),
        "form_eligible": eligible,
        "credential_read": False,
        "target_mutation_sent": False,
    }


@router.post("/signup/{job_id}/doppler-workspace-cleanup/reauth-once")
async def reauthenticate_doppler_owned_workspace_once_endpoint(
    job_id: str, req: DopplerReauthOnceRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    async with _LOCK:
        stage = "review"
        try:
            reviewed = await _reauth_review(job_id, req)
            stage = "review_ref"
            if reviewed.review_ref != req.review_ref:
                raise ValueError("Doppler reauth review changed")
            stage = "saved_shape"
            controls = _saved_reauth_shape(reviewed, req.shape_ref)
            _password_form_controls(controls, filled=False)
            stage = "owner_window_before"
            await _exact_reauth_window(reviewed)
            stage = "adopt_native_window"
            driver = await GhostNativeDriver.from_pending_window(
                reviewed.owned.native_session_id, reviewed.owned.persona_id,
            )
            stage = "live_controls_before"
            if await _persona_interaction_controls(reviewed.owned.persona_id) != controls:
                raise ValueError("Doppler reauth controls changed")
            stage = "form_descriptor"
            descriptor = await _native_reauth_form(driver)
            form_ref = _reauth_form_ref(reviewed, req.shape_ref, descriptor)
            if not _reauth_form_eligible(descriptor) or form_ref != req.form_ref:
                raise ValueError("Doppler reauth form changed")
            stage = "action_envelope"
            envelope = _reauth_action_envelope(
                req.envelope_id, reviewed, req.shape_ref, form_ref,
            )
            stage = "post_action_admission"
            post_admission = await _current_reauth_post_admission(reviewed, envelope)
            stage = "vault_credential"
            password = _vault_password(reviewed)
            stage = "owner_window_preclaim"
            await _exact_reauth_window(reviewed)
            stage = "one_shot_claim"
            _claim_reauth_once(reviewed, req.shape_ref, form_ref, envelope)
            stage = "fill_password"
            await driver.fill(_css(_REAUTH_PASSWORD), password)
            stage = "ready_submitter"
            await driver.wait_for(_css(_REAUTH_BUTTON + ":not(:disabled)"), 5.0)
            fresh = await _persona_interaction_controls(reviewed.owned.persona_id)
            _password_form_controls(fresh, filled=True)
            if fresh[0] != controls[0] or {
                **fresh[1], "disabled": True,
            } != controls[1]:
                raise ValueError("Doppler reauth submitter changed")
            if (await driver.extract(_css(_REAUTH_BUTTON), "text")).strip() != "Reauthenticate":
                raise ValueError("Doppler reauth button changed")
            if await _native_reauth_form(driver) != descriptor:
                raise ValueError("Doppler reauth form changed after fill")
            if await driver.current_url() != reviewed.reauth_url:
                raise ValueError("Doppler reauth URL changed")
            await _exact_reauth_window(reviewed)
            stage = "submit_once"
            await driver.click(_css(_REAUTH_BUTTON + ":not(:disabled)"))
            stage = "observe_owned_destination"
            previously_observed = None
            for _ in range(20):
                observed = await driver.current_url()
                if observed in {
                    reviewed.owned.workspace_url, reviewed.owned.settings_url,
                }:
                    if not post_admission.allows(observed):
                        raise ValueError("Doppler reauth destination outside scope")
                    await _exact_window(reviewed.owned, allow_settings=True)
                    if observed == previously_observed:
                        return {
                            "status": "submit_dispatched_identity_unverified",
                            "review_ref": reviewed.review_ref,
                            "one_shot_claimed": True,
                            "owned_destination_observed": True,
                            "new_account_created": False,
                            "account_identity_reverified": False,
                            "cleanup_authorized": False,
                            "target_mutation_sent": True,
                        }
                    previously_observed = observed
                else:
                    previously_observed = None
                await asyncio.sleep(0.5)
            raise ValueError("Doppler reauth result ambiguous")
        except (
            H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
            OSError, ValueError, TypeError, KeyError, RuntimeError,
            DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
            TimeoutError,
        ) as exc:
            logger.warning(
                "H1 Doppler reauth once stopped stage=%s error_type=%s",
                stage, type(exc).__name__,
            )
            raise HTTPException(
                status_code=409, detail="h1_doppler_reauth_once_unavailable",
            ) from exc


@router.post("/signup/{job_id}/doppler-workspace-cleanup/final-form-review")
async def review_doppler_final_workspace_form_endpoint(
    job_id: str, req: WorkspaceCleanupFinalReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Review the recovered owner's exact final form without filling it."""

    try:
        (
            reviewed, saved_controls, identity_ref, _driver,
            _selectors, descriptor, action, form_ref,
        ) = await _final_context(job_id, req)
        if await _persona_interaction_controls(reviewed.persona_id) != saved_controls:
            raise ValueError("Doppler final form live controls changed")
        await _exact_settings_window(reviewed)
    except (
        H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
        OSError, ValueError, TypeError, KeyError, RuntimeError,
        DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
        TimeoutError,
    ) as exc:
        logger.warning("H1 Doppler final form review stopped error_type=%s", type(exc).__name__)
        raise HTTPException(
            status_code=409, detail="h1_doppler_final_form_review_unavailable",
        ) from exc
    return {
        "form_ref": form_ref,
        "review_ref": reviewed.review_ref,
        "advance_shape_ref": req.advance_shape_ref,
        "identity_ref": identity_ref,
        "review_marker": reviewed.current.required_basis_marker,
        "fill_flow_ref": _FINAL_FILL_FLOW_REF,
        "fill_workflow": _FINAL_FILL_WORKFLOW_PREFIX + form_ref,
        "workspace_name": reviewed.workspace_name,
        "reason": _FINAL_REASON,
        "form_method": descriptor["method"],
        "form_action_path": urlsplit(action).path,
        "account_delete_checkbox_unchecked": True,
        "final_confirmation_submitted": False,
        "workspace_cleanup_closed": False,
    }


@router.post("/signup/{job_id}/doppler-workspace-cleanup/final-fill-once")
async def fill_doppler_final_workspace_form_once_endpoint(
    job_id: str, req: WorkspaceCleanupFinalFillRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Prepare the form and save a private screenshot; never submit deletion."""

    async with _LOCK:
        stage = "context"
        try:
            (
                reviewed, saved_controls, identity_ref, driver,
                selectors, descriptor, action, form_ref,
            ) = await _final_context(job_id, req)
            if form_ref != req.form_ref:
                raise ValueError("Doppler final form reference changed")
            stage = "live_controls"
            if await _persona_interaction_controls(reviewed.persona_id) != saved_controls:
                raise ValueError("Doppler final form controls changed")
            stage = "envelope"
            envelope = _final_envelope(
                req.fill_envelope_id, reviewed, req, identity_ref, form_ref,
            )
            stage = "current_h1_action"
            await _current_final_action_admission(reviewed, action, envelope)
            stage = "one_shot_claim"
            await _exact_settings_window(reviewed)
            _claim_final_once(
                reviewed, stage="fill", req=req, form_ref=form_ref,
                envelope=envelope,
            )
            stage = "fill_fields"
            await driver.fill(_css(selectors["name"]), reviewed.workspace_name)
            await driver.fill(_css(selectors["reason"]), _FINAL_REASON)
            await driver.wait_for(_css(selectors["submit"] + ":not(:disabled)"), 5.0)
            stage = "filled_controls"
            fresh = await _persona_interaction_controls(reviewed.persona_id)
            expected = tuple(
                {**control, "disabled": False}
                if index == next(
                    i for i, value in enumerate(saved_controls)
                    if value.get("tag") == "textarea" and value.get("visible") is True
                ) + 3 else control
                for index, control in enumerate(saved_controls)
            )
            if fresh != expected or _final_form_selectors(fresh, filled=True) != selectors:
                raise ValueError("Doppler filled final form controls changed")
            if (
                await _native_final_form(driver, reviewed, selectors)
                != (descriptor, action)
                or await driver.extract(_css(selectors["name"]), "value")
                != reviewed.workspace_name
                or await driver.extract(_css(selectors["reason"]), "value")
                != _FINAL_REASON
            ):
                raise ValueError("Doppler filled final form values changed")
            await _exact_settings_window(reviewed)
            stage = "save_filled_shape"
            png = await driver.screenshot()
            fill_ref, path = _private_final_fill_store(
                reviewed, req, identity_ref, action, fresh, png,
            )
        except (
            H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
            OSError, ValueError, TypeError, KeyError, RuntimeError, StopIteration,
            DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
            TimeoutError,
        ) as exc:
            logger.warning(
                "H1 Doppler final form fill stopped stage=%s error_type=%s",
                stage, type(exc).__name__,
            )
            raise HTTPException(
                status_code=409, detail="h1_doppler_final_form_fill_unavailable",
            ) from exc
    return {
        "fill_ref": fill_ref,
        "form_ref": form_ref,
        "delete_flow_ref": _FINAL_DELETE_FLOW_REF,
        "delete_workflow": _FINAL_DELETE_WORKFLOW_PREFIX + fill_ref,
        "workspace_name": reviewed.workspace_name,
        "reason": _FINAL_REASON,
        "private_screenshot_path": str(path),
        "screenshot_sha256": hashlib.sha256(png).hexdigest(),
        "account_delete_checkbox_unchecked": True,
        "final_confirmation_submitted": False,
        "workspace_cleanup_closed": False,
    }


@router.post("/signup/{job_id}/doppler-workspace-cleanup/final-delete-once")
async def delete_doppler_owned_workspace_once_endpoint(
    job_id: str, req: WorkspaceCleanupFinalDeleteRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Submit the reviewed form once; leave cleanup open pending independent proof."""

    async with _LOCK:
        stage = "context"
        try:
            (
                reviewed, _saved_controls, identity_ref, driver,
                selectors, descriptor, action, form_ref,
            ) = await _final_context(job_id, req)
            if (
                form_ref != req.form_ref
                or req.approved_workspace_name != reviewed.workspace_name
                or req.confirm_permanent_workspace_deletion is not True
                or req.confirm_account_must_remain is not True
            ):
                raise ValueError("Doppler final deletion approval changed")
            stage = "saved_fill"
            filled_controls = _saved_final_fill(reviewed, req, identity_ref, action)
            if await _persona_interaction_controls(reviewed.persona_id) != filled_controls:
                raise ValueError("Doppler final filled form controls changed")
            if (
                await _native_final_form(driver, reviewed, selectors)
                != (descriptor, action)
                or await driver.extract(_css(selectors["name"]), "value")
                != reviewed.workspace_name
                or await driver.extract(_css(selectors["reason"]), "value")
                != _FINAL_REASON
            ):
                raise ValueError("Doppler final filled form values changed")
            stage = "envelope"
            envelope = _final_envelope(
                req.delete_envelope_id, reviewed, req,
                identity_ref, form_ref, fill_ref=req.fill_ref,
            )
            stage = "current_h1_action"
            await _current_final_action_admission(reviewed, action, envelope)
            await _exact_settings_window(reviewed)
            stage = "one_shot_claim"
            _claim_final_once(
                reviewed, stage="delete", req=req, form_ref=form_ref,
                fill_ref=req.fill_ref, envelope=envelope,
            )
            stage = "preclick_recheck"
            if (
                await _persona_interaction_controls(reviewed.persona_id)
                != filled_controls
                or await _native_final_form(driver, reviewed, selectors)
                != (descriptor, action)
                or await driver.extract(_css(selectors["name"]), "value")
                != reviewed.workspace_name
                or await driver.extract(_css(selectors["reason"]), "value")
                != _FINAL_REASON
            ):
                raise ValueError("Doppler final form changed before click")
            await _exact_settings_window(reviewed)
            stage = "submit_once"
            await driver.click(_css(selectors["submit"] + ":not(:disabled)"))
            stage = "post_submit_observation"
            observed_url = await driver.current_url()
            png = await driver.screenshot()
            if png[:8] != _PNG_SIGNATURE or not 8 < len(png) <= 4 * 1024 * 1024:
                raise ValueError("Doppler deletion observation screenshot unavailable")
            root = _vault_dir().parent / "h1_doppler_workspace_final_submissions"
            root.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = root.lstat()
            if (
                not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o700
            ):
                raise ValueError("Doppler final submission store is not private")
            suffix = req.fill_ref.split(":", 1)[1]
            path = root / f"submit-{suffix}.png"
            _write_private_once(path, png, maximum_bytes=4 * 1024 * 1024)
            _write_private_once(
                path.with_suffix(".json"),
                json.dumps({
                    "version": 1, "job_id": job_id,
                    "persona_id": reviewed.persona_id,
                    "native_session_id": reviewed.native_session_id,
                    "active_session_ref": reviewed.active_session_ref,
                    "form_ref": form_ref, "fill_ref": req.fill_ref,
                    "delete_envelope_id": envelope.envelope_id,
                    "delete_envelope_signature": envelope.attestation_signature,
                    "observed_url_sha256": hashlib.sha256(
                        observed_url.encode("utf-8")
                    ).hexdigest(),
                    "screenshot_sha256": hashlib.sha256(png).hexdigest(),
                    "state": "submitted_verification_pending",
                    "observed_at": time.time(),
                }, sort_keys=True, separators=(",", ":")).encode("utf-8"),
                maximum_bytes=8192,
            )
        except (
            H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
            OSError, ValueError, TypeError, KeyError, RuntimeError,
            DriverUnavailable, DriverCommandError, PersonaWindowUnavailable,
            TimeoutError,
        ) as exc:
            logger.warning(
                "H1 Doppler final delete stopped stage=%s error_type=%s",
                stage, type(exc).__name__,
            )
            raise HTTPException(
                status_code=409, detail="h1_doppler_final_delete_unavailable",
            ) from exc
    return {
        "state": "submitted_verification_pending",
        "fill_ref": req.fill_ref,
        "private_screenshot_path": str(path),
        "screenshot_sha256": hashlib.sha256(png).hexdigest(),
        "final_confirmation_submitted": True,
        "workspace_deletion_confirmed": False,
        "workspace_cleanup_closed": False,
        "account_deletion_requested": False,
    }
