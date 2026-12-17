"""Recover an already verified Doppler owner into a new native session.

The historical signup receipt and account audit are immutable. A new login
window remains pending until an independent two-request own-user proof binds
it to the existing vault persona. This path never creates an account.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from core.base.scope import canonical_origin
from core.behavior.normalize import stable_hash
from core.bounty.h1_active_admission import H1ActiveAdmissionError, fetch_h1_active_snapshot
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_request_pacing import H1RequestPacer
from core.cortex.execution_policy import CandidateAction, ExecutionPolicy, PolicyExecutor
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.foundry.driver_native import GhostNativeDriver
from core.foundry.h1_doppler_identity import doppler_hydration_email
from core.foundry.h1_recaptcha_profile import (
    RECAPTCHA_V3_SIGNUP_PROFILE, valid_recaptcha_v3_page_url,
)
from core.foundry.h1_verified_signup_receipt import load_verified_h1_receipt
from core.foundry.vault import PersonaVault, _vault_dir
from core.replay.persistence import CapsuleLoader
from core.safety.proof_budget import ProofBudget
from core.safety.provenance import ProvenanceSink, body_hash
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.driver import (
    DriverUnavailable, PersonaWindowUnavailable, _persona_interaction_controls,
    close_pending_persona_window, persona_session_binding,
    rekey_pending_persona_window, validate_persona_windows,
)
from core.server.routers.h1_signup_verification import _anonymous_xhr_login_redirect
from core.wraith.bola_replay import ReplayRequest, SNDReplayTransport


router = APIRouter(tags=["foundry"])
_LOCK = asyncio.Lock()
_PACERS: dict[str, H1RequestPacer] = {}
_ORIGIN = "https://dashboard.doppler.com"
_LOGIN_URL = _ORIGIN + "/login"
_POINTER = "/DOPPLER_CONFIG/hydrationContext/user/email"
_OWNED_PATH = re.compile(r"/workplace/[0-9a-f]{20}/getting-started\Z")
_SESSION_REF = re.compile(r"h1_doppler_owned_session:[0-9a-f]{64}\Z")
_SHAPE_REF = re.compile(r"h1_doppler_login_shape:[0-9a-f]{64}\Z")
_START_PREFIX = "h1_doppler_owned_session_start_v1:"
_ABANDON_PREFIX = "h1_doppler_owned_session_abandon_v1:"
_VERIFY_PREFIX = "h1_doppler_owned_session_verify_v1:"
_EMAIL_STAGE_PREFIX = "h1_doppler_owned_session_email_stage_v1:"
_PASSWORD_STAGE_PREFIX = "h1_doppler_owned_session_password_stage_v1:"
_MFA_STAGE_PREFIX = "h1_doppler_owned_session_mfa_email_stage_v1:"
_OWNED_PAGE_PREFIX = "h1_doppler_owned_page_navigate_v1:"
_MFA_URL = _ORIGIN + "/login/mfa/email"
_MFA_FORM = "form:has(input[name='code'])"
_MFA_CODE = _MFA_FORM + " input[name='code']"
_MFA_BUTTON = _MFA_FORM + " button"
_LOGIN_FORM = "form:has(input[type='email']):has(input[type='password'])"
_LOGIN_EMAIL = _LOGIN_FORM + " input[type='email']"
_LOGIN_PASSWORD = _LOGIN_FORM + " input[type='password']"
_LOGIN_BUTTON = _LOGIN_FORM + " button"
_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


class RecoveryStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    review_ref: str = Field(pattern=r"^h1_doppler_owned_session_review:[0-9a-f]{64}$")
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class RecoverySessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session_ref: str = Field(pattern=r"^h1_doppler_owned_session:[0-9a-f]{64}$")


class RecoveryAbandonRequest(RecoverySessionRequest):
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class RecoveryVerifyRequest(RecoverySessionRequest):
    shape_ref: str = Field(pattern=r"^h1_doppler_login_shape:[0-9a-f]{64}$")
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class RecoveryOwnedPageRequest(RecoverySessionRequest):
    review_ref: str = Field(pattern=r"^h1_doppler_owned_page_review:[0-9a-f]{64}$")
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class RecoveryLoginFormReviewRequest(RecoverySessionRequest):
    shape_ref: str = Field(pattern=r"^h1_doppler_login_shape:[0-9a-f]{64}$")


class RecoveryEmailStageRequest(RecoveryLoginFormReviewRequest):
    form_ref: str = Field(pattern=r"^h1_doppler_login_form:[0-9a-f]{64}$")
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class RecoveryPasswordFormReviewRequest(RecoverySessionRequest):
    shape_ref: str = Field(pattern=r"^h1_doppler_login_shape:[0-9a-f]{64}$")


class RecoveryPasswordStageRequest(RecoveryPasswordFormReviewRequest):
    email_stage_ref: str = Field(pattern=r"^h1_doppler_email_stage_evidence:[0-9a-f]{64}$")
    form_ref: str = Field(pattern=r"^h1_doppler_password_form:[0-9a-f]{64}$")
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class RecoveryMfaFormReviewRequest(RecoverySessionRequest):
    state_ref: str = Field(pattern=r"^h1_doppler_post_password_state:[0-9a-f]{64}$")


class RecoveryMfaEmailStageRequest(RecoveryMfaFormReviewRequest):
    form_ref: str = Field(pattern=r"^h1_doppler_mfa_email_form:[0-9a-f]{64}$")
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    source_message_id: str = Field(pattern=r"^[0-9a-f]{16,32}$")
    source_received_at_utc: datetime
    recipient_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    code: SecretStr = Field(repr=False)


@dataclass(frozen=True)
class _Context:
    receipt: dict[str, Any]
    persona: Any
    username: str
    login: Any
    identity: Any
    review_ref: str


def _private_root() -> Path:
    root = _vault_dir().parent / "h1_doppler_owned_session_recovery"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = root.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("Doppler recovery store is not private")
    return root


def _write_once(path: Path, value: dict[str, Any] | bytes, *, max_bytes: int = 262144) -> None:
    payload = (
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if isinstance(value, dict) else value
    )
    if not 0 < len(payload) <= max_bytes:
        raise ValueError("Doppler recovery evidence size invalid")
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    directory_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


def _read_private(path: Path, *, max_bytes: int = 262144) -> dict[str, Any]:
    parent, info = path.parent.lstat(), path.lstat()
    if (
        not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
        or stat.S_IMODE(parent.st_mode) != 0o700
        or not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600 or path.is_symlink()
        or not 0 < info.st_size <= max_bytes
    ):
        raise ValueError("Doppler recovery evidence is not private")
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise ValueError("Doppler recovery evidence invalid")
    return value


def _context(job_id: str) -> _Context:
    receipt = load_verified_h1_receipt(job_id)
    url = receipt["verification_identity_url"]
    parsed = urlsplit(url)
    if (
        receipt["target_handle"] != "doppler"
        or receipt["target_origin"] != _ORIGIN
        or receipt["verification_auth_mode"] != "doppler_hydration_cookie"
        or receipt["verification_email_pointer"] != _POINTER
        or parsed.scheme != "https" or parsed.netloc != "dashboard.doppler.com"
        or _OWNED_PATH.fullmatch(parsed.path) is None
        or parsed.query or parsed.fragment
        or not valid_recaptcha_v3_page_url(_LOGIN_URL, _ORIGIN)
    ):
        raise ValueError("Doppler historical verified owner changed")
    from core.server.routers.h1_doppler_workspace_cleanup import _owned_obligation
    _owned_obligation(job_id, receipt)
    persona = PersonaVault().get_persona(receipt["persona_id"])
    if persona is None or not persona.email.strip():
        raise ValueError("Doppler owned persona unavailable")
    original = get_envelope(receipt["envelope_id"])
    if original is None or not original.signature_is_valid():
        raise ValueError("Doppler original researcher authority unavailable")
    client = HackerOneClient()
    username = client.credential_username()
    if username != original.researcher_identity:
        raise ValueError("Doppler current researcher identity changed")
    login = fetch_h1_active_snapshot(client, handle="doppler", target_url=_LOGIN_URL)
    identity = fetch_h1_active_snapshot(client, handle="doppler", target_url=url)
    if (
        login.target_origin != _ORIGIN or identity.target_origin != _ORIGIN
        or login.review_digest != identity.review_digest
        or login.required_basis_marker != identity.required_basis_marker
        or required_per_request_header(login.program.policy, target_url=_LOGIN_URL) is not None
        or required_per_request_header(identity.program.policy, target_url=url) is not None
    ):
        raise ValueError("Doppler current H1 admission changed")
    review_ref = stable_hash("h1_doppler_owned_session_review", {
        "version": 2, "job_id": job_id,
        "persona_id": receipt["persona_id"],
        "verified_account_record_id": receipt["verified_account_record_id"],
        "historical_capsule_sha256": receipt["identity_capsule_sha256"],
        "login_url": _LOGIN_URL, "identity_url": url,
        "review_marker": login.required_basis_marker,
        "challenge_resource_profile": RECAPTCHA_V3_SIGNUP_PROFILE,
        "challenge_page_url": _LOGIN_URL,
    })
    return _Context(receipt, persona, username, login, identity, review_ref)


def _envelope(envelope_id: str, context: _Context, workflow: str, *basis: str) -> Any:
    envelope = get_envelope(envelope_id)
    if (
        envelope is None or not envelope.signature_is_valid()
        or envelope.researcher_identity != context.username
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
            context.review_ref, context.login.required_basis_marker, *basis,
        ))
    ):
        raise ValueError("Doppler recovery envelope invalid")
    envelope.authorize_action(target_origin=_ORIGIN, workflow=workflow)
    return envelope


def _pending_path(session_ref: str) -> Path:
    if _SESSION_REF.fullmatch(session_ref) is None:
        raise ValueError("Doppler recovery session invalid")
    return _private_root() / f"pending-{session_ref.split(':', 1)[1]}.json"


def _proof_path(session_ref: str) -> Path:
    return _pending_path(session_ref).with_name(
        "proof-" + session_ref.split(":", 1)[1] + ".json"
    )


def _active_path(session_ref: str) -> Path:
    return _pending_path(session_ref).with_name(
        "active-" + session_ref.split(":", 1)[1] + ".json"
    )


def _abandon_claim_path(session_ref: str) -> Path:
    return _pending_path(session_ref).with_name(
        "abandon-claim-" + session_ref.split(":", 1)[1] + ".json"
    )


def _retired_path(session_ref: str) -> Path:
    return _pending_path(session_ref).with_name(
        "retired-" + session_ref.split(":", 1)[1] + ".json"
    )


def _pending(session_ref: str) -> tuple[dict[str, Any], _Context]:
    pending = _read_private(_pending_path(session_ref), max_bytes=8192)
    if set(pending) != {
        "version", "session_ref", "job_id", "persona_id", "pending_window_id",
        "native_session_id", "review_ref", "review_marker", "start_envelope_id",
        "start_envelope_signature", "started_at", "challenge_resource_profile",
        "challenge_page_url", "recaptcha_script_present",
        "recaptcha_execute_present",
    } or pending["version"] != 2 or pending["session_ref"] != session_ref:
        raise ValueError("Doppler recovery pending receipt invalid")
    context = _context(pending["job_id"])
    original = _envelope(
        pending["start_envelope_id"], context,
        _START_PREFIX + context.review_ref,
    )
    if (
        pending["persona_id"] != context.receipt["persona_id"]
        or pending["review_ref"] != context.review_ref
        or pending["review_marker"] != context.login.required_basis_marker
        or pending["challenge_resource_profile"] != RECAPTCHA_V3_SIGNUP_PROFILE
        or pending["challenge_page_url"] != _LOGIN_URL
        or pending["recaptcha_script_present"] is not True
        or pending["recaptcha_execute_present"] is not True
        or pending["start_envelope_signature"] != original.attestation_signature
        or not isinstance(pending["native_session_id"], str)
        or not 1 <= len(pending["native_session_id"]) <= 512
        or not re.fullmatch(r"[0-9a-f]{32}", pending["pending_window_id"])
        or not isinstance(pending["started_at"], (int, float))
        or pending["started_at"] > time.time() + 60
    ):
        raise ValueError("Doppler recovery pending binding changed")
    return pending, context


def _abandon_claim(
    session_ref: str, pending: dict[str, Any], context: _Context,
) -> dict[str, Any]:
    claim = _read_private(_abandon_claim_path(session_ref), max_bytes=8192)
    envelope = _envelope(
        claim["envelope_id"], context, _ABANDON_PREFIX + session_ref,
        session_ref,
    )
    expected = {
        "version": 1, "session_ref": session_ref,
        "job_id": pending["job_id"], "persona_id": pending["persona_id"],
        "pending_window_id": pending["pending_window_id"],
        "native_session_id": pending["native_session_id"],
        "review_ref": pending["review_ref"],
        "review_marker": pending["review_marker"],
        "envelope_id": envelope.envelope_id,
        "envelope_signature": envelope.attestation_signature,
        "state": "close_may_have_dispatched",
    }
    if (
        set(claim) != set(expected) | {"claimed_at"}
        or any(claim[key] != value for key, value in expected.items())
        or not isinstance(claim["claimed_at"], (int, float))
        or isinstance(claim["claimed_at"], bool)
        or not pending["started_at"] <= claim["claimed_at"] <= time.time() + 60
    ):
        raise ValueError("Doppler pending retirement claim changed")
    return claim


def _retired(
    session_ref: str, claim: dict[str, Any],
) -> dict[str, Any]:
    retired = _read_private(_retired_path(session_ref), max_bytes=8192)
    expected = {**claim, "state": "retired"}
    if (
        set(retired) != set(expected) | {"retired_at", "evidence"}
        or any(retired[key] != value for key, value in expected.items())
        or retired["evidence"] not in {"native_ack", "native_registry_absent"}
        or not isinstance(retired["retired_at"], (int, float))
        or isinstance(retired["retired_at"], bool)
        or not claim["claimed_at"] <= retired["retired_at"] <= time.time() + 60
    ):
        raise ValueError("Doppler pending retirement receipt changed")
    return retired


async def _bound_pending(session_ref: str) -> tuple[dict[str, Any], _Context]:
    pending, context = await asyncio.to_thread(_pending, session_ref)
    if _abandon_claim_path(session_ref).exists() or _retired_path(session_ref).exists():
        raise ValueError("Doppler recovery pending session is retiring")
    binding = await persona_session_binding(pending["pending_window_id"])
    origin = canonical_origin(binding.current_url)
    if (
        binding.session_id != pending["native_session_id"]
        or origin is None or origin.as_url() != _ORIGIN
    ):
        raise ValueError("Doppler recovery native window changed")
    return pending, context


@router.post("/signup/{job_id}/doppler-owned-session-recovery/review")
async def review_doppler_owned_session_recovery(
    job_id: str, _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Review current account, scope and login URLs without target traffic."""

    try:
        context = await asyncio.to_thread(_context, job_id)
    except (H1ActiveAdmissionError, OSError, ValueError, TypeError, KeyError) as exc:
        raise HTTPException(
            status_code=409, detail="h1_doppler_owned_session_review_unavailable",
        ) from exc
    return {
        "review_ref": context.review_ref,
        "review_marker": context.login.required_basis_marker,
        "start_workflow": _START_PREFIX + context.review_ref,
        "login_url": _LOGIN_URL,
        "identity_url": context.receipt["verification_identity_url"],
        "persona_id": context.receipt["persona_id"],
        "challenge_resource_profile": RECAPTCHA_V3_SIGNUP_PROFILE,
        "challenge_page_url": _LOGIN_URL,
        "account_creation_authorized": False,
        "target_mutation_sent": False,
    }


def _login_recaptcha_ready(raw: Any) -> bool:
    if (
        not isinstance(raw, dict)
        or set(raw) != {
            "form_count", "input_count", "recaptcha_script_present",
            "recaptcha_execute_present",
        }
        or type(raw["form_count"]) is not int
        or type(raw["input_count"]) is not int
        or not 0 <= raw["form_count"] <= 10
        or not 0 <= raw["input_count"] <= 30
        or type(raw["recaptcha_script_present"]) is not bool
        or type(raw["recaptcha_execute_present"]) is not bool
    ):
        raise ValueError("Doppler login readiness result invalid")
    return bool(
        raw["form_count"] == 1
        and raw["input_count"] >= 2
        and raw["recaptcha_script_present"]
        and raw["recaptcha_execute_present"]
    )


@router.post("/signup/{job_id}/doppler-owned-session-recovery/start")
async def start_doppler_owned_session_recovery(
    job_id: str, req: RecoveryStartRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Open a scoped, pending login window for the existing vault owner."""

    async with _LOCK:
        try:
            context = await asyncio.to_thread(_context, job_id)
            if context.review_ref != req.review_ref:
                raise ValueError("Doppler recovery review changed")
            envelope = _envelope(
                req.envelope_id, context, _START_PREFIX + context.review_ref,
            )
            if not context.login.admit(envelope).allows(_LOGIN_URL):
                raise ValueError("Doppler login outside current H1 scope")
            try:
                await persona_session_binding(context.receipt["persona_id"])
            except PersonaWindowUnavailable:
                pass
            else:
                raise ValueError("Doppler owner already has a native window")
            for path in _private_root().glob("pending-*.json"):
                existing = _read_private(path, max_bytes=8192)
                if existing.get("job_id") != job_id:
                    continue
                existing_ref = existing["session_ref"]
                if path != _pending_path(existing_ref):
                    raise ValueError("Doppler pending receipt path changed")
                if _abandon_claim_path(existing_ref).exists():
                    claim = _abandon_claim(existing_ref, existing, context)
                    if not _retired_path(existing_ref).exists():
                        raise ValueError("Doppler pending retirement unresolved")
                    _retired(existing_ref, claim)
                elif _retired_path(existing_ref).exists():
                    raise ValueError("Doppler pending retirement claim missing")
                try:
                    await persona_session_binding(existing["pending_window_id"])
                except PersonaWindowUnavailable:
                    continue
                raise ValueError("Doppler owner already has a pending login")
            _write_once(
                _private_root() / f"start-claim-{req.envelope_id}.json",
                {
                    "version": 1, "job_id": job_id,
                    "review_ref": context.review_ref,
                    "envelope_id": req.envelope_id,
                    "envelope_signature": envelope.attestation_signature,
                    "state": "login_navigation_may_have_dispatched",
                    "created_at": time.time(),
                }, max_bytes=8192,
            )
        except (H1ActiveAdmissionError, AuthorizationDenied, OSError, ValueError,
                TypeError, KeyError, DriverUnavailable) as exc:
            raise HTTPException(
                status_code=409, detail="h1_doppler_owned_session_start_unavailable",
            ) from exc

        driver = None
        try:
            driver = await GhostNativeDriver.launch(headless=False)
            await driver.restrict_to_origins(
                [_ORIGIN], lockdown_mode=True,
                challenge_resource_profile=RECAPTCHA_V3_SIGNUP_PROFILE,
                challenge_page_url=_LOGIN_URL,
            )
            driver.set_h1_research_username(context.username)
            await driver.navigate(_LOGIN_URL)
            for attempt in range(10):
                if await driver.current_url() != _LOGIN_URL:
                    raise ValueError("Doppler login navigation changed")
                readiness = await driver.h1_signup_readiness_snapshot(_LOGIN_URL)
                if _login_recaptcha_ready(readiness):
                    break
                if attempt < 9:
                    await asyncio.sleep(1.0)
            else:
                raise ValueError("Doppler login reCAPTCHA unavailable")
            pending_window_id = secrets.token_hex(16)
            session_ref = stable_hash("h1_doppler_owned_session", {
                "nonce": secrets.token_hex(16),
                "job_id": job_id, "review_ref": context.review_ref,
                "native_session_id": driver.session_id,
                "start_envelope_signature": envelope.attestation_signature,
            })
            _write_once(_pending_path(session_ref), {
                "version": 2, "session_ref": session_ref,
                "job_id": job_id,
                "persona_id": context.receipt["persona_id"],
                "pending_window_id": pending_window_id,
                "native_session_id": driver.session_id,
                "review_ref": context.review_ref,
                "review_marker": context.login.required_basis_marker,
                "start_envelope_id": envelope.envelope_id,
                "start_envelope_signature": envelope.attestation_signature,
                "challenge_resource_profile": RECAPTCHA_V3_SIGNUP_PROFILE,
                "challenge_page_url": _LOGIN_URL,
                "recaptcha_script_present": True,
                "recaptcha_execute_present": True,
                "started_at": time.time(),
            }, max_bytes=8192)
            await driver.retain_for_persona(
                pending_window_id, pending_verification=True,
            )
        except Exception as exc:
            if driver is not None:
                await driver.close()
            raise HTTPException(
                status_code=409, detail="h1_doppler_owned_session_window_unavailable",
            ) from exc
    return {
        "session_ref": session_ref,
        "review_ref": context.review_ref,
        "persona_id": context.receipt["persona_id"],
        "abandon_workflow": _ABANDON_PREFIX + session_ref,
        "login_url": _LOGIN_URL,
        "state": "pending_identity",
        "recaptcha_ready": True,
        "account_created": False,
    }


@router.post("/signup/{job_id}/doppler-owned-session-recovery/abandon-pending")
async def abandon_doppler_owned_session_recovery(
    job_id: str, req: RecoveryAbandonRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Retire one failed pending login window without touching another owner."""

    async with _LOCK:
        try:
            pending, context = await asyncio.to_thread(_pending, req.session_ref)
            if (
                pending["job_id"] != job_id
                or _proof_path(req.session_ref).exists()
                or _active_path(req.session_ref).exists()
            ):
                raise ValueError("Doppler pending retirement context changed")
            envelope = _envelope(
                req.envelope_id, context,
                _ABANDON_PREFIX + req.session_ref, req.session_ref,
            )
            if _abandon_claim_path(req.session_ref).exists():
                claim = _abandon_claim(req.session_ref, pending, context)
                if claim["envelope_id"] != req.envelope_id:
                    raise ValueError("Doppler pending retirement envelope changed")
                if _retired_path(req.session_ref).exists():
                    _retired(req.session_ref, claim)
                    return {
                        "session_ref": req.session_ref, "state": "retired",
                        "native_window_closed": True,
                        "target_mutation_sent": False,
                    }
                try:
                    await validate_persona_windows((pending["pending_window_id"],))
                except PersonaWindowUnavailable as exc:
                    expected = (
                        "No registered window for persona '"
                        + pending["pending_window_id"] + "'"
                    )
                    if not str(exc).endswith(expected):
                        raise ValueError("Doppler pending closure remains uncertain") from exc
                    evidence = "native_registry_absent"
                else:
                    raise ValueError("Doppler pending close has not been confirmed")
            else:
                if _retired_path(req.session_ref).exists():
                    raise ValueError("Doppler pending retirement claim missing")
                claim = {
                    "version": 1, "session_ref": req.session_ref,
                    "job_id": job_id, "persona_id": pending["persona_id"],
                    "pending_window_id": pending["pending_window_id"],
                    "native_session_id": pending["native_session_id"],
                    "review_ref": pending["review_ref"],
                    "review_marker": pending["review_marker"],
                    "envelope_id": req.envelope_id,
                    "envelope_signature": envelope.attestation_signature,
                    "state": "close_may_have_dispatched",
                    "claimed_at": time.time(),
                }
                _write_once(_abandon_claim_path(req.session_ref), claim, max_bytes=8192)
                await close_pending_persona_window(
                    pending["pending_window_id"], pending["native_session_id"],
                )
                evidence = "native_ack"
            _write_once(_retired_path(req.session_ref), {
                **claim, "state": "retired", "evidence": evidence,
                "retired_at": time.time(),
            }, max_bytes=8192)
        except (H1ActiveAdmissionError, AuthorizationDenied, OSError, ValueError,
                TypeError, KeyError, DriverUnavailable,
                PersonaWindowUnavailable) as exc:
            raise HTTPException(
                status_code=409, detail="h1_doppler_owned_session_abandon_unavailable",
            ) from exc
    return {
        "session_ref": req.session_ref, "state": "retired",
        "native_window_closed": True, "target_mutation_sent": False,
    }


def _shape_path(shape_ref: str) -> Path:
    if _SHAPE_REF.fullmatch(shape_ref) is None:
        raise ValueError("Doppler login shape reference invalid")
    return _private_root() / f"shape-{shape_ref.split(':', 1)[1]}.json"


def _email_stage_claim_path(session_ref: str) -> Path:
    return _pending_path(session_ref).with_name(
        "email-stage-claim-" + session_ref.split(":", 1)[1] + ".json"
    )


def _email_stage_observation_path(session_ref: str) -> Path:
    return _pending_path(session_ref).with_name(
        "email-stage-observation-" + session_ref.split(":", 1)[1] + ".json"
    )


def _password_stage_claim_path(session_ref: str) -> Path:
    return _pending_path(session_ref).with_name(
        "password-stage-claim-" + session_ref.split(":", 1)[1] + ".json"
    )


def _password_stage_observation_path(session_ref: str) -> Path:
    return _pending_path(session_ref).with_name(
        "password-stage-observation-" + session_ref.split(":", 1)[1] + ".json"
    )


def _post_password_state_path(state_ref: str) -> Path:
    if re.fullmatch(r"h1_doppler_post_password_state:[0-9a-f]{64}", state_ref) is None:
        raise ValueError("Doppler post-password state reference invalid")
    return _private_root() / f"post-password-state-{state_ref.split(':', 1)[1]}.json"


def _mfa_stage_claim_path(session_ref: str) -> Path:
    return _pending_path(session_ref).with_name(
        "mfa-email-stage-claim-" + session_ref.split(":", 1)[1] + ".json"
    )


def _mfa_stage_observation_path(session_ref: str) -> Path:
    return _pending_path(session_ref).with_name(
        "mfa-email-stage-observation-" + session_ref.split(":", 1)[1] + ".json"
    )


def _css(value: str) -> dict[str, str]:
    return {"by": "css", "value": value}


def _benign_challenge_textarea(control: dict[str, Any]) -> bool:
    return (
        control.get("tag") == "textarea"
        and control.get("input_type") == ""
        and control.get("role") == ""
        and control.get("visible") is False
        and control.get("disabled") is False
        and control.get("form_method") == "none"
        and control.get("destination") == "none"
        and control.get("destination_ref") is None
        and control.get("sensitive_form") is False
        and control.get("content_editable") is False
        and control.get("scripted_handler") is False
        and control.get("submitter") is False
        and control.get("download") is False
        and control.get("locator_truncated") is False
        and [segment.get("tag") for segment in control.get("locator", [])]
        == ["html", "body", "div", "div", "textarea"]
    )


def _email_form_controls(
    controls: tuple[dict[str, Any], ...], *, filled: bool,
) -> tuple[int, int, int]:
    # The reviewed page has six semantic controls. With reCAPTCHA ready, it
    # has one additional hidden challenge textarea outside the login form.
    # A single email/password/submitter triad makes the stable CSS selectors
    # unique on this exact saved and live page despite its truncated locator.
    if len(controls) not in {6, 7}:
        raise ValueError("Doppler login control catalog changed")
    if len(controls) == 7:
        challenge = [c for c in controls if c.get("tag") == "textarea"]
        if len(challenge) != 1 or not _benign_challenge_textarea(challenge[0]):
            raise ValueError("Doppler login challenge control changed")
    emails = [i for i, c in enumerate(controls) if c.get("input_type") == "email"]
    passwords = [i for i, c in enumerate(controls) if c.get("input_type") == "password"]
    submitters = [i for i, c in enumerate(controls) if c.get("submitter") is True]
    if len(emails) != 1 or len(passwords) != 1 or len(submitters) != 1:
        raise ValueError("Doppler login form selectors are not unique")
    email, password, button = (controls[emails[0]], controls[passwords[0]],
                               controls[submitters[0]])
    destination_ref = email.get("destination_ref")
    if (
        email.get("tag") != "input" or email.get("visible") is not True
        or email.get("disabled") is not False
        or email.get("sensitive_form") is not True
        or email.get("form_method") != "post"
        or email.get("destination") != "same_origin"
        or email.get("submitter") is not False
        or not isinstance(destination_ref, str)
        or not destination_ref.startswith("interaction_destination:")
        or password.get("tag") != "input"
        or password.get("visible") is not False
        or password.get("disabled") is not True
        or password.get("sensitive_form") is not True
        or password.get("form_method") != "post"
        or password.get("destination") != "same_origin"
        or password.get("destination_ref") != destination_ref
        or button.get("tag") != "button"
        or button.get("visible") is not True
        or button.get("disabled") is not (not filled)
        or button.get("sensitive_form") is not True
        or button.get("form_method") != "post"
        or button.get("destination") != "same_origin"
        or button.get("destination_ref") != destination_ref
        or any(
            i not in {emails[0], passwords[0], submitters[0]}
            and control.get("destination_ref") == destination_ref
            for i, control in enumerate(controls)
        )
    ):
        raise ValueError("Doppler login email-first form changed")
    return emails[0], passwords[0], submitters[0]


async def _native_login_form(driver: GhostNativeDriver) -> dict[str, str]:
    await driver.wait_for(_css(_LOGIN_EMAIL), 5.0)
    descriptor = {
        "method": (await driver.extract(_css(_LOGIN_FORM), "attr:method")).strip(),
        "action": (await driver.extract(_css(_LOGIN_FORM), "attr:action")).strip(),
        "email_name": (await driver.extract(_css(_LOGIN_EMAIL), "attr:name")).strip(),
        "email_type": (await driver.extract(_css(_LOGIN_EMAIL), "attr:type")).strip(),
        "button_text": (await driver.extract(_css(_LOGIN_BUTTON), "text")).strip(),
        "button_type": (await driver.extract(_css(_LOGIN_BUTTON), "attr:type")).strip(),
    }
    if any(
        len(value) > 256
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
        for value in descriptor.values()
    ):
        raise ValueError("Doppler login form descriptor invalid")
    return descriptor


def _login_form_eligible(descriptor: dict[str, str]) -> bool:
    return (
        descriptor["method"].lower() == "post"
        and descriptor["action"] in {"", "/login", _LOGIN_URL}
        and descriptor["email_name"] == "email"
        and descriptor["email_type"].lower() == "email"
        and descriptor["button_text"] in {"Log in", "Log in →"}
        and descriptor["button_type"].lower() in {"", "submit"}
    )


def _login_form_ref(
    session_ref: str, review_ref: str, shape_ref: str,
    descriptor: dict[str, str],
) -> str:
    return stable_hash("h1_doppler_login_form", {
        "version": 1, "session_ref": session_ref,
        "review_ref": review_ref, "shape_ref": shape_ref,
        "form_selector": _LOGIN_FORM, "email_selector": _LOGIN_EMAIL,
        "button_selector": _LOGIN_BUTTON, "descriptor": descriptor,
    })


def _password_form_controls(controls: tuple[dict[str, Any], ...]) -> None:
    if len(controls) != 8 or not _benign_challenge_textarea(controls[7]):
        raise ValueError("Doppler password-stage controls changed")
    email, password, button = controls[2:5]
    destination_ref = email.get("destination_ref")
    if (
        not isinstance(destination_ref, str)
        or not destination_ref.startswith("interaction_destination:")
        or any(
            control.get("tag") != "button"
            or control.get("visible") is not True
            or control.get("disabled") is not False
            or control.get("form_method") != "none"
            or control.get("destination") != "none"
            or control.get("submitter") is not False
            for control in controls[:2]
        )
        or any(
            control.get("tag") != "a"
            or control.get("role") != "link"
            or control.get("visible") is not True
            or control.get("form_method") != "none"
            or control.get("destination") != "same_origin"
            or control.get("submitter") is not False
            for control in controls[5:7]
        )
        or email.get("tag") != "input"
        or email.get("input_type") != "email"
        or email.get("visible") is not True
        or email.get("disabled") is not False
        or email.get("form_method") != "post"
        or email.get("destination") != "same_origin"
        or email.get("sensitive_form") is not True
        or email.get("submitter") is not False
        or password.get("tag") != "input"
        or password.get("input_type") != "password"
        or password.get("visible") is not True
        or password.get("disabled") is not False
        or password.get("form_method") != "post"
        or password.get("destination") != "same_origin"
        or password.get("destination_ref") != destination_ref
        or password.get("sensitive_form") is not True
        or password.get("submitter") is not False
        or button.get("tag") != "button"
        or button.get("visible") is not True
        or button.get("disabled") is not False
        or button.get("form_method") != "post"
        or button.get("destination") != "same_origin"
        or button.get("destination_ref") != destination_ref
        or button.get("sensitive_form") is not True
        or button.get("submitter") is not True
        or [c.get("input_type") for c in controls].count("email") != 1
        or [c.get("input_type") for c in controls].count("password") != 1
        or sum(c.get("submitter") is True for c in controls) != 1
    ):
        raise ValueError("Doppler password-stage form changed")


async def _native_password_form(driver: GhostNativeDriver) -> dict[str, str]:
    await driver.wait_for(_css(_LOGIN_PASSWORD), 5.0)
    descriptor = {
        **await _native_login_form(driver),
        "password_name": (
            await driver.extract(_css(_LOGIN_PASSWORD), "attr:name")
        ).strip(),
        "password_type": (
            await driver.extract(_css(_LOGIN_PASSWORD), "attr:type")
        ).strip(),
    }
    if any(
        len(value) > 256
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
        for value in descriptor.values()
    ):
        raise ValueError("Doppler password form descriptor invalid")
    return descriptor


def _password_form_eligible(descriptor: dict[str, str]) -> bool:
    return (
        _login_form_eligible(descriptor)
        and descriptor["password_name"] == "password"
        and descriptor["password_type"].lower() == "password"
    )


def _password_form_ref(
    session_ref: str, review_ref: str, shape_ref: str,
    email_stage_ref: str, descriptor: dict[str, str],
) -> str:
    return stable_hash("h1_doppler_password_form", {
        "version": 1, "session_ref": session_ref,
        "review_ref": review_ref, "shape_ref": shape_ref,
        "email_stage_ref": email_stage_ref,
        "form_selector": _LOGIN_FORM,
        "email_selector": _LOGIN_EMAIL,
        "password_selector": _LOGIN_PASSWORD,
        "button_selector": _LOGIN_BUTTON,
        "descriptor": descriptor,
    })


def _mfa_email_controls(
    controls: tuple[dict[str, Any], ...], *, filled: bool,
) -> None:
    if len(controls) != 3 or not _benign_challenge_textarea(controls[2]):
        raise ValueError("Doppler MFA control catalog changed")
    code, button = controls[:2]
    destination_ref = code.get("destination_ref")
    if (
        not isinstance(destination_ref, str)
        or not destination_ref.startswith("interaction_destination:")
        or code.get("tag") != "input"
        or code.get("input_type") != "text"
        or code.get("visible") is not True
        or code.get("disabled") is not False
        or code.get("form_method") != "post"
        or code.get("destination") != "same_origin"
        or code.get("submitter") is not False
        or code.get("locator_truncated") is not False
        or button.get("tag") != "button"
        or button.get("visible") is not True
        or button.get("disabled") is not (not filled)
        or button.get("form_method") != "post"
        or button.get("destination") != "same_origin"
        or button.get("destination_ref") != destination_ref
        or button.get("submitter") is not True
        or button.get("locator_truncated") is not False
    ):
        raise ValueError("Doppler MFA email form changed")


async def _native_mfa_email_form(driver: GhostNativeDriver) -> dict[str, str]:
    await driver.wait_for(_css(_MFA_CODE), 5.0)
    descriptor = {
        "method": (await driver.extract(_css(_MFA_FORM), "attr:method")).strip(),
        "action": (await driver.extract(_css(_MFA_FORM), "attr:action")).strip(),
        "code_name": (await driver.extract(_css(_MFA_CODE), "attr:name")).strip(),
        "code_type": (await driver.extract(_css(_MFA_CODE), "attr:type")).strip(),
        "button_text": (await driver.extract(_css(_MFA_BUTTON), "text")).strip(),
        "button_type": (await driver.extract(_css(_MFA_BUTTON), "attr:type")).strip(),
    }
    if any(
        len(value) > 256
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
        for value in descriptor.values()
    ):
        raise ValueError("Doppler MFA form descriptor invalid")
    return descriptor


def _mfa_email_form_eligible(descriptor: dict[str, str]) -> bool:
    return (
        descriptor["method"].lower() == "post"
        and descriptor["action"] in {"", "/login/mfa/email", _MFA_URL}
        and descriptor["code_name"] == "code"
        and descriptor["code_type"].lower() in {"", "text"}
        and descriptor["button_text"] == "Submit Code"
        and descriptor["button_type"].lower() in {"", "submit"}
    )


def _mfa_email_form_ref(
    session_ref: str, review_ref: str, state_ref: str,
    password_stage_ref: str, descriptor: dict[str, str],
) -> str:
    return stable_hash("h1_doppler_mfa_email_form", {
        "version": 1, "session_ref": session_ref,
        "review_ref": review_ref, "state_ref": state_ref,
        "password_stage_ref": password_stage_ref,
        "form_selector": _MFA_FORM, "code_selector": _MFA_CODE,
        "button_selector": _MFA_BUTTON, "descriptor": descriptor,
    })


def _saved_mfa_state(
    session_ref: str, state_ref: str, password_stage_ref: str,
    pending: dict[str, Any], context: _Context,
) -> dict[str, Any]:
    state_path = _post_password_state_path(state_ref)
    state = _read_private(state_path)
    if (
        set(state) != {
            "version", "job_id", "session_ref", "password_stage_ref",
            "native_session_id", "review_ref", "url_path", "url_sha256",
            "controls", "screenshot_sha256", "identity_verified",
        }
        or state["version"] != 1
        or state["job_id"] != pending["job_id"]
        or state["session_ref"] != session_ref
        or state["password_stage_ref"] != password_stage_ref
        or state["native_session_id"] != pending["native_session_id"]
        or state["review_ref"] != context.review_ref
        or state["url_path"] != "/login/mfa/email"
        or state["url_sha256"] != hashlib.sha256(_MFA_URL.encode()).hexdigest()
        or state["identity_verified"] is not False
        or not isinstance(state["controls"], list)
        or stable_hash("h1_doppler_post_password_state", state) != state_ref
    ):
        raise ValueError("Doppler saved MFA page changed")
    _mfa_email_controls(tuple(state["controls"]), filled=False)
    _private_shape_png_matches(state_path.with_suffix(".png"), state["screenshot_sha256"])
    return state


def _private_shape_png_matches(path: Path, expected_sha256: str) -> None:
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
        or path.is_symlink()
        or not 8 < info.st_size <= 4 * 1024 * 1024
    ):
        raise ValueError("Doppler saved login screenshot changed")
    png = path.read_bytes()
    if (
        png[:8] != _PNG_SIGNATURE
        or hashlib.sha256(png).hexdigest() != expected_sha256
    ):
        raise ValueError("Doppler saved login screenshot changed")


def _saved_shape(session_ref: str, shape_ref: str) -> dict[str, Any]:
    metadata = _read_private(_shape_path(shape_ref))
    screenshot_path = _shape_path(shape_ref).with_suffix(".png")
    if (
        set(metadata) != {
            "version", "shape_ref", "session_ref", "review_ref",
            "native_session_id", "pending_window_id", "url_path",
            "controls", "screenshot_sha256",
        }
        or metadata["version"] != 1
        or metadata["session_ref"] != session_ref
        or metadata["shape_ref"] != shape_ref
        or not isinstance(metadata["controls"], list)
    ):
        raise ValueError("Doppler saved login shape changed")
    _private_shape_png_matches(screenshot_path, metadata["screenshot_sha256"])
    if (
        stable_hash("h1_doppler_login_shape", {
            key: metadata[key] for key in (
                "session_ref", "review_ref", "native_session_id",
                "pending_window_id", "url_path", "controls", "screenshot_sha256",
            )
        }) != shape_ref
    ):
        raise ValueError("Doppler saved login screenshot changed")
    return metadata


def _email_stage_evidence(
    session_ref: str, pending: dict[str, Any], context: _Context,
) -> tuple[str, dict[str, Any]]:
    claim = _read_private(_email_stage_claim_path(session_ref), max_bytes=8192)
    observed_path = _email_stage_observation_path(session_ref)
    observed = _read_private(observed_path)
    if (
        set(claim) != {
            "version", "job_id", "session_ref", "shape_ref", "form_ref",
            "native_session_id", "envelope_id", "envelope_signature",
            "state", "created_at",
        }
        or claim["version"] != 1
        or claim["job_id"] != pending["job_id"]
        or claim["session_ref"] != session_ref
        or claim["native_session_id"] != pending["native_session_id"]
        or claim["state"] != "email_fill_or_submit_may_have_dispatched"
        or not isinstance(claim["created_at"], (int, float))
        or isinstance(claim["created_at"], bool)
        or not pending["started_at"] <= claim["created_at"] <= time.time() + 60
        or not isinstance(claim["form_ref"], str)
        or re.fullmatch(r"h1_doppler_login_form:[0-9a-f]{64}", claim["form_ref"])
        is None
    ):
        raise ValueError("Doppler email-stage claim changed")
    original = _envelope(
        claim["envelope_id"], context,
        _EMAIL_STAGE_PREFIX + claim["form_ref"],
        session_ref, claim["shape_ref"], claim["form_ref"],
    )
    initial_shape = _saved_shape(session_ref, claim["shape_ref"])
    _email_form_controls(tuple(initial_shape["controls"]), filled=False)
    if (
        original.attestation_signature != claim["envelope_signature"]
        or initial_shape["review_ref"] != context.review_ref
        or initial_shape["native_session_id"] != pending["native_session_id"]
        or initial_shape["pending_window_id"] != pending["pending_window_id"]
    ):
        raise ValueError("Doppler email-stage authority changed")
    if (
        set(observed) != {
            "version", "job_id", "session_ref", "shape_ref", "form_ref",
            "native_session_id", "review_ref", "envelope_id",
            "envelope_signature", "url_path", "url_sha256", "controls",
            "screenshot_sha256", "transition_observed", "identity_verified",
            "observed_at",
        }
        or observed["version"] != 1
        or any(observed[key] != claim[key] for key in (
            "job_id", "session_ref", "shape_ref", "form_ref",
            "native_session_id", "envelope_id", "envelope_signature",
        ))
        or observed["review_ref"] != context.review_ref
        or observed["url_path"] != "/login"
        or observed["url_sha256"] != hashlib.sha256(_LOGIN_URL.encode()).hexdigest()
        or observed["transition_observed"] is not True
        or observed["identity_verified"] is not False
        or not isinstance(observed["controls"], list)
        or len(observed["controls"]) != 7
        or not isinstance(observed["observed_at"], (int, float))
        or isinstance(observed["observed_at"], bool)
        or not claim["created_at"] <= observed["observed_at"] <= time.time() + 60
    ):
        raise ValueError("Doppler email-stage observation changed")
    _email_form_controls(tuple(observed["controls"]), filled=False)
    _private_shape_png_matches(
        observed_path.with_suffix(".png"), observed["screenshot_sha256"],
    )
    return stable_hash("h1_doppler_email_stage_evidence", {
        "claim": claim, "observation": observed,
    }), observed


def _password_stage_evidence(
    session_ref: str, pending: dict[str, Any], context: _Context,
) -> tuple[str, Any]:
    email_stage_ref, email_observed = _email_stage_evidence(
        session_ref, pending, context,
    )
    claim = _read_private(_password_stage_claim_path(session_ref), max_bytes=8192)
    observed_path = _password_stage_observation_path(session_ref)
    observed = _read_private(observed_path)
    if (
        set(claim) != {
            "version", "job_id", "session_ref", "shape_ref", "email_stage_ref",
            "form_ref", "native_session_id", "envelope_id",
            "envelope_signature", "state", "created_at",
        }
        or claim["version"] != 1
        or claim["job_id"] != pending["job_id"]
        or claim["session_ref"] != session_ref
        or claim["native_session_id"] != pending["native_session_id"]
        or claim["email_stage_ref"] != email_stage_ref
        or claim["state"] != "password_fill_or_submit_may_have_dispatched"
        or not isinstance(claim["created_at"], (int, float))
        or isinstance(claim["created_at"], bool)
        or not email_observed["observed_at"] <= claim["created_at"] <= time.time() + 60
        or not isinstance(claim["form_ref"], str)
        or re.fullmatch(r"h1_doppler_password_form:[0-9a-f]{64}", claim["form_ref"])
        is None
    ):
        raise ValueError("Doppler password-stage claim changed")
    envelope = _envelope(
        claim["envelope_id"], context,
        _PASSWORD_STAGE_PREFIX + claim["form_ref"],
        session_ref, claim["shape_ref"], email_stage_ref, claim["form_ref"],
    )
    shape = _saved_shape(session_ref, claim["shape_ref"])
    _password_form_controls(tuple(shape["controls"]))
    if (
        envelope.attestation_signature != claim["envelope_signature"]
        or shape["review_ref"] != context.review_ref
        or shape["native_session_id"] != pending["native_session_id"]
        or shape["pending_window_id"] != pending["pending_window_id"]
        or shape["url_path"] != "/login"
    ):
        raise ValueError("Doppler password-stage authority changed")
    if (
        set(observed) != {
            "version", "job_id", "session_ref", "shape_ref", "email_stage_ref",
            "form_ref", "native_session_id", "review_ref", "envelope_id",
            "envelope_signature", "url_path", "url_sha256", "controls",
            "screenshot_sha256", "transition_observed", "identity_verified",
            "observed_at",
        }
        or observed["version"] != 1
        or any(observed[key] != claim[key] for key in (
            "job_id", "session_ref", "shape_ref", "email_stage_ref", "form_ref",
            "native_session_id", "envelope_id", "envelope_signature",
        ))
        or observed["review_ref"] != context.review_ref
        or not isinstance(observed["url_path"], str)
        or not observed["url_path"].startswith("/")
        or not isinstance(observed["url_sha256"], str)
        or re.fullmatch(r"[0-9a-f]{64}", observed["url_sha256"]) is None
        or not isinstance(observed["controls"], list)
        or len(observed["controls"]) > 256
        or type(observed["transition_observed"]) is not bool
        or observed["identity_verified"] is not False
        or not isinstance(observed["observed_at"], (int, float))
        or isinstance(observed["observed_at"], bool)
        or not claim["created_at"] <= observed["observed_at"] <= time.time() + 60
    ):
        raise ValueError("Doppler password-stage observation changed")
    _private_shape_png_matches(
        observed_path.with_suffix(".png"), observed["screenshot_sha256"],
    )
    return stable_hash("h1_doppler_password_stage_evidence", {
        "claim": claim, "observation": observed,
    }), envelope


def _mfa_stage_evidence(
    session_ref: str, pending: dict[str, Any], context: _Context,
) -> tuple[str, Any]:
    password_stage_ref, _ = _password_stage_evidence(
        session_ref, pending, context,
    )
    claim = _read_private(_mfa_stage_claim_path(session_ref), max_bytes=8192)
    observed = _read_private(_mfa_stage_observation_path(session_ref), max_bytes=8192)
    if (
        set(claim) != {
            "version", "job_id", "session_ref", "state_ref",
            "password_stage_ref", "form_ref", "native_session_id",
            "review_ref", "envelope_id", "envelope_signature",
            "source_message_id", "source_received_at_utc", "recipient_sha256",
            "state", "created_at",
        }
        or claim["version"] != 1
        or claim["job_id"] != pending["job_id"]
        or claim["session_ref"] != session_ref
        or claim["password_stage_ref"] != password_stage_ref
        or claim["native_session_id"] != pending["native_session_id"]
        or claim["review_ref"] != context.review_ref
        or claim["state"] != "mfa_code_fill_or_submit_may_have_dispatched"
        or not isinstance(claim["form_ref"], str)
        or re.fullmatch(r"h1_doppler_mfa_email_form:[0-9a-f]{64}", claim["form_ref"])
        is None
        or not isinstance(claim["source_message_id"], str)
        or re.fullmatch(r"[0-9a-f]{16,32}", claim["source_message_id"]) is None
        or not isinstance(claim["created_at"], (int, float))
        or isinstance(claim["created_at"], bool)
        or not isinstance(claim["source_received_at_utc"], (int, float))
        or isinstance(claim["source_received_at_utc"], bool)
        or not claim["source_received_at_utc"] <= claim["created_at"] < (
            claim["source_received_at_utc"] + 3600
        )
        or claim["created_at"] > time.time() + 60
        or claim["recipient_sha256"] != hashlib.sha256(
            context.persona.email.strip().lower().encode(),
        ).hexdigest()
    ):
        raise ValueError("Doppler MFA one-use claim changed")
    _saved_mfa_state(
        session_ref, claim["state_ref"], password_stage_ref, pending, context,
    )
    envelope = _envelope(
        claim["envelope_id"], context,
        _MFA_STAGE_PREFIX + claim["form_ref"],
        session_ref, claim["state_ref"], password_stage_ref, claim["form_ref"],
    )
    if envelope.attestation_signature != claim["envelope_signature"]:
        raise ValueError("Doppler MFA signed authority changed")
    if (
        set(observed) != {
            "version", "job_id", "session_ref", "state_ref", "form_ref",
            "native_session_id", "review_ref", "envelope_id",
            "envelope_signature", "source_message_id", "url_path",
            "url_sha256", "transition_observed", "identity_verified",
            "observed_at",
        }
        or observed["version"] != 1
        or any(observed[key] != claim[key] for key in (
            "job_id", "session_ref", "state_ref", "form_ref",
            "native_session_id", "review_ref", "envelope_id",
            "envelope_signature", "source_message_id",
        ))
        or not isinstance(observed["url_path"], str)
        or not observed["url_path"].startswith("/")
        or not isinstance(observed["url_sha256"], str)
        or re.fullmatch(r"[0-9a-f]{64}", observed["url_sha256"]) is None
        or type(observed["transition_observed"]) is not bool
        or observed["identity_verified"] is not False
        or not isinstance(observed["observed_at"], (int, float))
        or isinstance(observed["observed_at"], bool)
        or not claim["created_at"] <= observed["observed_at"] <= time.time() + 60
    ):
        raise ValueError("Doppler MFA one-use observation changed")
    return stable_hash("h1_doppler_mfa_email_stage_evidence", {
        "claim": claim, "observation": observed,
    }), envelope


@router.post("/signup/{job_id}/doppler-owned-session-recovery/shape")
async def shape_doppler_owned_session_login(
    job_id: str, req: RecoverySessionRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Save the visible login page privately; do not fill or submit it."""

    try:
        pending, context = await _bound_pending(req.session_ref)
        if pending["job_id"] != job_id or _proof_path(req.session_ref).exists():
            raise ValueError("Doppler login shape session changed")
        driver = await GhostNativeDriver.from_pending_window(
            pending["native_session_id"], pending["pending_window_id"],
        )
        current_url = await driver.current_url()
        parsed = urlsplit(current_url)
        if (
            canonical_origin(current_url) is None
            or canonical_origin(current_url).as_url() != _ORIGIN
            or parsed.path != "/login"
        ):
            raise ValueError("Doppler login shape URL changed")
        controls = list(await _persona_interaction_controls(pending["pending_window_id"]))
        png = await driver.screenshot()
        if not controls or len(controls) > 256 or png[:8] != _PNG_SIGNATURE:
            raise ValueError("Doppler login shape unavailable")
        screenshot_sha256 = hashlib.sha256(png).hexdigest()
        shape_fields = {
            "session_ref": req.session_ref,
            "review_ref": context.review_ref,
            "native_session_id": pending["native_session_id"],
            "pending_window_id": pending["pending_window_id"],
            "url_path": parsed.path,
            "controls": controls,
            "screenshot_sha256": screenshot_sha256,
        }
        shape_ref = stable_hash("h1_doppler_login_shape", shape_fields)
        screenshot_path = _shape_path(shape_ref).with_suffix(".png")
        try:
            _write_once(screenshot_path, png, max_bytes=4 * 1024 * 1024)
        except FileExistsError:
            try:
                _private_shape_png_matches(screenshot_path, screenshot_sha256)
            except (OSError, ValueError) as exc:
                raise HTTPException(
                    status_code=409,
                    detail="h1_doppler_owned_session_shape_restart_required",
                ) from exc
        metadata = {"version": 1, "shape_ref": shape_ref, **shape_fields}
        try:
            _write_once(_shape_path(shape_ref), metadata)
        except FileExistsError:
            try:
                if _saved_shape(req.session_ref, shape_ref) != metadata:
                    raise ValueError("Doppler saved login shape changed")
            except (OSError, ValueError, KeyError, TypeError) as exc:
                raise HTTPException(
                    status_code=409,
                    detail="h1_doppler_owned_session_shape_restart_required",
                ) from exc
    except (H1ActiveAdmissionError, OSError, ValueError, TypeError, KeyError,
            DriverUnavailable, PersonaWindowUnavailable) as exc:
        raise HTTPException(
            status_code=409, detail="h1_doppler_owned_session_shape_unavailable",
        ) from exc
    return {
        "session_ref": req.session_ref, "shape_ref": shape_ref,
        "login_url_path": "/login",
        "private_screenshot_path": str(_shape_path(shape_ref).with_suffix(".png")),
        "screenshot_sha256": screenshot_sha256,
        "visible_control_count": sum(control.get("visible") is True for control in controls),
        "credential_fill_or_submit_sent": False,
    }


@router.post("/signup/{job_id}/doppler-owned-session-recovery/login-form-review")
async def review_doppler_owned_login_form(
    job_id: str, req: RecoveryLoginFormReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Review the exact saved and live email-first form without entering data."""

    async with _LOCK:
        try:
            pending, context = await _bound_pending(req.session_ref)
            shape = _saved_shape(req.session_ref, req.shape_ref)
            saved_controls = tuple(shape["controls"])
            _email_form_controls(saved_controls, filled=False)
            if (
                pending["job_id"] != job_id
                or shape["review_ref"] != context.review_ref
                or shape["native_session_id"] != pending["native_session_id"]
                or shape["pending_window_id"] != pending["pending_window_id"]
                or _proof_path(req.session_ref).exists()
                or _email_stage_claim_path(req.session_ref).exists()
            ):
                raise ValueError("Doppler login form review binding changed")
            driver = await GhostNativeDriver.from_pending_window(
                pending["native_session_id"], pending["pending_window_id"],
            )
            if await driver.current_url() != _LOGIN_URL:
                raise ValueError("Doppler login form URL changed")
            live_controls = await _persona_interaction_controls(
                pending["pending_window_id"],
            )
            if live_controls != saved_controls:
                raise ValueError("Doppler login form controls changed")
            descriptor = await _native_login_form(driver)
            if await driver.current_url() != _LOGIN_URL:
                raise ValueError("Doppler login form URL changed")
            form_ref = _login_form_ref(
                req.session_ref, context.review_ref, req.shape_ref, descriptor,
            )
        except (H1ActiveAdmissionError, OSError, ValueError, TypeError, KeyError,
                RuntimeError, TimeoutError, DriverUnavailable,
                PersonaWindowUnavailable) as exc:
            raise HTTPException(
                status_code=409,
                detail="h1_doppler_owned_login_form_review_unavailable",
            ) from exc
    return {
        "session_ref": req.session_ref,
        "shape_ref": req.shape_ref,
        "form_ref": form_ref,
        "action_workflow": _EMAIL_STAGE_PREFIX + form_ref,
        "form_selector": _LOGIN_FORM,
        "email_selector": _LOGIN_EMAIL,
        "button_selector": _LOGIN_BUTTON,
        "method": descriptor["method"].lower(),
        "action_attribute": descriptor["action"],
        "email_name": descriptor["email_name"],
        "email_type": descriptor["email_type"].lower(),
        "button_text": descriptor["button_text"],
        "button_type": descriptor["button_type"].lower(),
        "form_eligible": _login_form_eligible(descriptor),
        "credential_entry_authorized": False,
        "target_mutation_sent": False,
    }


@router.post("/signup/{job_id}/doppler-owned-session-recovery/email-stage-once")
async def advance_doppler_owned_login_email_once(
    job_id: str, req: RecoveryEmailStageRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Submit only the vault owner's email on the reviewed first login stage."""

    async with _LOCK:
        try:
            pending, context = await _bound_pending(req.session_ref)
            shape = _saved_shape(req.session_ref, req.shape_ref)
            saved_controls = tuple(shape["controls"])
            _, _, button_index = _email_form_controls(saved_controls, filled=False)
            if (
                pending["job_id"] != job_id
                or shape["review_ref"] != context.review_ref
                or shape["native_session_id"] != pending["native_session_id"]
                or shape["pending_window_id"] != pending["pending_window_id"]
                or _proof_path(req.session_ref).exists()
            ):
                raise ValueError("Doppler email stage binding changed")
            driver = await GhostNativeDriver.from_pending_window(
                pending["native_session_id"], pending["pending_window_id"],
            )
            if await driver.current_url() != _LOGIN_URL:
                raise ValueError("Doppler email stage URL changed")
            if await _persona_interaction_controls(
                pending["pending_window_id"],
            ) != saved_controls:
                raise ValueError("Doppler email stage controls changed")
            descriptor = await _native_login_form(driver)
            form_ref = _login_form_ref(
                req.session_ref, context.review_ref, req.shape_ref, descriptor,
            )
            if not _login_form_eligible(descriptor) or form_ref != req.form_ref:
                raise ValueError("Doppler email stage form changed")
            envelope = _envelope(
                req.envelope_id, context, _EMAIL_STAGE_PREFIX + form_ref,
                req.session_ref, req.shape_ref, form_ref,
            )
            if not context.login.admit(envelope).allows(_LOGIN_URL):
                raise ValueError("Doppler email stage outside current H1 scope")
            if await driver.current_url() != _LOGIN_URL:
                raise ValueError("Doppler email stage URL changed")
            _write_once(_email_stage_claim_path(req.session_ref), {
                "version": 1, "job_id": job_id,
                "session_ref": req.session_ref,
                "shape_ref": req.shape_ref, "form_ref": form_ref,
                "native_session_id": pending["native_session_id"],
                "envelope_id": req.envelope_id,
                "envelope_signature": envelope.attestation_signature,
                "state": "email_fill_or_submit_may_have_dispatched",
                "created_at": time.time(),
            }, max_bytes=8192)
        except (H1ActiveAdmissionError, AuthorizationDenied, OSError, ValueError,
                TypeError, KeyError, RuntimeError, TimeoutError,
                DriverUnavailable, PersonaWindowUnavailable) as exc:
            raise HTTPException(
                status_code=409, detail="h1_doppler_email_stage_unavailable",
            ) from exc

        try:
            await _PACERS.setdefault(
                "doppler", H1RequestPacer(minimum_interval_seconds=1.0),
            ).before_request()
            await driver.fill(_css(_LOGIN_EMAIL), context.persona.email)
            readback = await driver.extract(_css(_LOGIN_EMAIL), "value")
            if not hmac.compare_digest(readback, context.persona.email):
                raise ValueError("Doppler email field readback changed")
            await driver.wait_for(_css(_LOGIN_BUTTON + ":not(:disabled)"), 5.0)
            filled_controls = await _persona_interaction_controls(
                pending["pending_window_id"],
            )
            _email_form_controls(filled_controls, filled=True)
            expected_controls = list(saved_controls)
            expected_controls[button_index] = {
                **expected_controls[button_index], "disabled": False,
            }
            if filled_controls != tuple(expected_controls):
                raise ValueError("Doppler email stage control state changed")
            if await _native_login_form(driver) != descriptor:
                raise ValueError("Doppler email stage form changed after fill")
            current = await asyncio.to_thread(_context, job_id)
            if (
                current.review_ref != context.review_ref
                or current.username != context.username
                or not current.login.admit(envelope).allows(_LOGIN_URL)
                or await driver.current_url() != _LOGIN_URL
            ):
                raise ValueError("Doppler email stage current H1 admission changed")
            rebound = await persona_session_binding(pending["pending_window_id"])
            if (
                rebound.session_id != pending["native_session_id"]
                or rebound.current_url != _LOGIN_URL
            ):
                raise ValueError("Doppler email stage native window changed")
            if (
                await _persona_interaction_controls(pending["pending_window_id"])
                != filled_controls
                or (await driver.extract(
                    _css(_LOGIN_BUTTON), "text",
                )).strip() != descriptor["button_text"]
            ):
                raise ValueError("Doppler email stage submitter changed")
            await driver.click(_css(_LOGIN_BUTTON + ":not(:disabled)"))
            observed_url = _LOGIN_URL
            observed_controls = filled_controls
            transition_observed = False
            for _ in range(20):
                observed_url = await driver.current_url()
                origin = canonical_origin(observed_url)
                if (
                    origin is None or origin.as_url() != _ORIGIN
                    or not current.login.admit(envelope).allows(observed_url)
                ):
                    raise ValueError("Doppler email stage destination outside scope")
                observed_controls = await _persona_interaction_controls(
                    pending["pending_window_id"],
                )
                if observed_url != _LOGIN_URL or observed_controls != filled_controls:
                    transition_observed = True
                    break
                await asyncio.sleep(0.25)
            rebound = await persona_session_binding(pending["pending_window_id"])
            if (
                rebound.session_id != pending["native_session_id"]
                or rebound.current_url != observed_url
            ):
                raise ValueError("Doppler email stage native window changed")
            png = await driver.screenshot()
            if png[:8] != _PNG_SIGNATURE or not 8 < len(png) <= 4 * 1024 * 1024:
                raise ValueError("Doppler email stage screenshot unavailable")
            screenshot_sha256 = hashlib.sha256(png).hexdigest()
            observed = {
                "version": 1, "job_id": job_id,
                "session_ref": req.session_ref, "shape_ref": req.shape_ref,
                "form_ref": form_ref,
                "native_session_id": pending["native_session_id"],
                "review_ref": context.review_ref,
                "envelope_id": req.envelope_id,
                "envelope_signature": envelope.attestation_signature,
                "url_path": urlsplit(observed_url).path,
                "url_sha256": hashlib.sha256(observed_url.encode()).hexdigest(),
                "controls": list(observed_controls),
                "screenshot_sha256": screenshot_sha256,
                "transition_observed": transition_observed,
                "identity_verified": False,
                "observed_at": time.time(),
            }
            observation_path = _email_stage_observation_path(req.session_ref)
            _write_once(
                observation_path.with_suffix(".png"), png,
                max_bytes=4 * 1024 * 1024,
            )
            _write_once(observation_path, observed)
        except Exception as exc:
            raise HTTPException(
                status_code=409,
                detail="h1_doppler_email_stage_outcome_unavailable",
            ) from exc
    return {
        "session_ref": req.session_ref,
        "form_ref": form_ref,
        "state": "email_stage_dispatched_identity_unverified",
        "transition_observed": transition_observed,
        "next_url_path": (
            observed["url_path"] if observed["url_path"] in {
                "/login", "/login/password", "/login/reauth",
            } else "other_same_origin"
        ),
        "private_screenshot_path": str(observation_path.with_suffix(".png")),
        "screenshot_sha256": screenshot_sha256,
        "password_fill_or_submit_sent": False,
        "account_created": False,
    }


@router.post("/signup/{job_id}/doppler-owned-session-recovery/password-form-review")
async def review_doppler_owned_login_password_form(
    job_id: str, req: RecoveryPasswordFormReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Review the password stage and prior email step without credential entry."""

    async with _LOCK:
        try:
            pending, context = await _bound_pending(req.session_ref)
            email_stage_ref, _ = _email_stage_evidence(
                req.session_ref, pending, context,
            )
            shape = _saved_shape(req.session_ref, req.shape_ref)
            saved_controls = tuple(shape["controls"])
            _password_form_controls(saved_controls)
            if (
                pending["job_id"] != job_id
                or shape["review_ref"] != context.review_ref
                or shape["native_session_id"] != pending["native_session_id"]
                or shape["pending_window_id"] != pending["pending_window_id"]
                or shape["url_path"] != "/login"
                or _password_stage_claim_path(req.session_ref).exists()
                or _proof_path(req.session_ref).exists()
            ):
                raise ValueError("Doppler password-form review binding changed")
            driver = await GhostNativeDriver.from_pending_window(
                pending["native_session_id"], pending["pending_window_id"],
            )
            if await driver.current_url() != _LOGIN_URL:
                raise ValueError("Doppler password-form URL changed")
            if await _persona_interaction_controls(
                pending["pending_window_id"],
            ) != saved_controls:
                raise ValueError("Doppler password-form controls changed")
            if not hmac.compare_digest(
                await driver.extract(_css(_LOGIN_EMAIL), "value"),
                context.persona.email,
            ):
                raise ValueError("Doppler retained email changed")
            descriptor = await _native_password_form(driver)
            if await driver.current_url() != _LOGIN_URL:
                raise ValueError("Doppler password-form URL changed")
            form_ref = _password_form_ref(
                req.session_ref, context.review_ref, req.shape_ref,
                email_stage_ref, descriptor,
            )
        except (H1ActiveAdmissionError, AuthorizationDenied, OSError,
                ValueError, TypeError, KeyError, RuntimeError, TimeoutError,
                DriverUnavailable, PersonaWindowUnavailable) as exc:
            raise HTTPException(
                status_code=409,
                detail="h1_doppler_password_form_review_unavailable",
            ) from exc
    return {
        "session_ref": req.session_ref,
        "shape_ref": req.shape_ref,
        "email_stage_ref": email_stage_ref,
        "form_ref": form_ref,
        "action_workflow": _PASSWORD_STAGE_PREFIX + form_ref,
        "form_selector": _LOGIN_FORM,
        "password_selector": _LOGIN_PASSWORD,
        "button_selector": _LOGIN_BUTTON,
        "method": descriptor["method"].lower(),
        "action_attribute": descriptor["action"],
        "password_name": descriptor["password_name"],
        "password_type": descriptor["password_type"].lower(),
        "button_text": descriptor["button_text"],
        "button_type": descriptor["button_type"].lower(),
        "form_eligible": _password_form_eligible(descriptor),
        "password_read_or_submitted": False,
        "identity_verified": False,
    }


@router.post("/signup/{job_id}/doppler-owned-session-recovery/password-stage-once")
async def advance_doppler_owned_login_password_once(
    job_id: str, req: RecoveryPasswordStageRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Submit the vault password once; leave identity pending for two-GET proof."""

    async with _LOCK:
        try:
            pending, context = await _bound_pending(req.session_ref)
            email_stage_ref, _ = _email_stage_evidence(
                req.session_ref, pending, context,
            )
            shape = _saved_shape(req.session_ref, req.shape_ref)
            saved_controls = tuple(shape["controls"])
            _password_form_controls(saved_controls)
            if (
                pending["job_id"] != job_id
                or email_stage_ref != req.email_stage_ref
                or shape["review_ref"] != context.review_ref
                or shape["native_session_id"] != pending["native_session_id"]
                or shape["pending_window_id"] != pending["pending_window_id"]
                or shape["url_path"] != "/login"
                or _proof_path(req.session_ref).exists()
            ):
                raise ValueError("Doppler password-stage binding changed")
            driver = await GhostNativeDriver.from_pending_window(
                pending["native_session_id"], pending["pending_window_id"],
            )
            if await driver.current_url() != _LOGIN_URL:
                raise ValueError("Doppler password-stage URL changed")
            if await _persona_interaction_controls(
                pending["pending_window_id"],
            ) != saved_controls:
                raise ValueError("Doppler password-stage controls changed")
            if not hmac.compare_digest(
                await driver.extract(_css(_LOGIN_EMAIL), "value"),
                context.persona.email,
            ):
                raise ValueError("Doppler retained email changed")
            descriptor = await _native_password_form(driver)
            form_ref = _password_form_ref(
                req.session_ref, context.review_ref, req.shape_ref,
                email_stage_ref, descriptor,
            )
            if not _password_form_eligible(descriptor) or form_ref != req.form_ref:
                raise ValueError("Doppler password-stage form changed")
            envelope = _envelope(
                req.envelope_id, context, _PASSWORD_STAGE_PREFIX + form_ref,
                req.session_ref, req.shape_ref, email_stage_ref, form_ref,
            )
            if not context.login.admit(envelope).allows(_LOGIN_URL):
                raise ValueError("Doppler password-stage outside current H1 scope")
            password = getattr(context.persona, "password", None)
            if not isinstance(password, str) or not 1 <= len(password) <= 512:
                raise ValueError("Doppler owned vault password unavailable")
            if await driver.current_url() != _LOGIN_URL:
                raise ValueError("Doppler password-stage URL changed")
            _write_once(_password_stage_claim_path(req.session_ref), {
                "version": 1, "job_id": job_id,
                "session_ref": req.session_ref,
                "shape_ref": req.shape_ref,
                "email_stage_ref": email_stage_ref,
                "form_ref": form_ref,
                "native_session_id": pending["native_session_id"],
                "envelope_id": req.envelope_id,
                "envelope_signature": envelope.attestation_signature,
                "state": "password_fill_or_submit_may_have_dispatched",
                "created_at": time.time(),
            }, max_bytes=8192)
        except (H1ActiveAdmissionError, AuthorizationDenied, OSError,
                ValueError, TypeError, KeyError, RuntimeError, TimeoutError,
                DriverUnavailable, PersonaWindowUnavailable) as exc:
            raise HTTPException(
                status_code=409, detail="h1_doppler_password_stage_unavailable",
            ) from exc

        try:
            await _PACERS.setdefault(
                "doppler", H1RequestPacer(minimum_interval_seconds=1.0),
            ).before_request()
            await driver.fill(_css(_LOGIN_PASSWORD), password)
            password = None
            await driver.wait_for(_css(_LOGIN_BUTTON + ":not(:disabled)"), 5.0)
            if await _persona_interaction_controls(
                pending["pending_window_id"],
            ) != saved_controls:
                raise ValueError("Doppler password-stage controls changed after fill")
            if await _native_password_form(driver) != descriptor:
                raise ValueError("Doppler password-stage form changed after fill")
            current = await asyncio.to_thread(_context, job_id)
            if (
                current.review_ref != context.review_ref
                or current.username != context.username
                or not current.login.admit(envelope).allows(_LOGIN_URL)
                or await driver.current_url() != _LOGIN_URL
            ):
                raise ValueError("Doppler password-stage current H1 admission changed")
            rebound = await persona_session_binding(pending["pending_window_id"])
            if (
                rebound.session_id != pending["native_session_id"]
                or rebound.current_url != _LOGIN_URL
                or not hmac.compare_digest(
                    await driver.extract(_css(_LOGIN_EMAIL), "value"),
                    context.persona.email,
                )
                or await _persona_interaction_controls(
                    pending["pending_window_id"],
                ) != saved_controls
                or (await driver.extract(
                    _css(_LOGIN_BUTTON), "text",
                )).strip() != descriptor["button_text"]
            ):
                raise ValueError("Doppler password-stage submitter changed")
            await driver.click(_css(_LOGIN_BUTTON + ":not(:disabled)"))
            observed_url = _LOGIN_URL
            observed_controls = saved_controls
            transition_observed = False
            for _ in range(20):
                observed_url = await driver.current_url()
                origin = canonical_origin(observed_url)
                if (
                    origin is None or origin.as_url() != _ORIGIN
                    or not current.login.admit(envelope).allows(observed_url)
                ):
                    raise ValueError("Doppler password-stage destination outside scope")
                observed_controls = await _persona_interaction_controls(
                    pending["pending_window_id"],
                )
                if observed_url != _LOGIN_URL or observed_controls != saved_controls:
                    transition_observed = True
                    break
                await asyncio.sleep(0.25)
            rebound = await persona_session_binding(pending["pending_window_id"])
            if (
                rebound.session_id != pending["native_session_id"]
                or rebound.current_url != observed_url
            ):
                raise ValueError("Doppler password-stage native window changed")
            png = await driver.screenshot()
            if png[:8] != _PNG_SIGNATURE or not 8 < len(png) <= 4 * 1024 * 1024:
                raise ValueError("Doppler password-stage screenshot unavailable")
            screenshot_sha256 = hashlib.sha256(png).hexdigest()
            observed = {
                "version": 1, "job_id": job_id,
                "session_ref": req.session_ref, "shape_ref": req.shape_ref,
                "email_stage_ref": email_stage_ref, "form_ref": form_ref,
                "native_session_id": pending["native_session_id"],
                "review_ref": context.review_ref,
                "envelope_id": req.envelope_id,
                "envelope_signature": envelope.attestation_signature,
                "url_path": urlsplit(observed_url).path,
                "url_sha256": hashlib.sha256(observed_url.encode()).hexdigest(),
                "controls": list(observed_controls),
                "screenshot_sha256": screenshot_sha256,
                "transition_observed": transition_observed,
                "identity_verified": False,
                "observed_at": time.time(),
            }
            observation_path = _password_stage_observation_path(req.session_ref)
            _write_once(
                observation_path.with_suffix(".png"), png,
                max_bytes=4 * 1024 * 1024,
            )
            _write_once(observation_path, observed)
        except Exception as exc:
            raise HTTPException(
                status_code=409,
                detail="h1_doppler_password_stage_outcome_unavailable",
            ) from exc
    return {
        "session_ref": req.session_ref,
        "form_ref": form_ref,
        "state": "password_stage_dispatched_identity_unverified",
        "transition_observed": transition_observed,
        "next_url_path": (
            observed["url_path"] if observed["url_path"] in {
                "/login", "/login/mfa/email", "/login/mfa/otp",
            } else "other_same_origin"
        ),
        "private_screenshot_path": str(observation_path.with_suffix(".png")),
        "screenshot_sha256": screenshot_sha256,
        "identity_verified": False,
        "account_created": False,
    }


def _post_password_path_category(url: str, context: _Context) -> str:
    if url == context.receipt["verification_identity_url"]:
        return "owned_workspace"
    path = urlsplit(url).path
    if path == "/login":
        return "login"
    if path.startswith("/login/mfa/"):
        return "login_mfa"
    if path.startswith("/login/"):
        return "login_other"
    return "other_same_origin"


_POST_MFA_ERROR_PHRASES = (
    "invalid", "expired", "incorrect", "error", "failed",
    "try again", "not valid", "could not", "couldn't", "unable",
    "wrong code", "verification failed",
)


def _post_mfa_text_diagnostics(form_text: str) -> dict[str, Any]:
    if not isinstance(form_text, str) or len(form_text) > 16384:
        raise ValueError("Doppler post-MFA form text unavailable")
    normalized = " ".join(form_text.split()).casefold()
    length = len(normalized)
    if length == 0:
        length_range = "empty"
    elif length <= 32:
        length_range = "1-32"
    elif length <= 128:
        length_range = "33-128"
    elif length <= 512:
        length_range = "129-512"
    elif length <= 2048:
        length_range = "513-2048"
    else:
        length_range = "2049-16384"
    residual = normalized
    for token in (
        "verification code", "otp code", "submit code", "submitting", "loading",
    ):
        residual = residual.replace(token, "", 1)
    return {
        "text_length_range": length_range,
        "verification_code_label_present": "verification code" in normalized,
        "otp_code_label_present": "otp code" in normalized,
        "submit_code_label_present": "submit code" in normalized,
        "submitting_present": "submitting" in normalized,
        "loading_present": "loading" in normalized,
        "known_error_phrase_present": any(
            phrase in normalized for phrase in _POST_MFA_ERROR_PHRASES
        ),
        "unexpected_residual_text_present": bool(residual.strip()),
    }


def _mfa_path_variant(path_category: str, path: str) -> str | None:
    if path_category != "login_mfa":
        return None
    if path == "/login/mfa/email":
        return "email"
    if path == "/login/mfa/otp":
        return "otp"
    if path == "/login/mfa/setup":
        return "setup"
    return "other_mfa_path"


def _post_mfa_form_status(
    path_category: str, form_text: str, mfa_variant: str | None = None,
) -> str:
    diagnostics = _post_mfa_text_diagnostics(form_text)
    normalized = " ".join(form_text.split()).casefold()
    if path_category == "login_mfa":
        if mfa_variant == "setup":
            return "mfa_setup_page"
        if mfa_variant == "other_mfa_path":
            return "mfa_other_path"
        if mfa_variant not in {"email", "otp"}:
            return "mfa_form_unrecognized"
        if diagnostics["known_error_phrase_present"]:
            return "mfa_error_signal_visible"
        if diagnostics["submitting_present"]:
            return "mfa_submitting"
        if diagnostics["loading_present"]:
            return "mfa_loading"
        expected_label = (
            "otp_code_label_present" if mfa_variant == "otp"
            else "verification_code_label_present"
        )
        if not diagnostics[expected_label]:
            return "mfa_form_unrecognized"
        if not diagnostics["submit_code_label_present"]:
            return "mfa_form_partial"
        # The reviewed inner MFA form contains only this label, button text,
        # and the server-error component; heading/help copy is outside it.
        return (
            "mfa_server_message_visible"
            if diagnostics["unexpected_residual_text_present"]
            else "mfa_form_no_error_signal"
        )
    if path_category == "login":
        if diagnostics["known_error_phrase_present"]:
            return "login_error_signal_visible"
        return "login_form_no_error_signal" if "log in" in normalized else "login_form_unrecognized"
    return "other_page"


@router.post("/signup/{job_id}/doppler-owned-session-recovery/mfa-email-form-review")
async def review_doppler_owned_mfa_email_form(
    job_id: str, req: RecoveryMfaFormReviewRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Review the exact saved and live MFA page without entering a code."""

    try:
        pending, context = await _bound_pending(req.session_ref)
        if (
            pending["job_id"] != job_id
            or _proof_path(req.session_ref).exists()
            or _mfa_stage_claim_path(req.session_ref).exists()
        ):
            raise ValueError("Doppler MFA pending session changed")
        password_stage_ref, password_envelope = _password_stage_evidence(
            req.session_ref, pending, context,
        )
        state = _saved_mfa_state(
            req.session_ref, req.state_ref, password_stage_ref, pending, context,
        )
        driver = await GhostNativeDriver.from_pending_window(
            pending["native_session_id"], pending["pending_window_id"],
        )
        if (
            await driver.current_url() != _MFA_URL
            or not context.login.admit(password_envelope).allows(_MFA_URL)
            or await _persona_interaction_controls(
                pending["pending_window_id"],
            ) != tuple(state["controls"])
        ):
            raise ValueError("Doppler MFA page changed")
        descriptor = await _native_mfa_email_form(driver)
        if not _mfa_email_form_eligible(descriptor):
            raise ValueError("Doppler MFA form changed")
        binding = await persona_session_binding(pending["pending_window_id"])
        if (
            binding.session_id != pending["native_session_id"]
            or binding.current_url != _MFA_URL
            or await driver.current_url() != _MFA_URL
        ):
            raise ValueError("Doppler MFA native page changed")
        form_ref = _mfa_email_form_ref(
            req.session_ref, context.review_ref, req.state_ref,
            password_stage_ref, descriptor,
        )
    except (H1ActiveAdmissionError, AuthorizationDenied, OSError,
            ValueError, TypeError, KeyError, RuntimeError, TimeoutError,
            DriverUnavailable, PersonaWindowUnavailable) as exc:
        raise HTTPException(
            status_code=409, detail="h1_doppler_mfa_email_form_unavailable",
        ) from exc
    return {
        "session_ref": req.session_ref,
        "state_ref": req.state_ref,
        "password_stage_ref": password_stage_ref,
        "form_ref": form_ref,
        "action_workflow": _MFA_STAGE_PREFIX + form_ref,
        "form_selector": _MFA_FORM,
        "code_selector": _MFA_CODE,
        "button_selector": _MFA_BUTTON,
        "descriptor": descriptor,
        "form_eligible": True,
        "identity_verified": False,
    }


@router.post("/signup/{job_id}/doppler-owned-session-recovery/post-password-state")
async def observe_doppler_post_password_state(
    job_id: str, req: RecoverySessionRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Read the pending native page after a spent password action; send no target request."""

    async with _LOCK:
        try:
            pending, context = await _bound_pending(req.session_ref)
            if (
                pending["job_id"] != job_id
                or _proof_path(req.session_ref).exists()
                or _mfa_stage_claim_path(req.session_ref).exists()
            ):
                raise ValueError("Doppler post-password pending session changed")
            stage_ref, envelope = _password_stage_evidence(
                req.session_ref, pending, context,
            )
            driver = await GhostNativeDriver.from_pending_window(
                pending["native_session_id"], pending["pending_window_id"],
            )
            current_url = await driver.current_url()
            origin = canonical_origin(current_url)
            binding = await persona_session_binding(pending["pending_window_id"])
            if (
                origin is None or origin.as_url() != _ORIGIN
                or binding.session_id != pending["native_session_id"]
                or binding.current_url != current_url
                or not context.login.admit(envelope).allows(current_url)
            ):
                raise ValueError("Doppler post-password native destination changed")
            controls = await _persona_interaction_controls(
                pending["pending_window_id"],
            )
            png = await driver.screenshot()
            if (
                len(controls) > 256
                or png[:8] != _PNG_SIGNATURE
                or not 8 < len(png) <= 4 * 1024 * 1024
            ):
                raise ValueError("Doppler post-password page unavailable")
            rebound = await persona_session_binding(pending["pending_window_id"])
            if (
                rebound.session_id != pending["native_session_id"]
                or rebound.current_url != current_url
                or await driver.current_url() != current_url
            ):
                raise ValueError("Doppler post-password page changed during capture")
            screenshot_sha256 = hashlib.sha256(png).hexdigest()
            metadata = {
                "version": 1, "job_id": job_id,
                "session_ref": req.session_ref,
                "password_stage_ref": stage_ref,
                "native_session_id": pending["native_session_id"],
                "review_ref": context.review_ref,
                "url_path": urlsplit(current_url).path,
                "url_sha256": hashlib.sha256(current_url.encode()).hexdigest(),
                "controls": list(controls),
                "screenshot_sha256": screenshot_sha256,
                "identity_verified": False,
            }
            state_ref = stable_hash("h1_doppler_post_password_state", metadata)
            state_path = _post_password_state_path(state_ref)
            screenshot_path = state_path.with_suffix(".png")
            try:
                _write_once(
                    screenshot_path, png, max_bytes=4 * 1024 * 1024,
                )
            except FileExistsError:
                _private_shape_png_matches(screenshot_path, screenshot_sha256)
            try:
                _write_once(state_path, metadata)
            except FileExistsError:
                if _read_private(state_path) != metadata:
                    raise ValueError("Doppler post-password evidence changed")
        except (H1ActiveAdmissionError, AuthorizationDenied, OSError,
                ValueError, TypeError, KeyError, RuntimeError, TimeoutError,
                DriverUnavailable, PersonaWindowUnavailable) as exc:
            raise HTTPException(
                status_code=409,
                detail="h1_doppler_post_password_state_unavailable",
            ) from exc
    return {
        "state_ref": state_ref,
        "path_category": _post_password_path_category(current_url, context),
        "control_count": len(controls),
        "screenshot_sha256": screenshot_sha256,
        "private_screenshot_path": str(screenshot_path),
        "identity_verified": False,
    }


@router.post("/signup/{job_id}/doppler-owned-session-recovery/mfa-email-stage-once")
async def advance_doppler_owned_mfa_email_once(
    job_id: str, req: RecoveryMfaEmailStageRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Submit one owner-supplied MFA code; keep identity pending for two-GET proof."""

    async with _LOCK:
        try:
            pending, context = await _bound_pending(req.session_ref)
            if pending["job_id"] != job_id or _proof_path(req.session_ref).exists():
                raise ValueError("Doppler MFA session changed")
            password_stage_ref, password_envelope = _password_stage_evidence(
                req.session_ref, pending, context,
            )
            state = _saved_mfa_state(
                req.session_ref, req.state_ref, password_stage_ref,
                pending, context,
            )
            saved_controls = tuple(state["controls"])
            driver = await GhostNativeDriver.from_pending_window(
                pending["native_session_id"], pending["pending_window_id"],
            )
            if (
                await driver.current_url() != _MFA_URL
                or not context.login.admit(password_envelope).allows(_MFA_URL)
                or await _persona_interaction_controls(
                    pending["pending_window_id"],
                ) != saved_controls
            ):
                raise ValueError("Doppler MFA page changed")
            descriptor = await _native_mfa_email_form(driver)
            form_ref = _mfa_email_form_ref(
                req.session_ref, context.review_ref, req.state_ref,
                password_stage_ref, descriptor,
            )
            if not _mfa_email_form_eligible(descriptor) or form_ref != req.form_ref:
                raise ValueError("Doppler MFA form changed")
            envelope = _envelope(
                req.envelope_id, context, _MFA_STAGE_PREFIX + form_ref,
                req.session_ref, req.state_ref, password_stage_ref, form_ref,
            )
            if not context.login.admit(envelope).allows(_MFA_URL):
                raise ValueError("Doppler MFA action outside current H1 scope")
            code = req.code.get_secret_value()
            if re.fullmatch(r"[A-Za-z0-9_-]{14}", code) is None:
                raise ValueError("Doppler MFA code format invalid")
            received_at = req.source_received_at_utc
            if received_at.tzinfo is None or received_at.utcoffset() is None:
                raise ValueError("Doppler MFA source time invalid")
            received_epoch = received_at.timestamp()
            password_claim = _read_private(
                _password_stage_claim_path(req.session_ref), max_bytes=8192,
            )
            now = time.time()
            recipient_sha256 = hashlib.sha256(
                context.persona.email.strip().lower().encode(),
            ).hexdigest()
            if (
                not password_claim["created_at"] <= received_epoch <= now
                or now >= received_epoch + 3600
                or not hmac.compare_digest(req.recipient_sha256, recipient_sha256)
            ):
                raise ValueError("Doppler MFA mail source changed or expired")
            binding = await persona_session_binding(pending["pending_window_id"])
            if (
                binding.session_id != pending["native_session_id"]
                or binding.current_url != _MFA_URL
                or await driver.current_url() != _MFA_URL
            ):
                raise ValueError("Doppler MFA native page changed")
            _write_once(_mfa_stage_claim_path(req.session_ref), {
                "version": 1, "job_id": job_id,
                "session_ref": req.session_ref,
                "state_ref": req.state_ref,
                "password_stage_ref": password_stage_ref,
                "form_ref": form_ref,
                "native_session_id": pending["native_session_id"],
                "review_ref": context.review_ref,
                "envelope_id": req.envelope_id,
                "envelope_signature": envelope.attestation_signature,
                "source_message_id": req.source_message_id,
                "source_received_at_utc": received_epoch,
                "recipient_sha256": recipient_sha256,
                "state": "mfa_code_fill_or_submit_may_have_dispatched",
                "created_at": now,
            }, max_bytes=8192)
        except (H1ActiveAdmissionError, AuthorizationDenied, OSError,
                ValueError, TypeError, KeyError, RuntimeError, TimeoutError,
                DriverUnavailable, PersonaWindowUnavailable):
            raise HTTPException(
                status_code=409, detail="h1_doppler_mfa_email_stage_unavailable",
            ) from None

        try:
            await _PACERS.setdefault(
                "doppler", H1RequestPacer(minimum_interval_seconds=1.0),
            ).before_request()
            await driver.fill(_css(_MFA_CODE), code)
            code = ""
            await driver.wait_for(_css(_MFA_BUTTON + ":not(:disabled)"), 5.0)
            expected = list(saved_controls)
            expected[1] = {**expected[1], "disabled": False}
            filled_controls = await _persona_interaction_controls(
                pending["pending_window_id"],
            )
            _mfa_email_controls(filled_controls, filled=True)
            if filled_controls != tuple(expected):
                raise ValueError("Doppler MFA controls changed after fill")
            if await _native_mfa_email_form(driver) != descriptor:
                raise ValueError("Doppler MFA form changed after fill")
            current = await asyncio.to_thread(_context, job_id)
            if (
                current.review_ref != context.review_ref
                or current.username != context.username
                or not current.login.admit(envelope).allows(_MFA_URL)
                or await driver.current_url() != _MFA_URL
            ):
                raise ValueError("Doppler MFA current H1 admission changed")
            rebound = await persona_session_binding(pending["pending_window_id"])
            if (
                rebound.session_id != pending["native_session_id"]
                or rebound.current_url != _MFA_URL
                or await _persona_interaction_controls(
                    pending["pending_window_id"],
                ) != tuple(expected)
                or (await driver.extract(
                    _css(_MFA_BUTTON), "text",
                )).strip() != descriptor["button_text"]
            ):
                raise ValueError("Doppler MFA submitter changed")
            await driver.click(_css(_MFA_BUTTON + ":not(:disabled)"))
            observed_url = _MFA_URL
            for _ in range(20):
                observed_url = await driver.current_url()
                origin = canonical_origin(observed_url)
                if (
                    origin is None or origin.as_url() != _ORIGIN
                    or not current.login.admit(envelope).allows(observed_url)
                ):
                    raise ValueError("Doppler MFA destination outside scope")
                if observed_url != _MFA_URL:
                    break
                await asyncio.sleep(0.25)
            rebound = await persona_session_binding(pending["pending_window_id"])
            if (
                rebound.session_id != pending["native_session_id"]
                or rebound.current_url != observed_url
            ):
                raise ValueError("Doppler MFA native window changed")
            observation_path = _mfa_stage_observation_path(req.session_ref)
            _write_once(observation_path, {
                "version": 1, "job_id": job_id,
                "session_ref": req.session_ref,
                "state_ref": req.state_ref,
                "form_ref": form_ref,
                "native_session_id": pending["native_session_id"],
                "review_ref": context.review_ref,
                "envelope_id": req.envelope_id,
                "envelope_signature": envelope.attestation_signature,
                "source_message_id": req.source_message_id,
                "url_path": urlsplit(observed_url).path,
                "url_sha256": hashlib.sha256(observed_url.encode()).hexdigest(),
                "transition_observed": observed_url != _MFA_URL,
                "identity_verified": False,
                "observed_at": time.time(),
            }, max_bytes=8192)
        except Exception:
            raise HTTPException(
                status_code=409, detail="h1_doppler_mfa_email_stage_outcome_unavailable",
            ) from None
    return {
        "session_ref": req.session_ref,
        "state": "mfa_email_stage_dispatched_identity_unverified",
        "path_category": _post_password_path_category(observed_url, context),
        "identity_verified": False,
        "account_created": False,
    }


@router.post("/signup/{job_id}/doppler-owned-session-recovery/post-mfa-state")
async def observe_doppler_post_mfa_state(
    job_id: str, req: RecoverySessionRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Read only the pending native URL after a spent MFA code action."""

    try:
        pending, context = await _bound_pending(req.session_ref)
        if pending["job_id"] != job_id or _proof_path(req.session_ref).exists():
            raise ValueError("Doppler post-MFA pending session changed")
        _, envelope = _mfa_stage_evidence(req.session_ref, pending, context)
        driver = await GhostNativeDriver.from_pending_window(
            pending["native_session_id"], pending["pending_window_id"],
        )
        current_url = await driver.current_url()
        origin = canonical_origin(current_url)
        binding = await persona_session_binding(pending["pending_window_id"])
        if (
            origin is None or origin.as_url() != _ORIGIN
            or binding.session_id != pending["native_session_id"]
            or binding.current_url != current_url
            or not context.login.admit(envelope).allows(current_url)
            or await driver.current_url() != current_url
        ):
            raise ValueError("Doppler post-MFA native destination changed")
    except (H1ActiveAdmissionError, AuthorizationDenied, OSError,
            ValueError, TypeError, KeyError, RuntimeError, TimeoutError,
            DriverUnavailable, PersonaWindowUnavailable) as exc:
        raise HTTPException(
            status_code=409, detail="h1_doppler_post_mfa_state_unavailable",
        ) from exc
    return {
        "path_category": _post_password_path_category(current_url, context),
        "url_sha256": hashlib.sha256(current_url.encode()).hexdigest(),
        "identity_verified": False,
    }


@router.post("/signup/{job_id}/doppler-owned-session-recovery/post-mfa-page-status")
async def observe_doppler_post_mfa_page_status(
    job_id: str, req: RecoverySessionRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Classify form text without reading values or returning the text itself."""

    try:
        pending, context = await _bound_pending(req.session_ref)
        if pending["job_id"] != job_id or _proof_path(req.session_ref).exists():
            raise ValueError("Doppler post-MFA page session changed")
        _, envelope = _mfa_stage_evidence(req.session_ref, pending, context)
        driver = await GhostNativeDriver.from_pending_window(
            pending["native_session_id"], pending["pending_window_id"],
        )
        current_url = await driver.current_url()
        origin = canonical_origin(current_url)
        binding = await persona_session_binding(pending["pending_window_id"])
        if (
            origin is None or origin.as_url() != _ORIGIN
            or binding.session_id != pending["native_session_id"]
            or binding.current_url != current_url
            or not context.login.admit(envelope).allows(current_url)
        ):
            raise ValueError("Doppler post-MFA page changed")
        category = _post_password_path_category(current_url, context)
        parsed_url = urlsplit(current_url)
        mfa_variant = _mfa_path_variant(category, parsed_url.path)
        if mfa_variant in {"email", "otp"}:
            form_text = await driver.extract(_css(_MFA_FORM), "text")
        elif parsed_url.path == "/login":
            form_text = await driver.extract(_css(_LOGIN_FORM), "text")
        else:
            form_text = ""
        status = _post_mfa_form_status(category, form_text, mfa_variant)
        diagnostics = (
            _post_mfa_text_diagnostics(form_text)
            if mfa_variant in {"email", "otp"} else None
        )
        rebound = await persona_session_binding(pending["pending_window_id"])
        if (
            rebound.session_id != pending["native_session_id"]
            or rebound.current_url != current_url
            or await driver.current_url() != current_url
        ):
            raise ValueError("Doppler post-MFA page changed during read")
    except (H1ActiveAdmissionError, AuthorizationDenied, OSError,
            ValueError, TypeError, KeyError, RuntimeError, TimeoutError,
            DriverUnavailable, PersonaWindowUnavailable):
        raise HTTPException(
            status_code=409, detail="h1_doppler_post_mfa_page_status_unavailable",
        ) from None
    return {
        "path_category": category,
        "mfa_path_variant": mfa_variant,
        "page_status": status,
        "query_present": bool(parsed_url.query),
        "fragment_present": bool(parsed_url.fragment),
        "error_signal_visible": status in {
            "mfa_error_signal_visible", "mfa_server_message_visible",
            "login_error_signal_visible",
        },
        "mfa_form_diagnostics": diagnostics,
        "identity_verified": False,
    }


def _proof(session_ref: str) -> tuple[dict[str, Any], dict[str, Any], _Context]:
    proof = _read_private(_proof_path(session_ref), max_bytes=8192)
    pending, context = _pending(session_ref)
    if set(proof) != {
        "version", "session_ref", "job_id", "persona_id", "pending_window_id",
        "native_session_id", "review_ref", "review_marker", "shape_ref",
        "verify_envelope_id", "verify_envelope_signature", "anonymous_control",
        "anonymous_body_hash",
        "authenticated_status", "identity_body_hash", "identity_provenance_root",
        "identity_capsule_id", "identity_capsule_sha256", "verified_at",
    } or proof["version"] != 1:
        raise ValueError("Doppler recovery proof malformed")
    if any(proof[key] != pending[key] for key in (
        "session_ref", "job_id", "persona_id", "pending_window_id",
        "native_session_id", "review_ref", "review_marker",
    )):
        raise ValueError("Doppler recovery proof binding changed")
    shape = _saved_shape(session_ref, proof["shape_ref"])
    if (
        shape["native_session_id"] != pending["native_session_id"]
        or shape["pending_window_id"] != pending["pending_window_id"]
        or shape["review_ref"] != context.review_ref
        or proof["anonymous_control"] != "xhr_json_login"
        or not isinstance(proof["anonymous_body_hash"], str)
        or not proof["anonymous_body_hash"]
        or proof["authenticated_status"] != 200
        or not isinstance(proof["identity_body_hash"], str)
        or not proof["identity_body_hash"]
        or not isinstance(proof["verified_at"], (int, float))
        or isinstance(proof["verified_at"], bool)
        or not pending["started_at"] <= proof["verified_at"] <= time.time() + 60
    ):
        raise ValueError("Doppler recovery proof changed")
    workflow = _VERIFY_PREFIX + session_ref
    envelope = _envelope(
        proof["verify_envelope_id"], context, workflow,
        session_ref, proof["shape_ref"],
    )
    if (
        envelope.attestation_signature != proof["verify_envelope_signature"]
        or not PersonaVault().verify_h1_identity_capsule(
            capsule_id=proof["identity_capsule_id"],
            expected_sha256=proof["identity_capsule_sha256"],
            expected_root=proof["identity_provenance_root"],
        )
    ):
        raise ValueError("Doppler recovery identity capsule changed")
    capsule = CapsuleLoader.load(
        _vault_dir() / "h1_identity_capsules"
        / f"{proof['identity_capsule_id']}.capsule"
    )
    identity_path = urlsplit(context.receipt["verification_identity_url"]).path
    profile_ref = "h1_account_verification_profile:" + stable_hash(
        "h1_doppler_recovery_profile", {
            "session_ref": session_ref,
            "review_ref": context.review_ref,
            "shape_ref": proof["shape_ref"],
            "native_session_id": pending["native_session_id"],
        },
    ).split(":", 1)[1]
    if (
        capsule.capsule_id != proof["identity_capsule_id"]
        or capsule.policy_digest != context.identity.review_digest
        or capsule.config != {
            "proof_mode": "bounty_safe", "kind": "h1_account_identity",
            "auth_mode": "doppler_hydration_cookie", "profile_ref": profile_ref,
        }
        or len(capsule.blocks) != 3
        or capsule.blocks[0].payload.get("target_origin") != _ORIGIN
        or capsule.blocks[0].payload.get("policy_digest")
        != context.identity.review_digest
        or capsule.blocks[0].payload.get("proof_mode") != "bounty_safe"
        or any(
            block.payload.get("method") != "GET"
            or block.payload.get("url_path") != identity_path
            or block.payload.get("actor_persona_id") != pending["persona_id"]
            or block.payload.get("target_owner_persona_id") != pending["persona_id"]
            or block.payload.get("target_is_researcher_owned") is not True
            or block.payload.get("policy_mode") != "bounty_safe"
            or block.payload.get("allowed") is not True
            for block in capsule.blocks[1:]
        )
        or capsule.blocks[1].payload.get("status") != 200
        or capsule.blocks[1].payload.get("response_body_hash")
        != proof["anonymous_body_hash"]
        or capsule.blocks[2].payload.get("status") != 200
        or capsule.blocks[2].payload.get("response_body_hash")
        != proof["identity_body_hash"]
    ):
        raise ValueError("Doppler recovery identity provenance changed")
    return proof, pending, context


def load_recovered_doppler_owned_session(
    session_ref: str, *, job_id: str,
) -> dict[str, Any]:
    """Validate the append-only new-session proof for a production caller."""

    proof, pending, context = _proof(session_ref)
    active = _read_private(_active_path(session_ref), max_bytes=8192)
    expected = {
        "version": 1, "session_ref": session_ref,
        "job_id": pending["job_id"],
        "persona_id": pending["persona_id"],
        "native_session_id": pending["native_session_id"],
        "pending_window_id": pending["pending_window_id"],
        "review_ref": pending["review_ref"],
        "review_marker": pending["review_marker"],
        "verified_account_record_id": context.receipt["verified_account_record_id"],
        "verify_envelope_id": proof["verify_envelope_id"],
        "identity_capsule_id": proof["identity_capsule_id"],
        "identity_capsule_sha256": proof["identity_capsule_sha256"],
        "identity_provenance_root": proof["identity_provenance_root"],
        "proof_sha256": hashlib.sha256(
            json.dumps(proof, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
    }
    if (
        set(active) != set(expected) | {"activated_at"}
        or any(active[key] != value for key, value in expected.items())
        or active["job_id"] != job_id
        or not isinstance(active["activated_at"], (int, float))
        or isinstance(active["activated_at"], bool)
        or not proof["verified_at"] <= active["activated_at"] <= time.time() + 60
    ):
        raise ValueError("Doppler active recovered session changed")
    return {
        **active, "verified_at": proof["verified_at"],
        "identity_ref": stable_hash("h1_doppler_owned_session_proof", proof),
    }


def load_recovered_doppler_session_for_native(
    *, persona_id: str, native_session_id: str,
) -> dict[str, Any]:
    """Find one fully proved recovery for an already bound native persona.

    The active-file catalog is only a lookup hint. Each matching record is
    revalidated through the original verified signup, signed recovery
    envelope, identity capsule, and append-only proof before use.
    """

    if not isinstance(persona_id, str) or re.fullmatch(r"[0-9a-f]{32}", persona_id) is None:
        raise ValueError("Doppler recovered persona invalid")
    if not isinstance(native_session_id, str) or not native_session_id:
        raise ValueError("Doppler recovered native session invalid")
    matches = []
    for path in _private_root().glob("active-*.json"):
        candidate = _read_private(path, max_bytes=8192)
        if (
            candidate.get("persona_id") != persona_id
            or candidate.get("native_session_id") != native_session_id
        ):
            continue
        session_ref = candidate.get("session_ref")
        job_id = candidate.get("job_id")
        if (
            not isinstance(session_ref, str)
            or _SESSION_REF.fullmatch(session_ref) is None
            or path != _active_path(session_ref)
            or not isinstance(job_id, str)
            or re.fullmatch(r"[0-9a-f]{32}", job_id) is None
        ):
            raise ValueError("Doppler recovered active record changed")
        active = load_recovered_doppler_owned_session(session_ref, job_id=job_id)
        if (
            active["persona_id"] != persona_id
            or active["native_session_id"] != native_session_id
        ):
            raise ValueError("Doppler recovered native binding changed")
        matches.append(active)
    if len(matches) != 1:
        raise ValueError("Doppler recovered native session unavailable")
    return matches[0]


async def _activate(session_ref: str) -> dict[str, Any]:
    proof, pending, context = await asyncio.to_thread(_proof, session_ref)
    try:
        active = await asyncio.to_thread(
            load_recovered_doppler_owned_session, session_ref,
            job_id=pending["job_id"],
        )
    except FileNotFoundError:
        active = None
    if active is not None:
        binding = await persona_session_binding(pending["persona_id"])
        if binding.session_id != pending["native_session_id"]:
            raise ValueError("Doppler recovered persona window changed")
        return active
    try:
        binding = await persona_session_binding(pending["persona_id"])
    except PersonaWindowUnavailable:
        binding = await persona_session_binding(pending["pending_window_id"])
        if binding.session_id != pending["native_session_id"]:
            raise ValueError("Doppler pending window changed")
        await rekey_pending_persona_window(
            pending["pending_window_id"], pending["persona_id"],
            pending["native_session_id"],
        )
    else:
        if binding.session_id != pending["native_session_id"]:
            raise ValueError("Doppler recovered persona window changed")
    activated_at = time.time()
    active_record = {
        "version": 1, "session_ref": session_ref,
        "job_id": pending["job_id"],
        "persona_id": pending["persona_id"],
        "native_session_id": pending["native_session_id"],
        "pending_window_id": pending["pending_window_id"],
        "review_ref": pending["review_ref"],
        "review_marker": pending["review_marker"],
        "verified_account_record_id": context.receipt["verified_account_record_id"],
        "verify_envelope_id": proof["verify_envelope_id"],
        "identity_capsule_id": proof["identity_capsule_id"],
        "identity_capsule_sha256": proof["identity_capsule_sha256"],
        "identity_provenance_root": proof["identity_provenance_root"],
        "proof_sha256": hashlib.sha256(
            json.dumps(proof, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "activated_at": activated_at,
    }
    try:
        _write_once(_active_path(session_ref), active_record, max_bytes=8192)
    except FileExistsError:
        pass
    return await asyncio.to_thread(
        load_recovered_doppler_owned_session, session_ref,
        job_id=pending["job_id"],
    )


@router.post("/signup/{job_id}/doppler-owned-session-recovery/verify")
async def verify_doppler_owned_session_recovery(
    job_id: str, req: RecoveryVerifyRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Use two bounded GETs to prove the new session owns the old account."""

    async with _LOCK:
        try:
            pending, context = await _bound_pending(req.session_ref)
            shape = _saved_shape(req.session_ref, req.shape_ref)
            if (
                pending["job_id"] != job_id
                or shape["native_session_id"] != pending["native_session_id"]
                or shape["pending_window_id"] != pending["pending_window_id"]
                or shape["review_ref"] != context.review_ref
                or _proof_path(req.session_ref).exists()
            ):
                raise ValueError("Doppler recovery verify context changed")
            envelope = _envelope(
                req.envelope_id, context, _VERIFY_PREFIX + req.session_ref,
                req.session_ref, req.shape_ref,
            )
            identity_url = context.receipt["verification_identity_url"]
            admission = context.identity.admit(envelope)
            if not admission.allows(identity_url):
                raise ValueError("Doppler identity outside current H1 scope")
            _write_once(
                _private_root() / (
                    f"verify-claim-{req.session_ref.split(':', 1)[1]}.json"
                ),
                {
                    "version": 1, "session_ref": req.session_ref,
                    "job_id": job_id, "shape_ref": req.shape_ref,
                    "envelope_id": req.envelope_id,
                    "envelope_signature": envelope.attestation_signature,
                    "native_session_id": pending["native_session_id"],
                    "state": "two_gets_may_have_dispatched",
                    "created_at": time.time(),
                }, max_bytes=8192,
            )
        except (H1ActiveAdmissionError, AuthorizationDenied, OSError, ValueError,
                TypeError, KeyError, DriverUnavailable, PersonaWindowUnavailable) as exc:
            raise HTTPException(
                status_code=409, detail="h1_doppler_owned_session_verify_unavailable",
            ) from exc

        def scope_filter(url: str) -> bool:
            return url == identity_url and admission.allows(url)

        transport = SNDReplayTransport(scope_filter=scope_filter)
        pacer = _PACERS.setdefault(
            "doppler", H1RequestPacer(minimum_interval_seconds=1.0),
        )
        response_truncated = False
        response_content_type = ""

        async def send(method: str, url: str, body: Any, **kw: Any) -> tuple[int, Any]:
            nonlocal response_truncated, response_content_type
            omit = kw.get("omit_credentials") is True
            await pacer.before_request()
            native = await transport.send_bound(
                pending["pending_window_id"], pending["native_session_id"],
                ReplayRequest(
                    method=method, url=url, body=body,
                    headers=kw.get("headers", {}),
                    max_response_chars=1024 if omit else 32768,
                    redirect_mode="manual",
                ),
                omit_credentials=omit, identity_verification=True,
            )
            if native.auth_mode != (
                "anonymous_cookie_omit" if omit else "cookie_only"
            ) or native.response.body_truncated:
                raise ValueError("Doppler recovery native auth changed")
            response_truncated = native.response.body_truncated
            response_content_type = next(
                (value for key, value in native.response.headers.items()
                 if key.casefold() == "content-type"), "",
            ).split(";", 1)[0].strip().casefold()
            return native.response.status, native.response.body

        provenance = ProvenanceSink()
        provenance.record_context(
            target=_ORIGIN, proof_mode="bounty_safe",
            policy_digest=context.identity.review_digest,
        )
        executor = PolicyExecutor(
            send,
            ExecutionPolicy(
                "bounty_safe", scope_filter=scope_filter,
                budget=ProofBudget(
                    max_total_requests=2, max_requests_per_endpoint=2,
                    max_cross_object_reads=0, max_privilege_mutations=0,
                    max_creates=0, allow_delete=False,
                    allow_real_user_data_access=False,
                ),
            ), provenance,
        )
        action = CandidateAction(
            "GET", identity_url,
            actor_persona_id=context.receipt["persona_id"],
            target_owner_persona_id=context.receipt["persona_id"],
            target_is_researcher_owned=True, expected_side_effect="none",
            proof_goal="h1_account_identity",
        )
        headers = {
            "X-HackerOne-Research": context.username,
            "X-Requested-With": "XMLHttpRequest",
            "Accept": "application/json",
        }
        try:
            anonymous_status, anonymous_body = await executor.send_action(
                action, headers=headers, omit_credentials=True,
            )
            if (
                anonymous_status != 200 or response_truncated
                or response_content_type != "application/json"
                or not _anonymous_xhr_login_redirect(anonymous_body)
            ):
                raise ValueError("Doppler anonymous identity control unavailable")
            status, body = await executor.send_action(action, headers=headers)
            if (
                status != 200 or response_truncated
                or response_content_type != "text/html"
                or not isinstance(body, str) or len(body) > 32768
            ):
                raise ValueError("Doppler authenticated identity unavailable")
            selected = doppler_hydration_email(body)
            if selected is None or not hmac.compare_digest(
                selected.strip().casefold().encode("utf-8"),
                context.persona.email.strip().casefold().encode("utf-8"),
            ):
                raise ValueError("Doppler authenticated owner mismatch")
            profile_ref = "h1_account_verification_profile:" + (
                stable_hash("h1_doppler_recovery_profile", {
                    "session_ref": req.session_ref,
                    "review_ref": context.review_ref,
                    "shape_ref": req.shape_ref,
                    "native_session_id": pending["native_session_id"],
                }).split(":", 1)[1]
            )
            vault = PersonaVault()
            capsule_id, capsule_sha256 = vault.persist_h1_identity_capsule(
                provenance=provenance,
                policy_digest=context.identity.review_digest,
                auth_mode="doppler_hydration_cookie", profile_ref=profile_ref,
            )
            root = provenance.root()
            if root is None:
                raise ValueError("Doppler recovery provenance unavailable")
            proof = {
                "version": 1, "session_ref": req.session_ref,
                "job_id": job_id,
                "persona_id": context.receipt["persona_id"],
                "pending_window_id": pending["pending_window_id"],
                "native_session_id": pending["native_session_id"],
                "review_ref": context.review_ref,
                "review_marker": context.login.required_basis_marker,
                "shape_ref": req.shape_ref,
                "verify_envelope_id": req.envelope_id,
                "verify_envelope_signature": envelope.attestation_signature,
                "anonymous_control": "xhr_json_login",
                "anonymous_body_hash": body_hash(anonymous_body),
                "authenticated_status": status,
                "identity_body_hash": body_hash(body),
                "identity_provenance_root": root,
                "identity_capsule_id": capsule_id,
                "identity_capsule_sha256": capsule_sha256,
                "verified_at": time.time(),
            }
            _write_once(_proof_path(req.session_ref), proof, max_bytes=8192)
        except Exception as exc:
            raise HTTPException(
                status_code=409, detail="h1_doppler_owned_session_identity_unavailable",
            ) from exc
        try:
            active = await _activate(req.session_ref)
        except (H1ActiveAdmissionError, OSError, ValueError, TypeError, KeyError,
                DriverUnavailable, PersonaWindowUnavailable):
            return {
                "session_ref": req.session_ref,
                "state": "verified_pending_window",
                "account_created": False,
            }
        return {
            "session_ref": req.session_ref,
            "active_session_ref": active["session_ref"],
            "identity_ref": active["identity_ref"],
            "state": "verified",
            "account_created": False,
        }


@router.post("/signup/{job_id}/doppler-owned-session-recovery/retry-activate")
async def retry_doppler_owned_session_activation(
    job_id: str, req: RecoverySessionRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Complete a proved pending-window rekey without new target traffic."""

    async with _LOCK:
        try:
            proof, _, _ = await asyncio.to_thread(_proof, req.session_ref)
            if proof["job_id"] != job_id:
                raise ValueError("Doppler recovery job changed")
            active = await _activate(req.session_ref)
        except (H1ActiveAdmissionError, OSError, ValueError, TypeError, KeyError,
                DriverUnavailable, PersonaWindowUnavailable) as exc:
            raise HTTPException(
                status_code=409, detail="h1_doppler_owned_session_activation_unavailable",
            ) from exc
    return {
        "session_ref": req.session_ref,
        "active_session_ref": active["session_ref"],
        "identity_ref": active["identity_ref"],
        "state": "verified", "account_created": False,
        "target_mutation_sent": False,
    }


def _owned_page_claim_path(session_ref: str) -> Path:
    return _active_path(session_ref).with_name(
        "owned-page-claim-" + session_ref.split(":", 1)[1] + ".json"
    )


def _owned_page_observation_path(session_ref: str) -> Path:
    return _active_path(session_ref).with_name(
        "owned-page-observation-" + session_ref.split(":", 1)[1] + ".json"
    )


async def _owned_page_context(
    job_id: str, session_ref: str,
) -> tuple[dict[str, Any], _Context, str, str]:
    active = await asyncio.to_thread(
        load_recovered_doppler_owned_session, session_ref, job_id=job_id,
    )
    context = await asyncio.to_thread(_context, job_id)
    binding = await persona_session_binding(active["persona_id"])
    origin = canonical_origin(binding.current_url)
    target_url = context.receipt["verification_identity_url"]
    if (
        not 0 <= time.time() - active["verified_at"] <= 6 * 3600
        or active["persona_id"] != context.receipt["persona_id"]
        or active["review_ref"] != context.review_ref
        or active["review_marker"] != context.login.required_basis_marker
        or binding.session_id != active["native_session_id"]
        or origin is None or origin.as_url() != _ORIGIN
        or urlsplit(target_url).query or urlsplit(target_url).fragment
        or _OWNED_PATH.fullmatch(urlsplit(target_url).path) is None
    ):
        raise ValueError("Doppler owned page context changed")
    review_ref = stable_hash("h1_doppler_owned_page_review", {
        "version": 1, "session_ref": session_ref, "job_id": job_id,
        "native_session_id": active["native_session_id"],
        "identity_ref": active["identity_ref"],
        "review_ref": context.review_ref,
        "review_marker": active["review_marker"],
        "target_url": target_url,
    })
    return active, context, review_ref, binding.current_url


@router.post("/signup/{job_id}/doppler-owned-session-recovery/owned-page-review")
async def review_doppler_recovered_owned_page(
    job_id: str, req: RecoverySessionRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Review one exact owned URL after a proved native account recovery."""

    try:
        active, context, review_ref, _ = await _owned_page_context(
            job_id, req.session_ref,
        )
        if _owned_page_claim_path(req.session_ref).exists():
            raise ValueError("Doppler owned page navigation already claimed")
    except (H1ActiveAdmissionError, AuthorizationDenied, OSError, ValueError,
            TypeError, KeyError, RuntimeError, TimeoutError,
            DriverUnavailable, PersonaWindowUnavailable) as exc:
        raise HTTPException(
            status_code=409, detail="h1_doppler_owned_page_review_unavailable",
        ) from exc
    return {
        "session_ref": req.session_ref,
        "review_ref": review_ref,
        "recovery_review_ref": active["review_ref"],
        "review_marker": active["review_marker"],
        "identity_ref": active["identity_ref"],
        "workflow": _OWNED_PAGE_PREFIX + review_ref,
        "target_url": context.receipt["verification_identity_url"],
        "navigation_action_budget": {"exact_url": context.receipt["verification_identity_url"],
                                     "maximum_actions": 1},
        "identity_verified": True,
        "target_mutation_sent": False,
    }


@router.post("/signup/{job_id}/doppler-owned-session-recovery/owned-page-navigate-once")
async def navigate_doppler_recovered_owned_page_once(
    job_id: str, req: RecoveryOwnedPageRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Position the proved native window at its signed exact owned URL."""

    async with _LOCK:
        try:
            active, context, review_ref, current_url = await _owned_page_context(
                job_id, req.session_ref,
            )
            if req.review_ref != review_ref:
                raise ValueError("Doppler owned page review changed")
            envelope = _envelope(
                req.envelope_id, context, _OWNED_PAGE_PREFIX + review_ref,
                req.session_ref, review_ref, active["identity_ref"],
            )
            target_url = context.receipt["verification_identity_url"]
            if not context.identity.admit(envelope).allows(target_url):
                raise ValueError("Doppler owned page outside current H1 scope")
            _write_once(_owned_page_claim_path(req.session_ref), {
                "version": 1, "job_id": job_id, "session_ref": req.session_ref,
                "persona_id": active["persona_id"],
                "native_session_id": active["native_session_id"],
                "identity_ref": active["identity_ref"],
                "review_ref": review_ref,
                "envelope_id": envelope.envelope_id,
                "envelope_signature": envelope.attestation_signature,
                "target_url_sha256": hashlib.sha256(target_url.encode()).hexdigest(),
                "state": "navigation_may_have_dispatched",
                "claimed_at": time.time(),
            }, max_bytes=8192)
        except (H1ActiveAdmissionError, AuthorizationDenied, OSError, ValueError,
                TypeError, KeyError, RuntimeError, TimeoutError,
                DriverUnavailable, PersonaWindowUnavailable) as exc:
            raise HTTPException(
                status_code=409, detail="h1_doppler_owned_page_navigation_unavailable",
            ) from exc

        observed_url = None
        try:
            driver = await GhostNativeDriver.from_pending_window(
                active["native_session_id"], active["persona_id"],
            )
            driver.set_h1_research_username(context.username)
            if await driver.current_url() != current_url:
                raise ValueError("Doppler owned page changed before navigation")
            await _PACERS.setdefault(
                "doppler", H1RequestPacer(minimum_interval_seconds=1.0),
            ).before_request()
            await driver.navigate(target_url)
            observed_url = await driver.current_url()
            binding = await persona_session_binding(active["persona_id"])
            if (
                observed_url != target_url
                or binding.session_id != active["native_session_id"]
                or binding.current_url != target_url
            ):
                raise ValueError("Doppler owned page did not settle at exact URL")
            outcome = "positioned"
        except Exception:
            outcome = "unconfirmed"
        try:
            _write_once(_owned_page_observation_path(req.session_ref), {
                "version": 1, "job_id": job_id, "session_ref": req.session_ref,
                "native_session_id": active["native_session_id"],
                "review_ref": review_ref,
                "envelope_id": envelope.envelope_id,
                "state": outcome,
                "observed_url_sha256": (
                    hashlib.sha256(observed_url.encode()).hexdigest()
                    if isinstance(observed_url, str) else None
                ),
                "observed_at": time.time(),
            }, max_bytes=8192)
        except (OSError, ValueError) as exc:
            raise HTTPException(
                status_code=409, detail="h1_doppler_owned_page_outcome_unavailable",
            ) from exc
        if outcome != "positioned":
            raise HTTPException(
                status_code=409, detail="h1_doppler_owned_page_outcome_unavailable",
            )
    return {
        "session_ref": req.session_ref,
        "state": "positioned",
        "target_url_sha256": hashlib.sha256(target_url.encode()).hexdigest(),
        "identity_verified": True,
        "account_created": False,
        "target_mutation_sent": False,
    }
