"""Reviewed native login for a pre-provisioned HackerOne test account.

The operator imports a program-provided account into Foundry first. A newly
opened window stays pending until an anonymous-denied, same-session identity
read matches that vault persona. This route never creates an account.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from core.base.scope import canonical_origin
from core.behavior.native_account_binding import _json_email
from core.behavior.normalize import stable_hash
from core.bounty.h1_active_admission import (
    H1ActiveAdmissionError, fetch_h1_active_snapshot,
)
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_request_pacing import H1RequestPacer
from core.bounty.h1_native_resources import (
    authorize_native_resource_manifest, native_resource_manifest_digest,
    review_native_resource_manifest,
)
from core.cortex.execution_policy import (
    CandidateAction, DENIED_STATUS, ExecutionPolicy, PolicyExecutor,
)
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.foundry.driver_native import GhostNativeDriver
from core.foundry.vault import PersonaVault
from core.safety.proof_budget import ProofBudget
from core.safety.provenance import ProvenanceSink, body_hash
from core.server.routers.driver import (
    DriverUnavailable, PersonaWindowUnavailable, persona_session_binding,
    rekey_pending_persona_window,
)
from core.server.routers.val_derived_exemplar import _operator_token
from core.wraith.bola_replay import ReplayRequest, SNDReplayTransport


router = APIRouter(tags=["foundry"])
_WORKFLOW_PREFIX = "h1_provisioned_login_v1:"
_SESSION_TTL = 15 * 60
_MAX_SESSIONS = 4
_LOCK = asyncio.Lock()
_SESSIONS: dict[str, "_LoginSession"] = {}
_PACERS: dict[str, H1RequestPacer] = {}


class ProvisionedLoginReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    h1_program_handle: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$", max_length=128)
    persona_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    login_url: str = Field(min_length=8, max_length=4096)
    identity_url: str = Field(min_length=8, max_length=4096)
    email_pointer: str = Field(min_length=2, max_length=256)
    native_resource_manifest: dict[str, Any] | None = None
    native_resource_manifest_digest: str | None = Field(
        default=None, pattern=r"^h1_native_resource_sha256:[0-9a-f]{64}$",
    )


class ProvisionedLoginStartRequest(ProvisionedLoginReviewRequest):
    review_ref: str = Field(pattern=r"^h1_provisioned_login_review:[0-9a-f]{64}$")
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class ProvisionedLoginSessionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_ref: str = Field(pattern=r"^h1_provisioned_login_session:[0-9a-f]{64}$")


@dataclass(repr=False)
class _LoginSession:
    session_ref: str
    review: ProvisionedLoginReviewRequest = field(repr=False)
    review_ref: str
    review_digest: str
    envelope_id: str
    envelope_signature: str
    pending_window_id: str
    native_session_id: str = field(repr=False)
    started_at: float
    state: str = "pending_identity"
    verification_attempted: bool = False
    evidence_ref: str | None = None
    capsule_id: str | None = None
    capsule_sha256: str | None = None

    def summary(self) -> dict[str, Any]:
        return {
            "session_ref": self.session_ref,
            "persona_id": self.review.persona_id,
            "target_origin": canonical_origin(self.review.login_url).as_url(),
            "state": self.state,
            "identity_evidence_ref": self.evidence_ref,
            "identity_capsule_id": self.capsule_id,
            "identity_capsule_sha256": self.capsule_sha256,
        }


def _same_origin_url(url: str, origin: str) -> bool:
    if not isinstance(url, str) or any(
        character.isspace() or ord(character) < 32 for character in url
    ):
        return False
    try:
        parts = urlsplit(url)
        return bool(
            canonical_origin(url) is not None
            and canonical_origin(url).as_url() == origin
            and parts.username is None and parts.password is None
            and parts.path.startswith("/") and "//" not in parts.path
            and not any(character in parts.path for character in ("%", ";", "\\"))
            and all(segment not in {".", ".."} for segment in parts.path.split("/"))
            and not parts.query and not parts.fragment
        )
    except ValueError:
        return False


def _review_context(req: ProvisionedLoginReviewRequest) -> tuple[Any, ...]:
    """Re-read the two exact URLs and persona; no target traffic is sent."""

    vault = PersonaVault()
    persona = vault.get_persona(req.persona_id)
    client = HackerOneClient()
    username = client.credential_username()
    origin = canonical_origin(req.login_url)
    if (
        persona is None or not persona.email.strip()
        or origin is None
        or origin.scheme != "https"
        or not _same_origin_url(req.login_url, origin.as_url())
        or not _same_origin_url(req.identity_url, origin.as_url())
        or not req.email_pointer.startswith("/")
        or any(ord(character) < 32 for character in req.email_pointer)
    ):
        raise ValueError("h1_provisioned_login_context_invalid")
    login = fetch_h1_active_snapshot(
        client, handle=req.h1_program_handle, target_url=req.login_url,
    )
    identity = fetch_h1_active_snapshot(
        client, handle=req.h1_program_handle, target_url=req.identity_url,
    )
    if (
        login.target_origin != origin.as_url()
        or identity.target_origin != origin.as_url()
        or login.review_digest != identity.review_digest
    ):
        raise ValueError("h1_provisioned_login_review_changed")
    resource_manifest = _resource_manifest(req, login)
    material = {
        "handle": req.h1_program_handle,
        "persona_id": persona.persona_id,
        "persona_email_hash": hashlib.sha256(
            persona.email.strip().casefold().encode("utf-8")
        ).hexdigest(),
        "login_url": req.login_url,
        "identity_url": req.identity_url,
        "email_pointer": req.email_pointer,
        "review_digest": login.review_digest,
        "researcher_identity": username,
    }
    if resource_manifest is not None:
        material["native_resource_manifest_digest"] = req.native_resource_manifest_digest
    review_ref = stable_hash("h1_provisioned_login_review", material)
    return vault, persona, username, login, identity, review_ref


def _resource_manifest(
    req: ProvisionedLoginReviewRequest, snapshot: Any,
) -> dict[str, Any] | None:
    if req.native_resource_manifest is None and req.native_resource_manifest_digest is None:
        return None
    if req.native_resource_manifest is None or req.native_resource_manifest_digest is None:
        raise ValueError("h1_provisioned_login_resource_binding_incomplete")
    manifest = review_native_resource_manifest(req.native_resource_manifest, snapshot)
    if (
        native_resource_manifest_digest(manifest) != req.native_resource_manifest_digest
        or manifest["source_url"] != req.login_url
    ):
        raise ValueError("h1_provisioned_login_resource_binding_invalid")
    return manifest


def _admission(
    req: ProvisionedLoginReviewRequest, *, envelope_id: str,
    expected_review_ref: str,
) -> tuple[Any, ...]:
    vault, persona, username, login, identity, review_ref = _review_context(req)
    origin = login.target_origin
    if required_per_request_header(
        login.program.policy, target_url=req.login_url,
    ) is not None:
        raise ValueError("h1_native_per_request_attribution_unavailable")
    envelope = get_envelope(envelope_id)
    workflow = _WORKFLOW_PREFIX + review_ref
    if (
        review_ref != expected_review_ref
        or envelope is None
        or envelope.researcher_identity != username
        or envelope.target_handle != req.h1_program_handle
        or envelope.authorized_origins != [origin]
        or envelope.allowed_workflows != [workflow]
        or envelope.provisioned_persona_ids_by_origin != {origin: [persona.persona_id]}
        or envelope.signup_persona_ids_by_origin
        or envelope.signup_recipe_ids_by_origin
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or review_ref not in envelope.authorization_basis.split()
        or login.required_basis_marker not in envelope.authorization_basis.split()
    ):
        raise ValueError("h1_provisioned_login_envelope_invalid")
    envelope.authorize_action(target_origin=origin, workflow=workflow)
    login_admission = login.admit(envelope)
    identity_admission = identity.admit(envelope)
    if (
        not login_admission.allows(req.login_url)
        or not identity_admission.allows(req.identity_url)
    ):
        raise ValueError("h1_provisioned_login_path_outside_scope")
    if req.native_resource_manifest is not None:
        authorize_native_resource_manifest(req.native_resource_manifest, login, envelope)
    return vault, persona, username, login, identity, review_ref, envelope, identity_admission


def _session(ref: str) -> _LoginSession:
    session = _SESSIONS.get(ref)
    if session is None or session.started_at + _SESSION_TTL <= time.monotonic():
        raise HTTPException(status_code=409, detail="h1_provisioned_login_session_unavailable")
    return session


def _purge_expired_sessions() -> None:
    now = time.monotonic()
    for ref, session in tuple(_SESSIONS.items()):
        if session.started_at + _SESSION_TTL <= now:
            del _SESSIONS[ref]


@router.post("/h1-provisioned-login/review")
async def review_provisioned_login(
    req: ProvisionedLoginReviewRequest,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    try:
        _, persona, username, login, _, review_ref = _review_context(req)
    except (H1ActiveAdmissionError, ValueError, OSError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    response = {
        "review_ref": review_ref,
        "review_marker": login.required_basis_marker,
        "workflow": _WORKFLOW_PREFIX + review_ref,
        "target_origin": login.target_origin,
        "target_handle": req.h1_program_handle,
        "researcher_identity": username,
        "persona_id": persona.persona_id,
        "credential_source": "operator_provisioned_unverified",
    }
    if req.native_resource_manifest_digest is not None:
        response["native_resource_manifest_digest"] = req.native_resource_manifest_digest
    return response


@router.post("/h1-provisioned-login/start")
async def start_provisioned_login(
    req: ProvisionedLoginStartRequest,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    async with _LOCK:
        try:
            _purge_expired_sessions()
            (_, persona, username, login, _, review_ref,
             envelope, _) = _admission(
                ProvisionedLoginReviewRequest(**req.model_dump(exclude={
                    "review_ref", "envelope_id",
                })), envelope_id=req.envelope_id,
                expected_review_ref=req.review_ref,
            )
            if len(_SESSIONS) >= _MAX_SESSIONS or any(
                item.review.persona_id == persona.persona_id
                and item.state in {"pending_identity", "verified_pending_window", "verified"}
                and item.started_at + _SESSION_TTL > time.monotonic()
                for item in _SESSIONS.values()
            ):
                raise ValueError("h1_provisioned_login_capacity_or_duplicate")
            try:
                await persona_session_binding(persona.persona_id)
            except PersonaWindowUnavailable:
                pass
            else:
                raise ValueError("h1_provisioned_login_existing_window")
        except (H1ActiveAdmissionError, AuthorizationDenied, ValueError, OSError,
                DriverUnavailable) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        driver = None
        try:
            driver = await GhostNativeDriver.launch(headless=False)
            resource_kwargs: dict[str, Any] = {"lockdown_mode": True}
            if req.native_resource_manifest is not None:
                resource_kwargs.update({
                    "native_resource_manifest": req.native_resource_manifest,
                    "native_resource_manifest_digest": req.native_resource_manifest_digest,
                })
            await driver.restrict_to_origins([login.target_origin], **resource_kwargs)
            driver.set_h1_research_username(username)
            await driver.navigate(req.login_url)
            current_url = await driver.current_url()
            if (
                canonical_origin(current_url) is None
                or canonical_origin(current_url).as_url() != login.target_origin
            ):
                raise ValueError("h1_provisioned_login_navigation_changed")
            pending = secrets.token_hex(16)
            await driver.retain_for_persona(pending, pending_verification=True)
            session_ref = stable_hash("h1_provisioned_login_session", {
                "nonce": secrets.token_hex(16),
                "review_ref": review_ref,
                "envelope_signature": envelope.attestation_signature,
                "native_session_id": driver.session_id,
                "pending_window_id": pending,
            })
            session = _LoginSession(
                session_ref=session_ref,
                review=ProvisionedLoginReviewRequest(**req.model_dump(exclude={
                    "review_ref", "envelope_id",
                })),
                review_ref=review_ref,
                review_digest=login.review_digest,
                envelope_id=envelope.envelope_id,
                envelope_signature=envelope.attestation_signature,
                pending_window_id=pending,
                native_session_id=driver.session_id,
                started_at=time.monotonic(),
            )
            _SESSIONS[session_ref] = session
            return session.summary()
        except Exception as exc:
            if driver is not None:
                await driver.close()
            raise HTTPException(
                status_code=409, detail="h1_provisioned_login_window_unavailable",
            ) from exc


async def _finish_rekey(session: _LoginSession) -> None:
    try:
        await rekey_pending_persona_window(
            session.pending_window_id, session.review.persona_id,
            session.native_session_id,
        )
    except (DriverUnavailable, PersonaWindowUnavailable, ValueError):
        session.state = "verified_pending_window"
        return
    session.state = "verified"


@router.post("/h1-provisioned-login/verify")
async def verify_provisioned_login(
    req: ProvisionedLoginSessionRequest,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    async with _LOCK:
        session = _session(req.session_ref)
        if session.state != "pending_identity" or session.verification_attempted:
            raise HTTPException(status_code=409, detail="h1_provisioned_login_proof_spent")
        try:
            (vault, persona, username, login, _, review_ref,
             envelope, admission) = _admission(
                session.review, envelope_id=session.envelope_id,
                expected_review_ref=session.review_ref,
            )
            if (
                review_ref != session.review_ref
                or login.review_digest != session.review_digest
                or envelope.attestation_signature != session.envelope_signature
            ):
                raise ValueError("h1_provisioned_login_binding_changed")
            binding = await persona_session_binding(session.pending_window_id)
            if (
                binding.session_id != session.native_session_id
                or getattr(binding, "native_resource_manifest_digest", None)
                != session.review.native_resource_manifest_digest
                or canonical_origin(binding.current_url) is None
                or canonical_origin(binding.current_url).as_url() != login.target_origin
            ):
                raise ValueError("h1_provisioned_login_window_changed")
        except (H1ActiveAdmissionError, AuthorizationDenied, ValueError,
                DriverUnavailable, PersonaWindowUnavailable, OSError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        session.verification_attempted = True
        session.state = "identity_refused"
        identity_url = session.review.identity_url

        def allowed(url: str) -> bool:
            return url == identity_url and admission.allows(url)

        transport = SNDReplayTransport(scope_filter=allowed)
        pacer = _PACERS.setdefault(
            session.review.h1_program_handle,
            H1RequestPacer(minimum_interval_seconds=1.0),
        )
        response_truncated = False

        async def send(method: str, url: str, body: Any = None, **kw: Any):
            nonlocal response_truncated
            omit = kw.get("omit_credentials") is True
            await pacer.before_request()
            native = await transport.send_bound(
                session.pending_window_id, session.native_session_id,
                ReplayRequest(
                    method=method, url=url, body=body,
                    headers=dict(kw.get("headers") or {}),
                    max_response_chars=1024 if omit else 32768,
                    redirect_mode="manual",
                ),
                omit_credentials=omit, identity_verification=True,
            )
            if native.auth_mode != (
                "anonymous_cookie_omit" if omit else "cookie_only"
            ) or native.response.body_truncated:
                raise ValueError("h1_provisioned_login_native_binding_invalid")
            response_truncated = native.response.body_truncated
            return native.response.status, native.response.body

        provenance = ProvenanceSink()
        provenance.record_context(
            target=login.target_origin, proof_mode="bounty_safe",
            policy_digest=login.review_digest,
        )
        executor = PolicyExecutor(
            send,
            ExecutionPolicy(
                "bounty_safe", scope_filter=allowed,
                budget=ProofBudget(
                    max_total_requests=2, max_requests_per_endpoint=2,
                    max_cross_object_reads=0, max_privilege_mutations=0,
                    max_creates=0, allow_delete=False,
                    allow_real_user_data_access=False,
                ),
            ),
            provenance,
        )
        action = CandidateAction(
            "GET", identity_url,
            actor_persona_id=persona.persona_id,
            target_owner_persona_id=persona.persona_id,
            target_is_researcher_owned=True,
            expected_side_effect="none", proof_goal="h1_provisioned_account_identity",
        )
        headers = {"X-HackerOne-Research": username}
        try:
            anonymous_status, _ = await executor.send_action(
                action, headers=headers, omit_credentials=True,
            )
            if anonymous_status not in {401, 403}:
                raise ValueError("h1_provisioned_login_anonymous_not_denied")
            status, body = await executor.send_action(action, headers=headers)
            if (
                status == DENIED_STATUS or status != 200 or response_truncated
                or not isinstance(body, str) or len(body) > 32768
            ):
                raise ValueError("h1_provisioned_login_identity_unavailable")
            actual = _json_email(body, session.review.email_pointer)
            if actual is None or not hmac.compare_digest(
                actual.strip().casefold().encode("utf-8"),
                persona.email.strip().casefold().encode("utf-8"),
            ):
                raise ValueError("h1_provisioned_login_identity_mismatch")
            profile_ref = stable_hash("h1_account_verification_profile", {
                "review_ref": review_ref,
                "session_ref": session.session_ref,
                "pending_window_id": session.pending_window_id,
                "native_session_id": session.native_session_id,
                "identity_url": identity_url,
                "email_pointer": session.review.email_pointer,
                "review_digest": login.review_digest,
            })
            capsule_id, capsule_sha256 = vault.persist_h1_identity_capsule(
                provenance=provenance, policy_digest=login.review_digest,
                auth_mode="cookie_only", profile_ref=profile_ref,
            )
            evidence_ref = body_hash({
                "profile_ref": profile_ref,
                "envelope_signature": envelope.attestation_signature,
                "anonymous_status": anonymous_status,
                "identity_body_hash": body_hash(body),
                "provenance_root": provenance.root(),
                "capsule_id": capsule_id,
                "capsule_sha256": capsule_sha256,
            })
            if evidence_ref is None:
                raise ValueError("h1_provisioned_login_evidence_unavailable")
        except Exception as exc:
            reason = (
                str(exc) if isinstance(exc, ValueError)
                else "h1_provisioned_login_identity_unavailable"
            )
            raise HTTPException(status_code=409, detail=reason) from exc
        session.evidence_ref = evidence_ref
        session.capsule_id = capsule_id
        session.capsule_sha256 = capsule_sha256
        session.state = "verified_pending_window"
        await _finish_rekey(session)
        return session.summary()


@router.post("/h1-provisioned-login/retry-window-rekey")
async def retry_provisioned_login_rekey(
    req: ProvisionedLoginSessionRequest,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    async with _LOCK:
        session = _session(req.session_ref)
        if session.state != "verified_pending_window" or session.evidence_ref is None:
            raise HTTPException(status_code=409, detail="h1_provisioned_login_rekey_unavailable")
        try:
            _, _, _, login, _, _, envelope, _ = _admission(
                session.review, envelope_id=session.envelope_id,
                expected_review_ref=session.review_ref,
            )
            if (
                login.review_digest != session.review_digest
                or envelope.attestation_signature != session.envelope_signature
            ):
                raise ValueError("h1_provisioned_login_binding_changed")
        except (H1ActiveAdmissionError, AuthorizationDenied, ValueError, OSError) as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        await _finish_rekey(session)
        return session.summary()
