"""Operator-guided H1 native observations for a one-use exemplar proposal.

The only target sends in this router are two bounded native identity reads.
Phase capture attaches to an existing authenticated window and does not
navigate or dispatch an action; the operator performs one ordinary action.
Raw records come only from the driver and private native capture store.
"""

from __future__ import annotations

import asyncio
import json
import hmac
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from core.base.scope import canonical_origin
from core.behavior.derived_artifact_exemplar_profile import NativePhaseAttestation
from core.behavior.derived_artifact_one_use import ONE_USE_ARTIFACT_WORKFLOW
from core.behavior.derived_artifact_one_use_exemplar_profile import (
    OneUseExemplarDenied, OneUseExemplarSelection,
    compile_one_use_exemplar_profile,
)
from core.behavior.lineage import RehydrationDenied, ValueLineageLedger
from core.behavior.native_capture_store import (
    NativeCaptureStoreError, load_native_ordered_capture,
)
from core.behavior.normalize import stable_hash
from core.bounty.h1_active_admission import H1ActiveAdmissionError, fetch_h1_active_snapshot
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_path_scope import host_only_url_origin
from core.bounty.h1_request_pacing import H1RequestPacer
from core.cortex.execution_policy import CandidateAction, ExecutionPolicy, PolicyExecutor
from core.foundry.h1_airtable_research_identity import (
    AIRTABLE_RESEARCH_EMAIL_POINTER, AIRTABLE_RESEARCH_IDENTITY_FORMAT,
    airtable_research_identity_context, expected_airtable_control,
    read_airtable_research_identity, verified_airtable_email,
)
from core.foundry.authorization import get_envelope
from core.foundry.vault import PersonaVault
from core.safety.action_classifier import SAFE_READ
from core.safety.proof_budget import ProofBudget
from core.safety.provenance import ProvenanceSink
from core.server.routers import driver
from core.server.routers.derived_artifact import _exact_url
from core.server.routers.derived_artifact_one_use import OneUseArtifactProfileInput
from core.server.routers.val_derived_exemplar import _operator_token
from core.wraith.bola_replay import ReplayRequest, SNDReplayTransport


router = APIRouter(tags=["foundry"])
_PHASE_ROLES = (
    "owner", "member", "member", "owner", "owner", "owner", "owner",
    "owner", "owner", "member",
)
_PHASE_LABELS = (
    "wrong_actor", "wrong_artifact", "replay", "owner_a", "owner_b",
    "cleanup_a", "cleanup_b", "owner_a_after", "owner_b_after",
    "post_cleanup_export",
)
_PHASE_METHODS = (
    ("GET",), ("GET",), ("GET",), ("GET",), ("GET",),
    ("PATCH", "DELETE"), ("PATCH", "DELETE"),
    ("GET",), ("GET",), ("GET",),
)
_PHASE_STATUSES = (
    frozenset({401, 403, 404}), frozenset({401, 403, 404}),
    frozenset({401, 403, 404}), frozenset({200}), frozenset({200}),
    frozenset({200}), frozenset({200}),
    frozenset({401, 403, 404}), frozenset({401, 403, 404}),
    frozenset({401, 403, 404}),
)
_SESSION_TTL = 15 * 60
_MAX_SESSIONS = 4
_MAX_EXEMPLAR_BYTES = 4 * 1024 * 1024
_SESSIONS: dict[str, "_ExemplarSession"] = {}
_LOCK = asyncio.Lock()


class H1OneUseExemplarDenied(ValueError):
    """The current review and native observations cannot support a proposal."""


class StartH1OneUseExemplarRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    h1_program_handle: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$", max_length=128)
    identity_url: str = Field(min_length=8, max_length=4096)
    exemplar_capture_ref: str = Field(pattern=r"^native_ordered_capture:[0-9a-f]{64}$")
    exemplar_candidate_id: str = Field(pattern=r"^artifact_lineage_candidate:[0-9a-f]{64}$")
    owner_persona_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    member_persona_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class ObserveH1OneUsePhaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_ref: str = Field(pattern=r"^h1_one_use_exemplar_session:[0-9a-f]{64}$")
    phase_index: int = Field(strict=True, ge=0, le=9)
    dwell_seconds: float = Field(default=10.0, strict=True, ge=0.1, le=30.0)


class FinishH1OneUseExemplarRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_ref: str = Field(pattern=r"^h1_one_use_exemplar_session:[0-9a-f]{64}$")
    fresh_capture_ref: str = Field(pattern=r"^native_ordered_capture:[0-9a-f]{64}$")
    fresh_candidate_id: str = Field(pattern=r"^artifact_lineage_candidate:[0-9a-f]{64}$")


class CancelH1OneUseExemplarRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_ref: str = Field(pattern=r"^h1_one_use_exemplar_session:[0-9a-f]{64}$")


@dataclass(repr=False)
class _ExemplarSession:
    session_ref: str
    exemplar_capture_ref: str
    envelope_id: str
    envelope_signature: str
    h1_program_handle: str
    h1_review_digest: str
    target_origin: str
    identity_url: str
    identity_email_pointer: str
    owner_persona_id: str
    member_persona_id: str
    owner_session_id: str
    member_session_id: str
    member_email: str
    exemplar_candidate_id: str
    exemplar_a_source_ref: str
    exemplar_b_source_ref: str
    exemplar_first_use_source_ref: str
    records: list[dict[str, Any]] = field(repr=False)
    phase_refs: list[str] = field(default_factory=list)
    attestations: list[NativePhaseAttestation] = field(default_factory=list)
    started_at: float = 0.0
    phase_live: bool = False

    def __repr__(self) -> str:
        return f"_ExemplarSession({self.session_ref!r}, records=REDACTED)"


def _deny(reason: str) -> None:
    raise H1OneUseExemplarDenied(reason)


def _unrestricted_observation_origin(snapshot: Any) -> None:
    """Origin-only native fencing cannot pre-block a path-specific H1 rule."""

    for asset in (*snapshot.dto.in_scope, *snapshot.dto.out_of_scope):
        if asset.asset_type.strip().upper() != "URL":
            continue
        raw = asset.asset_identifier
        value = raw if "://" in raw else f"https://{raw}"
        origin = canonical_origin(value)
        if (
            origin is not None
            and origin.as_url() == snapshot.target_origin
            and host_only_url_origin(raw) != snapshot.target_origin
        ):
            _deny("h1_one_use_path_specific_native_fence_unavailable")


def _get_session(session_ref: str) -> _ExemplarSession:
    now = time.monotonic()
    for ref, session in tuple(_SESSIONS.items()):
        if session.started_at + _SESSION_TTL <= now and not session.phase_live:
            del _SESSIONS[ref]
    session = _SESSIONS.get(session_ref)
    if session is None:
        _deny("h1_one_use_exemplar_session_unavailable")
    return session


def _purge_sessions() -> None:
    now = time.monotonic()
    for ref, session in tuple(_SESSIONS.items()):
        if session.started_at + _SESSION_TTL <= now and not session.phase_live:
            del _SESSIONS[ref]


def _json_identity_pointer(body: str, email: str) -> str:
    """Find one exact email leaf; duplicate JSON keys and multiple matches deny."""

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate identity field")
            value[key] = item
        return value

    try:
        parsed = json.loads(body, object_pairs_hook=unique)
    except (TypeError, ValueError) as exc:
        raise H1OneUseExemplarDenied("h1_one_use_identity_json_ambiguous") from exc
    if not isinstance(parsed, dict):
        _deny("h1_one_use_identity_json_invalid")
    found: list[str] = []

    def walk(value: Any, pointer: str) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if type(key) is not str:
                    _deny("h1_one_use_identity_json_invalid")
                walk(item, pointer + "/" + key.replace("~", "~0").replace("/", "~1"))
        elif isinstance(value, list):
            return  # Native account verification accepts object-key pointers only.
        elif type(value) is str and value.strip().casefold() == email.strip().casefold():
            found.append(pointer)

    walk(parsed, "")
    if len(found) != 1 or not 1 < len(found[0]) <= 256:
        _deny("h1_one_use_identity_email_ambiguous")
    return found[0]


async def _identity_pointer(
    *, identity_url: str, origin: str, admission: Any,
    owner: Any, member: Any, sessions: dict[str, str],
) -> str:
    def allowed(url: str) -> bool:
        return url == identity_url and _exact_url(url, origin) and admission.allows(url)

    policy = ExecutionPolicy("bounty_safe", scope_filter=allowed, budget=ProofBudget(
        max_total_requests=4, max_requests_per_endpoint=4,
        max_cross_object_reads=0, max_privilege_mutations=0,
        max_creates=0, allow_delete=False,
        allow_real_user_data_access=False,
    ))
    transport = SNDReplayTransport(scope_filter=allowed)
    pacer = H1RequestPacer(minimum_interval_seconds=1.0)
    airtable = airtable_research_identity_context(
        origin=origin, identity_url=identity_url, handle=getattr(admission, "handle", None),
    )
    if identity_url == "https://staging.airtable.com/" and not airtable:
        _deny("h1_one_use_identity_airtable_context_invalid")
    username = HackerOneClient().credential_username() if airtable else None

    def authorize_airtable():
        envelope = get_envelope(admission.authorization_envelope_id)
        if (not allowed(identity_url) or envelope is None
                or envelope.attestation_signature != admission.authorization_signature
                or envelope.researcher_identity != username
                or envelope.target_handle != "airtable"):
            _deny("h1_one_use_identity_authority_changed")

    pointers: list[str] = []
    for persona in (owner, member):
        async def send(method: str, url: str, body: Any = None, **kwargs: Any):
            if method != "GET" or body is not None:
                _deny("h1_one_use_identity_request_invalid")
            omit_credentials = kwargs.get("omit_credentials") is True
            await pacer.before_request()
            if airtable:
                return await read_airtable_research_identity(
                    transport=transport, persona_id=persona.persona_id,
                    session_id=sessions[persona.persona_id], identity_url=identity_url,
                    researcher_username=username, omit_credentials=omit_credentials,
                    authorize_request=authorize_airtable,
                )
            observed = await transport.send_bound(
                persona.persona_id, sessions[persona.persona_id],
                ReplayRequest(
                    method="GET", url=url, body=None,
                    headers=dict(kwargs.get("headers") or {}),
                    max_response_chars=(1024 if omit_credentials else 32_768),
                    redirect_mode="manual",
                ),
                omit_credentials=omit_credentials,
                provisioned_identity_verification=True,
            )
            if (
                observed.persona != persona.persona_id
                or observed.session_id != sessions[persona.persona_id]
                or observed.auth_mode != (
                    "provisioned_anonymous_cookie_omit" if omit_credentials
                    else "provisioned_cookie_only"
                )
                or observed.response.body_truncated
            ):
                _deny("h1_one_use_identity_native_binding_invalid")
            return observed.response.status, observed.response.body

        executor = PolicyExecutor(send, policy, ProvenanceSink())
        action = CandidateAction(
            "GET", identity_url, hint=SAFE_READ,
            actor_persona_id=persona.persona_id,
            target_owner_persona_id=persona.persona_id,
            target_is_researcher_owned=True, expected_side_effect="none",
            proof_goal="verify_h1_native_account_identity",
        )
        try:
            anonymous_status, anonymous_body = await executor.send_action(
                action, headers={}, omit_credentials=True,
            )
        except Exception as exc:
            raise H1OneUseExemplarDenied("h1_one_use_identity_unavailable") from exc
        if (not expected_airtable_control(anonymous_status, anonymous_body)
                if airtable else anonymous_status not in {401, 403}):
            _deny("h1_one_use_identity_public_or_unproven")
        try:
            status, body = await executor.send_action(action, headers={})
        except Exception as exc:
            raise H1OneUseExemplarDenied("h1_one_use_identity_unavailable") from exc
        if airtable:
            email = verified_airtable_email(body) if status == 200 and type(body) is str else None
            if email is None or not hmac.compare_digest(
                    email.strip().casefold().encode(), persona.email.strip().casefold().encode()):
                _deny("h1_one_use_identity_unavailable")
            pointers.append(AIRTABLE_RESEARCH_EMAIL_POINTER)
        else:
            if status != 200 or type(body) is not str or len(body) > 32_768:
                _deny("h1_one_use_identity_unavailable")
            pointers.append(_json_identity_pointer(body, persona.email))
    if pointers[0] != pointers[1]:
        _deny("h1_one_use_identity_pointer_changed")
    return pointers[0]


def _discovery_sources(
    ledger: ValueLineageLedger, candidate_id: str, owner_id: str,
    member_id: str,
) -> tuple[str, str, str]:
    try:
        candidate = next(item for item in ledger.artifact_candidates
                         if item.candidate_id == candidate_id)
        required = ledger.artifact_required_sources(candidate)
    except (StopIteration, RehydrationDenied) as exc:
        raise H1OneUseExemplarDenied("h1_one_use_candidate_unavailable") from exc
    if (
        len(required) != 3
        or required[-2:] != (candidate.producer_source_ref, candidate.consumer_source_ref)
    ):
        _deny("h1_one_use_discovery_chain_ambiguous")
    a_ref = required[0]
    observations = {item.source_ref: item for item in ledger.observations}
    a_obs = observations[a_ref]
    issue_obs = observations[candidate.producer_source_ref]
    first_obs = observations[candidate.consumer_source_ref]
    if (
        not a_obs.record_index < issue_obs.record_index < first_obs.record_index
        or a_obs.world_ref != stable_hash("world", owner_id)
        or issue_obs.world_ref != stable_hash("world", owner_id)
        or first_obs.world_ref != stable_hash("world", member_id)
    ):
        _deny("h1_one_use_discovery_actor_invalid")
    creation = ledger._record(a_ref)
    issue = ledger._record(candidate.producer_source_ref)
    first = ledger._record(candidate.consumer_source_ref)
    if (
        creation.get("method") != "POST"
        or creation.get("response_status") != 201
        or issue.get("method") != "POST"
        or issue.get("response_status") != 201
        or first.get("method") != "GET"
        or first.get("response_status") != 200
    ):
        _deny("h1_one_use_discovery_status_invalid")
    creations = [
        item for item in ledger.observations
        if a_obs.record_index <= item.record_index < issue_obs.record_index
        and item.world_ref == stable_hash("world", owner_id)
        and (record := ledger._record(item.source_ref)).get("method") == "POST"
        and record.get("url") == creation.get("url")
        and record.get("response_status") == 201
    ]
    if len(creations) != 2 or creations[0].source_ref != a_ref:
        _deny("h1_one_use_creation_ambiguous")
    return a_ref, creations[1].source_ref, candidate.consumer_source_ref


async def _context(
    *, envelope_id: str, h1_program_handle: str, identity_url: str,
    owner_persona_id: str, member_persona_id: str,
    expected_review_digest: str | None = None,
):
    if owner_persona_id == member_persona_id:
        _deny("h1_one_use_distinct_accounts_required")
    envelope = get_envelope(envelope_id)
    vault = PersonaVault()
    owner = vault.get_persona(owner_persona_id)
    member = vault.get_persona(member_persona_id)
    if envelope is None or owner is None or member is None:
        _deny("h1_one_use_context_unavailable")
    client = HackerOneClient()
    if envelope.researcher_identity != client.credential_username():
        _deny("h1_one_use_researcher_identity_mismatch")
    snapshot = fetch_h1_active_snapshot(
        client, handle=h1_program_handle, target_url=identity_url,
    )
    _unrestricted_observation_origin(snapshot)
    admission = snapshot.admit(envelope, expected_review_digest=expected_review_digest)
    origin = snapshot.target_origin
    if (
        envelope.authorized_origins != [origin]
        or not _exact_url(identity_url, origin)
        or not admission.allows(identity_url)
        or envelope.h1_capture_urls_by_origin_and_persona
    ):
        _deny("h1_one_use_exact_origin_or_identity_scope_invalid")
    envelope.authorize_action(target_origin=origin, workflow=ONE_USE_ARTIFACT_WORKFLOW)
    provisioned = envelope.provisioned_persona_ids_by_origin.get(origin, ())
    if (
        envelope.max_accounts_per_service < 2
        or owner.persona_id not in provisioned
        or member.persona_id not in provisioned
        or not owner.email or not member.email
        or owner.email.strip().casefold() == member.email.strip().casefold()
    ):
        _deny("h1_one_use_provisioned_accounts_required")
    owner_binding = await driver.persona_session_binding(owner.persona_id)
    member_binding = await driver.persona_session_binding(member.persona_id)
    if (
        owner_binding.session_id == member_binding.session_id
        or not _exact_url(owner_binding.current_url, origin)
        or not _exact_url(member_binding.current_url, origin)
    ):
        _deny("h1_one_use_native_sessions_invalid")
    sessions = {
        owner.persona_id: owner_binding.session_id,
        member.persona_id: member_binding.session_id,
    }
    return envelope, snapshot, admission, owner, member, sessions


def _scope_records(records: tuple[dict[str, Any], ...] | list[dict[str, Any]],
                   admission: Any) -> None:
    if not records or len(records) > 128:
        _deny("h1_one_use_records_unavailable_or_excessive")
    try:
        size = len(json.dumps(records, allow_nan=False).encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise H1OneUseExemplarDenied("h1_one_use_records_invalid") from exc
    if size > _MAX_EXEMPLAR_BYTES:
        _deny("h1_one_use_records_limit_exceeded")
    for record in records:
        url = record.get("url")
        if (
            type(url) is not str or not admission.allows(url)
            or type(record.get("response_status")) is not int
            or record.get("transport_state", "target_response") != "target_response"
            or any(bool(record.get(key)) for key in (
                "request_truncated", "request_body_truncated",
                "response_truncated", "response_body_truncated",
            ))
        ):
            _deny("h1_one_use_records_scope_or_integrity_invalid")


def _session_summary(session: _ExemplarSession) -> dict[str, Any]:
    index = len(session.phase_refs)
    return {
        "session_ref": session.session_ref,
        "status": "capturing" if index < 10 else "ready_for_fresh_capture",
        "phase_index": index,
        "next_phase": _PHASE_LABELS[index] if index < 10 else None,
        "next_actor": _PHASE_ROLES[index] if index < 10 else None,
        "capture_live": session.phase_live,
        "expires_in_seconds": max(0, int(session.started_at + _SESSION_TTL - time.monotonic())),
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.post("/h1-one-use-exemplar-start")
async def start_h1_one_use_exemplar(
    req: StartH1OneUseExemplarRequest, response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    try:
        envelope, snapshot, admission, owner, member, sessions = await _context(
            envelope_id=req.envelope_id,
            h1_program_handle=req.h1_program_handle,
            identity_url=req.identity_url,
            owner_persona_id=req.owner_persona_id,
            member_persona_id=req.member_persona_id,
        )
        loaded = load_native_ordered_capture(
            req.exemplar_capture_ref,
            expected_target_origin=snapshot.target_origin,
            expected_source_persona_id=owner.persona_id,
            expected_peer_persona_id=member.persona_id,
            expected_envelope_id=envelope.envelope_id,
            expected_envelope_signature=envelope.attestation_signature,
            expected_source_session_id=sessions[owner.persona_id],
            expected_peer_session_id=sessions[member.persona_id],
        )
        if req.exemplar_candidate_id not in loaded.candidate_ids:
            _deny("h1_one_use_candidate_unavailable")
        _scope_records(loaded.ordered_records, admission)
        a_ref, b_ref, first_ref = _discovery_sources(
            loaded.ledger(), req.exemplar_candidate_id,
            owner.persona_id, member.persona_id,
        )
        identity_pointer = await _identity_pointer(
            identity_url=req.identity_url, origin=snapshot.target_origin,
            admission=admission, owner=owner, member=member,
            sessions=sessions,
        )
        async with _LOCK:
            _purge_sessions()
            if len(_SESSIONS) >= _MAX_SESSIONS:
                _deny("h1_one_use_session_capacity_exceeded")
            session_ref = stable_hash("h1_one_use_exemplar_session", {
                "nonce": secrets.token_hex(16),
                "capture_ref": loaded.capture_ref,
                "candidate_id": req.exemplar_candidate_id,
                "envelope_signature": envelope.attestation_signature,
                "h1_review_digest": snapshot.review_digest,
            })
            session = _ExemplarSession(
                session_ref=session_ref,
                exemplar_capture_ref=loaded.capture_ref,
                envelope_id=envelope.envelope_id,
                envelope_signature=envelope.attestation_signature,
                h1_program_handle=snapshot.handle,
                h1_review_digest=snapshot.review_digest,
                target_origin=snapshot.target_origin,
                identity_url=req.identity_url,
                identity_email_pointer=identity_pointer,
                owner_persona_id=owner.persona_id,
                member_persona_id=member.persona_id,
                owner_session_id=sessions[owner.persona_id],
                member_session_id=sessions[member.persona_id],
                member_email=member.email,
                exemplar_candidate_id=req.exemplar_candidate_id,
                exemplar_a_source_ref=a_ref,
                exemplar_b_source_ref=b_ref,
                exemplar_first_use_source_ref=first_ref,
                records=list(loaded.ordered_records),
                started_at=time.monotonic(),
            )
            _SESSIONS[session_ref] = session
            return _session_summary(session)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, (
            H1OneUseExemplarDenied, H1ActiveAdmissionError, NativeCaptureStoreError,
        )) else "h1_one_use_exemplar_start_denied"
        raise HTTPException(status_code=409, detail=reason) from exc


@router.get("/h1-one-use-exemplar/{session_ref}/status")
async def h1_one_use_exemplar_status(
    session_ref: str, _: None = Depends(_operator_token),
) -> dict[str, Any]:
    try:
        return _session_summary(_get_session(session_ref))
    except H1OneUseExemplarDenied as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/h1-one-use-exemplar-observe-phase")
async def observe_h1_one_use_phase(
    req: ObserveH1OneUsePhaseRequest, response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    async with _LOCK:
        try:
            session = _get_session(req.session_ref)
            index = len(session.phase_refs)
            if index != req.phase_index or index >= 10 or session.phase_live:
                _deny("h1_one_use_phase_order_invalid")
            envelope, snapshot, admission, _, _, sessions = await _context(
                envelope_id=session.envelope_id,
                h1_program_handle=session.h1_program_handle,
                identity_url=session.identity_url,
                owner_persona_id=session.owner_persona_id,
                member_persona_id=session.member_persona_id,
                expected_review_digest=session.h1_review_digest,
            )
            if (
                envelope.attestation_signature != session.envelope_signature
                or snapshot.target_origin != session.target_origin
                or sessions[session.owner_persona_id] != session.owner_session_id
                or sessions[session.member_persona_id] != session.member_session_id
            ):
                _deny("h1_one_use_phase_binding_changed")
            role = _PHASE_ROLES[index]
            persona_id = session.owner_persona_id if role == "owner" else session.member_persona_id
            binding = await driver.persona_session_binding(persona_id)
            if not admission.allows(binding.current_url):
                _deny("h1_one_use_phase_window_out_of_scope")
            try:
                artifact = await driver.capture_persona_observation(
                    target_url=binding.current_url, persona_id=persona_id,
                    dwell_seconds=req.dwell_seconds,
                    on_started=lambda: setattr(session, "phase_live", True),
                )
            finally:
                session.phase_live = False
            if (
                artifact.persona_id != persona_id
                or artifact.session_id != sessions[persona_id]
                or artifact.limit_reached
                or len(artifact.records) != 1
            ):
                _deny("h1_one_use_phase_capture_ambiguous")
            _scope_records(artifact.records, admission)
            record = artifact.records[0]
            if (
                record.get("action") != "network_capture"
                or record.get("type") != "fetch"
                or record.get("method") not in _PHASE_METHODS[index]
                or record.get("response_status") not in _PHASE_STATUSES[index]
            ):
                _deny("h1_one_use_phase_operation_invalid")
            copied = dict(record)
            copied["id"] = stable_hash("h1_one_use_phase_record", {
                "session_ref": session.session_ref,
                "phase_index": index,
                "native_record_id": record.get("id"),
            })
            source_ref = stable_hash("source_ref", copied["id"])
            session.attestations.append(NativePhaseAttestation(
                source_ref=source_ref,
                record_index=len(session.records),
                actor_persona_id=persona_id,
                native_session_id=sessions[persona_id],
            ))
            session.phase_refs.append(source_ref)
            session.records.append(copied)
            _scope_records(session.records, admission)
            return _session_summary(session)
        except Exception as exc:
            session = _SESSIONS.get(req.session_ref)
            if session is not None:
                session.phase_live = False
            reason = str(exc) if isinstance(exc, (
                H1OneUseExemplarDenied, H1ActiveAdmissionError,
            )) else "h1_one_use_phase_capture_denied"
            raise HTTPException(status_code=409, detail=reason) from exc


@router.post("/h1-one-use-exemplar-finish")
async def finish_h1_one_use_exemplar(
    req: FinishH1OneUseExemplarRequest, response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    async with _LOCK:
        try:
            session = _get_session(req.session_ref)
            if len(session.phase_refs) != 10 or session.phase_live:
                _deny("h1_one_use_exemplar_phase_set_incomplete")
            envelope, snapshot, admission, _, member, sessions = await _context(
                envelope_id=session.envelope_id,
                h1_program_handle=session.h1_program_handle,
                identity_url=session.identity_url,
                owner_persona_id=session.owner_persona_id,
                member_persona_id=session.member_persona_id,
                expected_review_digest=session.h1_review_digest,
            )
            if (
                envelope.attestation_signature != session.envelope_signature
                or snapshot.target_origin != session.target_origin
                or sessions[session.owner_persona_id] != session.owner_session_id
                or sessions[session.member_persona_id] != session.member_session_id
                or req.fresh_capture_ref == session.exemplar_capture_ref
            ):
                _deny("h1_one_use_exemplar_binding_changed")
            _scope_records(session.records, admission)
            fresh = load_native_ordered_capture(
                req.fresh_capture_ref,
                expected_target_origin=session.target_origin,
                expected_source_persona_id=session.owner_persona_id,
                expected_peer_persona_id=session.member_persona_id,
                expected_envelope_id=envelope.envelope_id,
                expected_envelope_signature=envelope.attestation_signature,
                expected_source_session_id=session.owner_session_id,
                expected_peer_session_id=session.member_session_id,
            )
            _scope_records(fresh.ordered_records, admission)
            fresh_a, fresh_b, _ = _discovery_sources(
                fresh.ledger(), req.fresh_candidate_id,
                session.owner_persona_id, session.member_persona_id,
            )
            owner = PersonaVault().get_persona(session.owner_persona_id)
            if owner is None:
                _deny("h1_one_use_owner_unavailable")
            pointer = await _identity_pointer(
                identity_url=session.identity_url,
                origin=session.target_origin, admission=admission,
                owner=owner, member=member, sessions=sessions,
            )
            if pointer != session.identity_email_pointer:
                _deny("h1_one_use_identity_pointer_changed")
            ledger = ValueLineageLedger(session.records)
            proposal = compile_one_use_exemplar_profile(
                exemplar_records=session.records,
                exemplar_capture_digest=ledger.capture_digest,
                exemplar_owner_persona_id=session.owner_persona_id,
                exemplar_member_persona_id=session.member_persona_id,
                exemplar_owner_session_id=session.owner_session_id,
                exemplar_member_session_id=session.member_session_id,
                exemplar_member_email=session.member_email,
                phase_attestations=tuple(session.attestations),
                fresh_capture=fresh,
                fresh_candidate_id=req.fresh_candidate_id,
                fresh_owner_persona_id=session.owner_persona_id,
                fresh_member_persona_id=session.member_persona_id,
                fresh_member_email=member.email,
                selection=OneUseExemplarSelection(
                    exemplar_candidate_id=session.exemplar_candidate_id,
                    exemplar_creation_a_source_ref=session.exemplar_a_source_ref,
                    exemplar_creation_b_source_ref=session.exemplar_b_source_ref,
                    exemplar_first_use_source_ref=session.exemplar_first_use_source_ref,
                    fresh_creation_a_source_ref=fresh_a,
                    fresh_creation_b_source_ref=fresh_b,
                    phase_source_refs=tuple(session.phase_refs),
                ),
            )
            profile = proposal.private_profile()
            profile["identity_response_format"] = (
                AIRTABLE_RESEARCH_IDENTITY_FORMAT if airtable_research_identity_context(
                    origin=session.target_origin, identity_url=session.identity_url,
                    handle=session.h1_program_handle,
                ) else "json_email"
            )
            profile["identity_email_pointer"] = session.identity_email_pointer
            profile["h1_min_request_interval_seconds"] = 1.0
            profile_ref = OneUseArtifactProfileInput.model_validate(profile).reference()
            del _SESSIONS[session.session_ref]
            return {
                "status": "proposed", "proposal": proposal.summary(),
                "profile": profile, "profile_ref": profile_ref,
                "capture_ref": fresh.capture_ref,
                "candidate_id": req.fresh_candidate_id,
                "identity_url": session.identity_url,
                "h1_program_handle": session.h1_program_handle,
                "review_expires_at": datetime.fromtimestamp(
                    time.time() + 14 * 60, timezone.utc,
                ).isoformat(),
                "fresh_owned_state_retained": True,
                "fresh_cleanup_required_if_abandoned": True,
                "executable": False,
                "finding_authority": False,
                "promotion_authority": False,
            }
        except Exception as exc:
            reason = str(exc) if isinstance(exc, (
                H1OneUseExemplarDenied, H1ActiveAdmissionError,
                NativeCaptureStoreError, OneUseExemplarDenied,
            )) else "h1_one_use_exemplar_finish_denied"
            raise HTTPException(status_code=409, detail=reason) from exc


@router.post("/h1-one-use-exemplar-cancel")
async def cancel_h1_one_use_exemplar(
    req: CancelH1OneUseExemplarRequest,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    async with _LOCK:
        session = _SESSIONS.get(req.session_ref)
        if session is None or session.phase_live:
            raise HTTPException(status_code=409, detail="h1_one_use_exemplar_session_unavailable")
        del _SESSIONS[req.session_ref]
        return {"status": "canceled", "executable": False}
