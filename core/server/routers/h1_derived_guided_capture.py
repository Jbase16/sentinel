"""Guided owner→member H1 capture for a complete synthetic artifact chain.

Public requests observe ordinary operator actions in bound native windows.
The production recorded-research coordinator can attach a private, reviewed
action callback, awaited only after capture starts. Public input cannot supply
that callback. Only a complete private three-source capture reaches the store.
"""

from __future__ import annotations

import asyncio
import copy
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator

from core.behavior.active import CONTROLLED_WORKFLOW
from core.behavior.derived_artifact_experiment import DERIVED_ARTIFACT_WORKFLOW
from core.behavior.lineage import ValueLineageLedger
from core.behavior.native_artifact_lineage import prepare_native_ordered_artifact_leads
from core.behavior.native_capture_store import (
    LoadedNativeOrderedCapture,
    NativeCaptureStoreError,
    remember_native_ordered_capture,
    claim_native_ordered_capture_operation,
    discard_native_ordered_capture,
    release_native_ordered_capture_operation,
)
from core.behavior.native_scan_lead_store import (
    H1NativeScanLead,
    H1NativeScanLeadDenied,
    bind_guided_completion,
    h1_operation_shape_ref,
    load_h1_scan_lead,
    h1_initial_guided_receipt_input,
    persist_h1_initial_scan_lead_manifest,
)
from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    BehavioralReceiptStore, ReceiptStoreError, redacted_receipt_context, request_fingerprint,
)
from core.server.h1_initial_scan_source import validate_h1_initial_scan_source
from core.server.h1_initial_cleanup import require_initial_cleanup
from core.bounty.h1_active_admission import H1ActiveAdmissionError, fetch_h1_active_snapshot
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_client import HackerOneClient
from core.data.h1_owned_cleanup_obligations import (
    H1OwnedCleanupObligationDenied,
    H1_OWNED_CLEANUP_OBLIGATIONS,
)
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.foundry.vault import PersonaVault
from core.server.h1_account_sources import (
    H1AccountSourceDenied, checked_h1_account_sessions,
)
from core.server.routers import driver
from core.server.routers.derived_artifact import _exact_url
from core.server.routers.h1_derived_exemplar import H1DerivedExemplarDenied, _discovery
from core.server.routers.h1_one_use_exemplar import (
    H1OneUseExemplarDenied,
    _identity_pointer,
    _scope_records,
    _unrestricted_observation_origin,
)
from core.server.routers.val_derived_exemplar import _operator_token


router = APIRouter(tags=["foundry"])
_PHASE_ROLES = ("owner", "owner", "member")
_PHASE_LABELS = ("create_synthetic_resource", "produce_derived_handle", "member_baseline_read")
_PHASE_METHODS = (frozenset({"POST"}), frozenset({"GET", "POST"}), frozenset({"GET"}))
CaptureRole = Literal[
    "secure_exemplar", "vulnerable_exemplar", "fresh_for_experiment",
    "initial_scan_lead",
]
_SESSION_TTL_SECONDS = 14 * 60
_START_TTL_SECONDS = 15 * 60
_MAX_SESSIONS = 4
_MAX_STARTS = 32
_STARTED: dict[str, float] = {}
_SESSIONS: dict[str, _GuidedCaptureSession] = {}
_LOCK = asyncio.Lock()


class H1GuidedCaptureDenied(ValueError):
    """The reviewed scope, native account, or exact capture is unavailable."""


class H1GuidedOriginalScanLead(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    )
    capture_ref: str = Field(pattern=r"^native_ordered_capture:[0-9a-f]{64}$")
    candidate_id: str = Field(pattern=r"^artifact_lineage_candidate:[0-9a-f]{64}$")


class StartH1GuidedCaptureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    capture_role: CaptureRole
    h1_program_handle: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$", max_length=128)
    identity_url: str = Field(min_length=8, max_length=4096)
    owner_persona_id: str = Field(min_length=1, max_length=512)
    member_persona_id: str = Field(min_length=1, max_length=512)
    original_scan_lead: H1GuidedOriginalScanLead | None = None
    source_scan_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
    source_scan_envelope_id: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    source_peer_target_url: str | None = Field(default=None, min_length=8, max_length=4096)

    @model_validator(mode="after")
    def validate_initial_source(self):
        if self.capture_role == "initial_scan_lead":
            if (self.source_scan_id is None or self.source_scan_envelope_id is None
                    or self.original_scan_lead is not None
                    or self.source_scan_envelope_id == self.envelope_id):
                raise ValueError("initial_scan_lead requires original scan and fresh guided authority")
        elif any(value is not None for value in (
            self.source_scan_id, self.source_scan_envelope_id, self.source_peer_target_url,
        )):
            raise ValueError("source scan fields require initial_scan_lead role")
        return self


class ObserveH1GuidedCaptureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_ref: str = Field(pattern=r"^h1_guided_artifact_session:[0-9a-f]{64}$")
    phase_index: int = Field(strict=True, ge=0, le=2)
    dwell_seconds: float = Field(default=10.0, strict=True, ge=0.1, le=30.0)
    _recorded_action: Callable[[], Awaitable[None]] | None = PrivateAttr(default=None)


class FinishH1GuidedCaptureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_ref: str = Field(pattern=r"^h1_guided_artifact_session:[0-9a-f]{64}$")


class CancelH1GuidedCaptureRequest(FinishH1GuidedCaptureRequest):
    pass


@dataclass(repr=False)
class _GuidedCaptureSession:
    session_ref: str
    capture_role: CaptureRole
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
    original_scan_lead: H1GuidedOriginalScanLead | None = None
    lead_manifest_digest: str | None = None
    lead_shape_ref: str | None = None
    source_scan_id: str | None = None
    source_scan_envelope_id: str | None = None
    source_peer_target_url: str | None = None
    initial_source: dict[str, Any] | None = None
    records: list[dict[str, Any]] = field(default_factory=list, repr=False)
    attempted_phases: set[int] = field(default_factory=set)
    started_at: float = 0.0
    phase_live: bool = False
    finish_attempted: bool = False
    attempted_capture_ref: str | None = None
    attempted_candidate_id: str | None = None
    cleanup_obligation_ref: str | None = None
    capture_retained_at_finish_attempt: bool = False

    def __repr__(self) -> str:
        return f"_GuidedCaptureSession({self.session_ref!r}, records=REDACTED)"


def _deny(reason: str) -> None:
    raise H1GuidedCaptureDenied(reason)


def _purge() -> None:
    now = time.monotonic()
    for ref, session in tuple(_SESSIONS.items()):
        if session.started_at + _SESSION_TTL_SECONDS <= now and not session.phase_live:
            del _SESSIONS[ref]
    for key, expires_at in tuple(_STARTED.items()):
        if expires_at <= now:
            del _STARTED[key]


def _load_scan_lead(
    *, ref: H1GuidedOriginalScanLead | None, snapshot: Any,
    owner: Any, member: Any, sessions: dict[str, str],
) -> H1NativeScanLead | None:
    if ref is None:
        return None
    return load_h1_scan_lead(
        scan_id=ref.scan_id,
        capture_ref=ref.capture_ref,
        candidate_id=ref.candidate_id,
        expected_program_handle=snapshot.handle,
        expected_review_digest=snapshot.review_digest,
        expected_target_origin=snapshot.target_origin,
        expected_source_persona_id=owner.persona_id,
        expected_peer_persona_id=member.persona_id,
        expected_source_session_id=sessions[owner.persona_id],
        expected_peer_session_id=sessions[member.persona_id],
    )


async def _session_scan_lead(
    session: _GuidedCaptureSession, *, snapshot: Any, owner: Any,
    member: Any, sessions: dict[str, str],
) -> H1NativeScanLead | None:
    lead = _load_scan_lead(
        ref=session.original_scan_lead, snapshot=snapshot,
        owner=owner, member=member, sessions=sessions,
    )
    if lead is not None and (
        lead.lead_manifest_digest != session.lead_manifest_digest
        or lead.shape_ref != session.lead_shape_ref
    ):
        _deny("h1_guided_scan_lead_changed")
    await require_initial_cleanup(lead)
    return lead


async def _recheck_initial_source(
    session: _GuidedCaptureSession, *, snapshot: Any, sessions: dict[str, str],
) -> None:
    if session.capture_role != "initial_scan_lead":
        return
    current = await validate_h1_initial_scan_source(
        scan_id=session.source_scan_id,
        scan_envelope_id=session.source_scan_envelope_id,
        peer_target_url=session.source_peer_target_url, snapshot=snapshot,
        owner_persona_id=session.owner_persona_id,
        member_persona_id=session.member_persona_id, sessions=sessions,
    )
    if current != session.initial_source:
        _deny("h1_guided_initial_scan_changed")


async def _context(
    *, envelope_id: str, capture_role: CaptureRole,
    h1_program_handle: str, identity_url: str,
    owner_persona_id: str, member_persona_id: str,
    expected_review_digest: str | None = None,
):
    if owner_persona_id == member_persona_id:
        _deny("h1_guided_distinct_accounts_required")
    envelope = get_envelope(envelope_id)
    vault = PersonaVault()
    owner = vault.get_persona(owner_persona_id)
    member = vault.get_persona(member_persona_id)
    if envelope is None or owner is None or member is None:
        _deny("h1_guided_context_unavailable")
    client = HackerOneClient()
    if envelope.researcher_identity != client.credential_username():
        _deny("h1_guided_researcher_identity_mismatch")
    snapshot = fetch_h1_active_snapshot(
        client, handle=h1_program_handle, target_url=identity_url,
    )
    if required_per_request_header(
        snapshot.program.policy, target_url=identity_url,
    ) is not None:
        _deny("h1_native_per_request_attribution_unavailable")
    _unrestricted_observation_origin(snapshot)
    admission = snapshot.admit(envelope, expected_review_digest=expected_review_digest)
    origin = snapshot.target_origin
    required_workflows = (
        {CONTROLLED_WORKFLOW} if capture_role != "fresh_for_experiment"
        else {CONTROLLED_WORKFLOW, DERIVED_ARTIFACT_WORKFLOW}
    )
    if (
        envelope.authorized_origins != [origin]
        or not _exact_url(identity_url, origin)
        or not admission.allows(identity_url)
        or envelope.h1_capture_urls_by_origin_and_persona
        or len(envelope.allowed_workflows) != len(required_workflows)
        or set(envelope.allowed_workflows) != required_workflows
    ):
        _deny("h1_guided_role_origin_or_identity_scope_invalid")
    envelope.authorize_action(target_origin=origin, workflow=CONTROLLED_WORKFLOW)
    try:
        signup_sessions = await checked_h1_account_sessions(
            envelope, target_origin=origin, target_handle=h1_program_handle,
            personas=(owner, member), vault=vault,
        )
    except H1AccountSourceDenied as exc:
        _deny(str(exc))
    owner_binding = await driver.persona_session_binding(owner.persona_id)
    member_binding = await driver.persona_session_binding(member.persona_id)
    if (
        owner_binding.session_id == member_binding.session_id
        or (signup_sessions[owner.persona_id] is not None
            and owner_binding.session_id != signup_sessions[owner.persona_id])
        or (signup_sessions[member.persona_id] is not None
            and member_binding.session_id != signup_sessions[member.persona_id])
        or not _exact_url(owner_binding.current_url, origin)
        or not _exact_url(member_binding.current_url, origin)
        or not admission.allows(owner_binding.current_url)
        or not admission.allows(member_binding.current_url)
    ):
        _deny("h1_guided_native_sessions_invalid")
    sessions = {
        owner.persona_id: owner_binding.session_id,
        member.persona_id: member_binding.session_id,
    }
    return envelope, snapshot, admission, owner, member, sessions


def _summary(session: _GuidedCaptureSession) -> dict[str, Any]:
    index = len(session.records)
    summary = {
        "session_ref": session.session_ref,
        "capture_role": session.capture_role,
        "status": (
            "terminal_finish_refused" if session.finish_attempted else
            "observing" if index < 3 else "ready_to_retain"
        ),
        "phase_index": index,
        "next_phase": _PHASE_LABELS[index] if index < 3 and not session.finish_attempted else None,
        "next_actor": _PHASE_ROLES[index] if index < 3 and not session.finish_attempted else None,
        "capture_live": session.phase_live,
        "expires_in_seconds": max(0, int(
            session.started_at + _SESSION_TTL_SECONDS - time.monotonic()
        )),
        "owned_cleanup_required_if_abandoned": True,
        "cleanup_obligation_ref": session.cleanup_obligation_ref,
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
    }
    if session.source_scan_id is not None:
        summary["source_scan_id"] = session.source_scan_id
        summary["source_scan_envelope_id"] = session.source_scan_envelope_id
    if session.original_scan_lead is not None:
        summary["original_scan_lead"] = session.original_scan_lead.model_dump()
        summary["lead_manifest_digest"] = session.lead_manifest_digest
    if session.finish_attempted:
        summary.update({
            "attempted_capture_ref": session.attempted_capture_ref,
            "attempted_candidate_id": session.attempted_candidate_id,
            "manual_owner_cleanup_required": True,
            "manual_independent_retirement_verification_required": True,
            "cleanup_verified": False,
            "capture_retained_at_finish_attempt": session.capture_retained_at_finish_attempt,
        })
    return summary


@router.post("/h1-derived-guided-capture-start")
async def start_h1_derived_guided_capture(
    req: StartH1GuidedCaptureRequest, response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    try:
        envelope, snapshot, admission, owner, member, sessions = await _context(
            envelope_id=req.envelope_id,
            capture_role=req.capture_role,
            h1_program_handle=req.h1_program_handle,
            identity_url=req.identity_url,
            owner_persona_id=req.owner_persona_id,
            member_persona_id=req.member_persona_id,
        )
        initial_source = None
        if req.capture_role == "initial_scan_lead":
            initial_source = await validate_h1_initial_scan_source(
                scan_id=req.source_scan_id,
                scan_envelope_id=req.source_scan_envelope_id,
                peer_target_url=req.source_peer_target_url, snapshot=snapshot,
                owner_persona_id=owner.persona_id, member_persona_id=member.persona_id,
                sessions=sessions,
            )
            if await H1_OWNED_CLEANUP_OBLIGATIONS.get_for_source_scan(req.source_scan_id) is not None:
                _deny("h1_guided_initial_scan_already_attempted")
        lead = _load_scan_lead(
            ref=req.original_scan_lead, snapshot=snapshot,
            owner=owner, member=member, sessions=sessions,
        )
        await require_initial_cleanup(lead)
        async with _LOCK:
            _purge()
            if len(_SESSIONS) >= _MAX_SESSIONS or len(_STARTED) >= _MAX_STARTS:
                _deny("h1_guided_session_capacity_exceeded")
            start_key = stable_hash("h1_guided_artifact_start", {
                "capture_role": req.capture_role,
                "envelope_signature": envelope.attestation_signature,
                "target_origin": snapshot.target_origin,
                "owner_persona_id": owner.persona_id,
                "member_persona_id": member.persona_id,
            })
            if start_key in _STARTED:
                _deny("h1_guided_capture_already_started")
            driver.ensure_capture_available()
            _STARTED[start_key] = time.monotonic() + _START_TTL_SECONDS
            pointer = await _identity_pointer(
                identity_url=req.identity_url, origin=snapshot.target_origin,
                admission=admission, owner=owner, member=member, sessions=sessions,
            )
            session_ref = stable_hash("h1_guided_artifact_session", {
                "nonce": secrets.token_hex(16),
                "capture_role": req.capture_role,
                "envelope_signature": envelope.attestation_signature,
                "h1_review_digest": snapshot.review_digest,
                "owner_session_id": sessions[owner.persona_id],
                "member_session_id": sessions[member.persona_id],
            })
            session = _GuidedCaptureSession(
                session_ref=session_ref,
                capture_role=req.capture_role,
                envelope_id=envelope.envelope_id,
                envelope_signature=envelope.attestation_signature,
                h1_program_handle=snapshot.handle,
                h1_review_digest=snapshot.review_digest,
                target_origin=snapshot.target_origin,
                identity_url=req.identity_url,
                identity_email_pointer=pointer,
                owner_persona_id=owner.persona_id,
                member_persona_id=member.persona_id,
                owner_session_id=sessions[owner.persona_id],
                member_session_id=sessions[member.persona_id],
                original_scan_lead=req.original_scan_lead,
                lead_manifest_digest=(lead.lead_manifest_digest if lead is not None else None),
                lead_shape_ref=(lead.shape_ref if lead is not None else None),
                source_scan_id=req.source_scan_id,
                source_scan_envelope_id=req.source_scan_envelope_id,
                source_peer_target_url=req.source_peer_target_url,
                initial_source=initial_source,
                started_at=time.monotonic(),
            )
            _SESSIONS[session_ref] = session
            return _summary(session)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, (
            H1GuidedCaptureDenied, H1OneUseExemplarDenied,
            H1ActiveAdmissionError, AuthorizationDenied, H1NativeScanLeadDenied,
            NativeCaptureStoreError, ReceiptStoreError, H1OwnedCleanupObligationDenied,
        )) else "h1_guided_start_denied"
        raise HTTPException(status_code=409, detail=reason) from exc


@router.get("/h1-derived-guided-capture/{session_ref}/status")
async def h1_derived_guided_capture_status(
    session_ref: str, _: None = Depends(_operator_token),
) -> dict[str, Any]:
    async with _LOCK:
        _purge()
        session = _SESSIONS.get(session_ref)
        if session is None:
            raise HTTPException(status_code=409, detail="h1_guided_session_unavailable")
        return _summary(session)


@router.post("/h1-derived-guided-capture-observe-phase")
async def observe_h1_derived_guided_phase(
    req: ObserveH1GuidedCaptureRequest, response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    async with _LOCK:
        try:
            _purge()
            session = _SESSIONS.get(req.session_ref)
            if session is None or session.phase_live:
                _deny("h1_guided_session_unavailable")
            index = len(session.records)
            if index != req.phase_index or index >= 3 or index in session.attempted_phases:
                _deny("h1_guided_phase_order_invalid")
            envelope, snapshot, admission, owner, member, sessions = await _context(
                envelope_id=session.envelope_id,
                capture_role=session.capture_role,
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
                _deny("h1_guided_phase_binding_changed")
            await _recheck_initial_source(session, snapshot=snapshot, sessions=sessions)
            await _session_scan_lead(
                session, snapshot=snapshot,
                owner=owner, member=member, sessions=sessions,
            )
            role = _PHASE_ROLES[index]
            persona_id = session.owner_persona_id if role == "owner" else session.member_persona_id
            binding = await driver.persona_session_binding(persona_id)
            if not _exact_url(binding.current_url, session.target_origin) or not admission.allows(binding.current_url):
                _deny("h1_guided_phase_window_out_of_scope")
            if index == 0:
                session.cleanup_obligation_ref = await H1_OWNED_CLEANUP_OBLIGATIONS.open_obligation(
                    guided_session_ref=session.session_ref,
                    capture_role=session.capture_role,
                    h1_program_handle=session.h1_program_handle,
                    target_origin=session.target_origin,
                    owner_persona_id=session.owner_persona_id,
                    member_persona_id=session.member_persona_id,
                    h1_review_digest=session.h1_review_digest,
                    envelope_id=session.envelope_id,
                    **({"source_scan_id": session.source_scan_id}
                       if session.capture_role == "initial_scan_lead" else {}),
                )
            session.attempted_phases.add(index)
            async def recorded_started():
                session.phase_live = True
                await req._recorded_action()

            try:
                artifact = await driver.capture_persona_observation(
                    target_url=binding.current_url, persona_id=persona_id,
                    dwell_seconds=req.dwell_seconds,
                    on_started=(recorded_started if req._recorded_action is not None
                                else lambda: setattr(session, "phase_live", True)),
                )
            finally:
                session.phase_live = False
            if (
                artifact.persona_id != persona_id
                or artifact.session_id != sessions[persona_id]
                or artifact.limit_reached
                or len(artifact.records) != 1
            ):
                _deny("h1_guided_phase_capture_ambiguous")
            _scope_records(artifact.records, admission)
            record = artifact.records[0]
            if (
                record.get("action") != "network_capture"
                or record.get("type") != "fetch"
                or record.get("method") not in _PHASE_METHODS[index]
                or not 200 <= record.get("response_status", 0) < 300
            ):
                _deny("h1_guided_phase_operation_invalid")
            copied = copy.deepcopy(dict(record))
            copied["id"] = stable_hash("h1_guided_phase_record", {
                "session_ref": session.session_ref,
                "phase_index": index,
                "native_record_id": record.get("id"),
            })
            session.records.append(copied)
            _scope_records(session.records, admission)
            return _summary(session)
        except Exception as exc:
            session = _SESSIONS.get(req.session_ref)
            if session is not None:
                session.phase_live = False
            reason = str(exc) if isinstance(exc, (
                H1GuidedCaptureDenied, H1OneUseExemplarDenied,
                H1ActiveAdmissionError, AuthorizationDenied,
                H1OwnedCleanupObligationDenied, H1NativeScanLeadDenied,
                NativeCaptureStoreError, ReceiptStoreError,
            )) else "h1_guided_phase_capture_denied"
            raise HTTPException(status_code=409, detail=reason) from exc


@router.post("/h1-derived-guided-capture-finish")
async def finish_h1_derived_guided_capture(
    req: FinishH1GuidedCaptureRequest, response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    async with _LOCK:
        session: _GuidedCaptureSession | None = None
        initial_capture_operation: str | None = None
        try:
            _purge()
            session = _SESSIONS.get(req.session_ref)
            if (
                session is None or session.phase_live or session.finish_attempted
                or len(session.records) != 3
            ):
                _deny("h1_guided_phase_set_incomplete")
            envelope, snapshot, admission, owner, member, sessions = await _context(
                envelope_id=session.envelope_id,
                capture_role=session.capture_role,
                h1_program_handle=session.h1_program_handle,
                identity_url=session.identity_url,
                owner_persona_id=session.owner_persona_id,
                member_persona_id=session.member_persona_id,
                expected_review_digest=session.h1_review_digest,
            )
            if (
                envelope.attestation_signature != session.envelope_signature
                or snapshot.target_origin != session.target_origin
                or sessions[owner.persona_id] != session.owner_session_id
                or sessions[member.persona_id] != session.member_session_id
            ):
                _deny("h1_guided_finish_binding_changed")
            await _recheck_initial_source(session, snapshot=snapshot, sessions=sessions)
            lead = await _session_scan_lead(
                session, snapshot=snapshot,
                owner=owner, member=member, sessions=sessions,
            )
            _scope_records(session.records, admission)

            def allowed(url: str) -> bool:
                return _exact_url(url, session.target_origin) and admission.allows(url)

            prepared = prepare_native_ordered_artifact_leads(
                session.records[:2], session.records[2:],
                source_persona_id=owner.persona_id,
                peer_persona_id=member.persona_id,
                source_capture_persona_id=owner.persona_id,
                peer_capture_persona_id=member.persona_id,
                source_limit_reached=False, peer_limit_reached=False,
                scope_filter=allowed,
            )
            if prepared.summary.get("status") != "analyzed" or len(prepared.ordered_records) != 3:
                _deny("h1_guided_complete_capture_unavailable")
            ledger = ValueLineageLedger(prepared.ordered_records)
            loaded = LoadedNativeOrderedCapture(
                capture_ref=prepared.summary["capture_ref"],
                target_origin=session.target_origin,
                source_persona_id=owner.persona_id,
                peer_persona_id=member.persona_id,
                envelope_id=envelope.envelope_id,
                envelope_signature=envelope.attestation_signature,
                source_session_id=session.owner_session_id,
                peer_session_id=session.member_session_id,
                candidate_ids=tuple(item.candidate_id for item in ledger.artifact_candidates),
                ordered_records=tuple(prepared.ordered_records),
            )
            complete: list[str] = []
            for candidate in ledger.artifact_candidates:
                try:
                    _discovery(loaded, candidate.candidate_id, owner.persona_id, member.persona_id)
                except H1DerivedExemplarDenied:
                    continue
                complete.append(candidate.candidate_id)
            if (len(complete) != 1 or (
                session.capture_role == "initial_scan_lead"
                and len(ledger.artifact_candidates) != 1
            )):
                _deny("h1_guided_complete_candidate_not_unique")
            session.finish_attempted = True
            session.attempted_capture_ref = loaded.capture_ref
            session.attempted_candidate_id = complete[0]
            if lead is not None:
                candidate = next(
                    item for item in ledger.artifact_candidates
                    if item.candidate_id == complete[0]
                )
                if h1_operation_shape_ref(candidate) != lead.shape_ref:
                    _deny("h1_guided_scan_lead_shape_changed")
            pointer = await _identity_pointer(
                identity_url=session.identity_url, origin=session.target_origin,
                admission=admission, owner=owner, member=member, sessions=sessions,
            )
            if pointer != session.identity_email_pointer:
                _deny("h1_guided_identity_pointer_changed")
            # Journal the exact capture before making it available to an
            # exemplar or experiment caller. A failed write leaves no usable
            # private capture, so it cannot be treated as a legacy one.
            await H1_OWNED_CLEANUP_OBLIGATIONS.bind_capture(
                guided_session_ref=session.session_ref,
                capture_ref=loaded.capture_ref,
                candidate_id=complete[0],
            )
            if not remember_native_ordered_capture(
                prepared,
                target_origin=session.target_origin,
                source_persona_id=owner.persona_id,
                peer_persona_id=member.persona_id,
                envelope_id=envelope.envelope_id,
                envelope_signature=envelope.attestation_signature,
                source_session_id=session.owner_session_id,
                peer_session_id=session.member_session_id,
            ):
                _deny("h1_guided_private_capture_unavailable")
            session.capture_retained_at_finish_attempt = True
            if session.capture_role == "initial_scan_lead":
                initial_capture_operation = claim_native_ordered_capture_operation(loaded.capture_ref)
            initial_manifest = None
            if session.capture_role == "initial_scan_lead":
                candidate = loaded.select_candidate(complete[0])
                manifest_input = {
                    **session.initial_source,
                    "program_handle": session.h1_program_handle,
                    "review_digest": session.h1_review_digest,
                    "envelope_id": session.envelope_id,
                    "envelope_signature": session.envelope_signature,
                    "target_origin": session.target_origin,
                    "source_persona_id": session.owner_persona_id,
                    "peer_persona_id": session.member_persona_id,
                    "source_session_id": session.owner_session_id,
                    "peer_session_id": session.member_session_id,
                    "cleanup_obligation_ref": session.cleanup_obligation_ref,
                }
                receipt_input = dict(manifest_input)
                receipt_input.pop("scan_peer_target_url", None)
                receipt_input["scan_target_ref"] = stable_hash(
                    "h1_scan_target", receipt_input.pop("scan_target_url"),
                )
                receipt_input.update({
                    "capture_ref": loaded.capture_ref,
                    "candidate_id": complete[0],
                    "shape_ref": h1_operation_shape_ref(candidate),
                })
                fingerprint_input = h1_initial_guided_receipt_input(**receipt_input)
                fingerprint = request_fingerprint(fingerprint_input)
                receipt_store = BehavioralReceiptStore()
                reservation = receipt_store.reserve(
                    fingerprint, context=redacted_receipt_context(
                        target_origin=session.target_origin, envelope_id=session.envelope_id,
                        source_persona_id=session.owner_persona_id,
                        peer_persona_id=session.member_persona_id,
                    ),
                )
                if not reservation.created or reservation.reservation_token is None:
                    _deny("h1_guided_initial_receipt_replay")
                receipt = receipt_store.complete(
                    fingerprint, reservation_token=reservation.reservation_token,
                    outcome={
                        "kind": "h1_scan_guided_initial_witness",
                        "finding": None, "finding_confirmed": False,
                        "finding_authority": False, "promotion_authority": False,
                        **{key: value for key, value in fingerprint_input.items() if key != "mode"},
                    },
                )
                initial_manifest = persist_h1_initial_scan_lead_manifest(
                    **manifest_input, witness_receipt_id=receipt.receipt_id, capture=loaded,
                )
            completion = None
            if lead is not None:
                completion = bind_guided_completion(
                    lead=lead, capture_role=session.capture_role,
                    guided_capture=loaded, guided_candidate_id=complete[0],
                )
            del _SESSIONS[session.session_ref]
            result = {
                "status": "retained_complete_discovery",
                "capture_role": session.capture_role,
                "capture_ref": loaded.capture_ref,
                "candidate_id": complete[0],
                "cleanup_obligation_ref": session.cleanup_obligation_ref,
                "owned_cleanup_required_if_abandoned": True,
                "executable": False,
                "finding_authority": False,
                "promotion_authority": False,
            }
            if initial_manifest is not None:
                initial_lead = initial_manifest.leads[0]
                result.update({
                    "source_scan_id": session.source_scan_id,
                    "source_scan_envelope_id": session.source_scan_envelope_id,
                    "original_scan_lead": {
                        "scan_id": initial_lead.scan_id,
                        "capture_ref": initial_lead.capture_ref,
                        "candidate_id": initial_lead.candidate_id,
                    },
                    "lead_manifest_digest": initial_lead.lead_manifest_digest,
                    "witness_receipt_id": initial_lead.witness_receipt_id,
                })
            if session.original_scan_lead is not None:
                if completion is None:
                    _deny("h1_guided_completion_unavailable")
                result["original_scan_lead"] = session.original_scan_lead.model_dump()
                result["lead_manifest_digest"] = session.lead_manifest_digest
                result["guided_completion_ref"] = completion.completion_ref
            return result
        except Exception as exc:
            if (
                session is not None and session.capture_role == "initial_scan_lead"
                and session.capture_retained_at_finish_attempt
                and initial_capture_operation is not None
            ):
                # A failed publication must not leave a raw capture available
                # through an older exemplar entry that does not require a lead.
                # The owned resource still needs cleanup; only local evidence is
                # invalidated here and its durable reminder remains open.
                discard_native_ordered_capture(
                    session.attempted_capture_ref,
                    operation_token=initial_capture_operation,
                    expected_target_origin=session.target_origin,
                    expected_source_persona_id=session.owner_persona_id,
                    expected_peer_persona_id=session.member_persona_id,
                    expected_envelope_id=session.envelope_id,
                    expected_envelope_signature=session.envelope_signature,
                    expected_source_session_id=session.owner_session_id,
                    expected_peer_session_id=session.member_session_id,
                )
                session.capture_retained_at_finish_attempt = False
            reason = str(exc) if isinstance(exc, (
                H1GuidedCaptureDenied, H1OneUseExemplarDenied,
                H1ActiveAdmissionError, NativeCaptureStoreError,
                AuthorizationDenied, H1OwnedCleanupObligationDenied,
                H1NativeScanLeadDenied, ReceiptStoreError,
            )) else "h1_guided_finish_denied"
            detail: str | dict[str, Any] = reason
            if session is not None and session.finish_attempted:
                detail = {
                    "reason": reason,
                    "status": "terminal_finish_refused",
                    "capture_role": session.capture_role,
                    "capture_ref": session.attempted_capture_ref,
                    "candidate_id": session.attempted_candidate_id,
                    "session_ref": session.session_ref,
                    "cleanup_obligation_ref": session.cleanup_obligation_ref,
                    "h1_program_handle": session.h1_program_handle,
                    "target_origin": session.target_origin,
                    "owner_persona_id": session.owner_persona_id,
                    "manual_owner_cleanup_required": True,
                    "manual_independent_retirement_verification_required": True,
                    "cleanup_verified": False,
                    "orphan_possible": True,
                    "capture_retained": session.capture_retained_at_finish_attempt,
                }
            raise HTTPException(status_code=409, detail=detail) from exc
        finally:
            if initial_capture_operation is not None and session is not None:
                release_native_ordered_capture_operation(
                    session.attempted_capture_ref, initial_capture_operation,
                )


@router.post("/h1-derived-guided-capture-cancel")
async def cancel_h1_derived_guided_capture(
    req: CancelH1GuidedCaptureRequest,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    async with _LOCK:
        session = _SESSIONS.get(req.session_ref)
        if session is None or session.phase_live:
            raise HTTPException(status_code=409, detail="h1_guided_session_unavailable")
        try:
            obligation = await H1_OWNED_CLEANUP_OBLIGATIONS.mark_abandoned_guided(
                guided_session_ref=session.session_ref,
            )
        except H1OwnedCleanupObligationDenied as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        del _SESSIONS[req.session_ref]
        return {
            "status": "canceled",
            "owned_cleanup_required_if_abandoned": True,
            "cleanup_obligation_ref": session.cleanup_obligation_ref,
            "durable_cleanup_obligation_state": obligation["state"],
            "h1_program_handle": session.h1_program_handle,
            "target_origin": session.target_origin,
            "owner_persona_id": session.owner_persona_id,
            "attempted_capture_ref": session.attempted_capture_ref,
            "attempted_candidate_id": session.attempted_candidate_id,
            "capture_retained_at_finish_attempt": session.capture_retained_at_finish_attempt,
            "manual_owner_cleanup_required": True,
            "manual_independent_retirement_verification_required": True,
            "cleanup_verified": obligation["state"] == "verified",
            "verified_cleanup_receipt_id": obligation["verified_receipt_id"],
            "executable": False,
        }
