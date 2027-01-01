"""Verify retirement of the exact owned resource behind an initial H1 lead.

Public requests observe three operator-driven phases and issue a content-free
cleanup receipt. The production recorded-research coordinator may attach a
private reviewed action callback, awaited only after capture starts. This does
not grant finding or promotion authority or accept actions in public input.
"""

from __future__ import annotations

import asyncio
import copy
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qsl, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, model_validator

from core.behavior.derived_artifact_experiment import _unambiguous_locator_value
from core.behavior.lineage import LocatorKind, ValueLineageLedger, ValueLocator
from core.behavior.native_capture_store import (
    NativeCaptureStoreError, lease_native_ordered_capture, load_native_ordered_capture,
)
from core.behavior.native_scan_lead_store import H1NativeScanLeadDenied
from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    BehavioralReceiptStore, ReceiptStoreError, h1_initial_retirement_receipt_input,
    redacted_receipt_context, request_fingerprint,
)
from core.bounty.h1_active_admission import H1ActiveAdmissionError
from core.data.h1_owned_cleanup_obligations import (
    H1OwnedCleanupObligationDenied, H1_OWNED_CLEANUP_OBLIGATIONS,
)
from core.foundry.authorization import AuthorizationDenied
from core.server.routers import driver
from core.server.routers.derived_artifact import LocatorInput, _exact_url
from core.server.routers.h1_derived_exemplar import (
    H1DerivedExemplarDenied, _OWNED_MARKER, _discovery,
)
from core.server.routers.h1_derived_guided_capture import (
    H1GuidedCaptureDenied, H1GuidedOriginalScanLead, _context, _load_scan_lead,
)
from core.server.routers.h1_one_use_exemplar import (
    H1OneUseExemplarDenied, _identity_pointer, _scope_records,
)
from core.server.routers.val_derived_exemplar import _operator_token


router = APIRouter(tags=["foundry"])
_PHASE_LABELS = ("owner_baseline_read", "owner_retirement", "owner_absence_read")
_SESSION_TTL = 14 * 60
_SESSIONS: dict[str, _RetirementSession] = {}
_LOCK = asyncio.Lock()


class H1InitialRetirementDenied(ValueError):
    """Exact owned retirement evidence or its current authority is unavailable."""


def _deny(reason: str) -> None:
    raise H1InitialRetirementDenied(reason)


class RetirementSelectionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    creation_resource_locator: LocatorInput
    creation_marker_locator: LocatorInput
    producer_resource_locator: LocatorInput
    baseline_resource_locator: LocatorInput
    owner_read_resource_locator: LocatorInput
    owner_response_resource_locator: LocatorInput
    retirement_resource_locator: LocatorInput
    marker_pointer: str = Field(min_length=2, max_length=1024, pattern=r"^/")
    retirement_pointer: str = Field(min_length=2, max_length=1024, pattern=r"^/")

    @model_validator(mode="after")
    def validate_kinds(self):
        request = {LocatorKind.REQUEST_PATH, LocatorKind.REQUEST_QUERY, LocatorKind.REQUEST_JSON}
        for name, allowed in (
            ("creation_resource_locator", {LocatorKind.RESPONSE_JSON}),
            ("creation_marker_locator", {LocatorKind.REQUEST_JSON}),
            ("producer_resource_locator", request),
            ("baseline_resource_locator", {LocatorKind.RESPONSE_JSON}),
            ("owner_read_resource_locator", {LocatorKind.REQUEST_PATH, LocatorKind.REQUEST_QUERY}),
            ("owner_response_resource_locator", {LocatorKind.RESPONSE_JSON}),
            ("retirement_resource_locator", request),
        ):
            locator = getattr(self, name)
            if locator.kind not in allowed or not locator.pointer.startswith("/"):
                raise ValueError("retirement locator kind or pointer invalid")
        return self


class StartH1InitialRetirementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    original_scan_lead: H1GuidedOriginalScanLead
    h1_program_handle: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$", max_length=128)
    identity_url: str = Field(min_length=8, max_length=4096)
    owner_persona_id: str = Field(min_length=1, max_length=512)
    member_persona_id: str = Field(min_length=1, max_length=512)
    selection: RetirementSelectionInput


class FinishH1InitialRetirementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_ref: str = Field(pattern=r"^h1_initial_retirement_session:[0-9a-f]{64}$")


class ObserveH1InitialRetirementRequest(FinishH1InitialRetirementRequest):
    phase_index: int = Field(strict=True, ge=0, le=2)
    dwell_seconds: float = Field(default=10.0, strict=True, ge=0.1, le=30.0)
    _recorded_action: Callable[[], Awaitable[None]] | None = PrivateAttr(default=None)


class ReconcileH1InitialRetirementRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_scan_id: str = Field(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
    receipt_id: str = Field(pattern=r"^behavioral-[0-9a-f]{64}$")


@dataclass(repr=False)
class _RetirementSession:
    session_ref: str
    request: StartH1InitialRetirementRequest
    bindings: dict[str, Any]
    fingerprint: str
    reservation_token: str
    resource: str
    marker: str
    started_at: float
    identity_email_pointer: str | None = None
    records: list[dict[str, Any]] = field(default_factory=list)
    attempted_phases: set[int] = field(default_factory=set)
    phase_live: bool = False
    failed: bool = False
    receipt_complete: bool = False
    proof: dict[str, Any] | None = None


def _purge() -> None:
    for ref, session in tuple(_SESSIONS.items()):
        if session.started_at + _SESSION_TTL <= time.monotonic() and not session.phase_live:
            del _SESSIONS[ref]


def _json_body(record: dict[str, Any], field_name: str = "response_body") -> Any:
    raw = record.get(field_name)
    if (
        type(raw) is not str or len(raw) > 1_000_000
        or record.get("transport_state", "target_response") != "target_response"
        or record.get("response_truncated") or record.get("response_body_truncated")
        or record.get("request_truncated") or record.get("request_body_truncated")
    ):
        _deny("h1_initial_retirement_exchange_incomplete")

    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                _deny("h1_initial_retirement_json_ambiguous")
            result[key] = value
        return result

    try:
        return json.loads(raw, object_pairs_hook=unique)
    except (TypeError, ValueError) as exc:
        raise H1InitialRetirementDenied("h1_initial_retirement_json_invalid") from exc


def _value(record: dict[str, Any], locator: LocatorInput | ValueLocator) -> Any:
    value = locator.value() if isinstance(locator, LocatorInput) else locator
    if value.kind in {LocatorKind.REQUEST_JSON, LocatorKind.RESPONSE_JSON}:
        _json_body(record, "request_body" if value.kind == LocatorKind.REQUEST_JSON else "response_body")
    if value.kind == LocatorKind.REQUEST_QUERY:
        parts = [part.replace("~1", "/").replace("~0", "~") for part in value.pointer[1:].split("/")]
        if len(parts) != 2 or parts[1] != "0" or sum(
            key == parts[0] for key, _ in parse_qsl(urlsplit(str(record.get("url") or "")).query, keep_blank_values=True)
        ) != 1:
            _deny("h1_initial_retirement_query_ambiguous")
    return _unambiguous_locator_value(record, value)


def _text(record: dict[str, Any], locator: LocatorInput | ValueLocator) -> str:
    value = _value(record, locator)
    if (type(value) is not str or not 1 <= len(value) <= 512 or value != value.strip()
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        _deny("h1_initial_retirement_binding_invalid")
    return value


def _load_owned_binding(lead, selection: RetirementSelectionInput, admission):
    loaded = load_native_ordered_capture(
        lead.capture_ref, expected_target_origin=lead.target_origin,
        expected_source_persona_id=lead.source_persona_id,
        expected_peer_persona_id=lead.peer_persona_id,
        expected_envelope_id=lead.envelope_id,
        expected_envelope_signature=lead.envelope_signature,
        expected_source_session_id=lead.source_session_id,
        expected_peer_session_id=lead.peer_session_id,
    )
    creation_ref, baseline_ref = _discovery(
        loaded, lead.candidate_id, lead.source_persona_id, lead.peer_persona_id,
    )
    ledger = loaded.ledger()
    candidate = loaded.select_candidate(lead.candidate_id)
    indices = {item.source_ref: item.record_index for item in ledger.observations}
    creation, producer, baseline = (
        loaded.ordered_records[indices[ref]] for ref in
        (creation_ref, candidate.producer_source_ref, baseline_ref)
    )
    _scope_records(loaded.ordered_records, admission)
    for record in (creation, producer, baseline):
        _json_body(record)
    resource = _text(creation, selection.creation_resource_locator)
    marker = _text(creation, selection.creation_marker_locator)
    if (
        _OWNED_MARKER.fullmatch(marker) is None
        or _text(producer, selection.producer_resource_locator) != resource
        or _text(baseline, selection.baseline_resource_locator) != resource
        or _text(baseline, ValueLocator(LocatorKind.RESPONSE_JSON, selection.marker_pointer)) != marker
    ):
        _deny("h1_initial_retirement_initial_binding_mismatch")
    return loaded, resource, marker


def _verify_phase(session: _RetirementSession, index: int, record: dict[str, Any]) -> None:
    selection = session.request.selection
    status = record.get("response_status")
    method = record.get("method")
    body = _json_body(record)
    if (
        record.get("action") != "network_capture" or record.get("type") != "fetch"
        or record.get("persona_id") != session.bindings["source_persona_id"]
        or type(status) is not int
    ):
        _deny("h1_initial_retirement_phase_operation_invalid")
    if index == 0:
        if (
            method != "GET" or status != 200
            or _text(record, selection.owner_read_resource_locator) != session.resource
            or _text(record, selection.owner_response_resource_locator) != session.resource
            or _text(record, ValueLocator(LocatorKind.RESPONSE_JSON, selection.marker_pointer)) != session.marker
        ):
            _deny("h1_initial_retirement_owner_baseline_mismatch")
    elif index == 1:
        if (
            method not in {"PATCH", "POST", "DELETE"} or not 200 <= status < 300
            or _text(record, selection.retirement_resource_locator) != session.resource
            or _value(record, ValueLocator(LocatorKind.RESPONSE_JSON, selection.retirement_pointer)) is not True
        ):
            _deny("h1_initial_retirement_mutation_unconfirmed")
    else:
        pending = [body]
        while pending:
            item = pending.pop()
            if isinstance(item, dict):
                pending.extend(item.keys())
                pending.extend(item.values())
            elif isinstance(item, list):
                pending.extend(item)
            elif isinstance(item, str) and session.marker in item:
                _deny("h1_initial_retirement_marker_still_present")
        if method != "GET" or status not in {404, 410} or record.get("url") != session.records[0].get("url"):
            _deny("h1_initial_retirement_absence_unconfirmed")


def _summary(session: _RetirementSession) -> dict[str, Any]:
    index = len(session.records)
    return {
        "session_ref": session.session_ref,
        "original_scan_lead": session.request.original_scan_lead.model_dump(),
        "cleanup_obligation_ref": session.bindings["cleanup_obligation_ref"],
        "receipt_id": "behavioral-" + session.fingerprint,
        "phase_index": index, "phase_label": _PHASE_LABELS[index] if index < 3 else None,
        "phase_live": session.phase_live, "completed_phases": index,
        "attempted_phases": len(session.attempted_phases), "failed_attempt": session.failed,
        "complete": session.receipt_complete, "cleanup_verified": session.proof is not None,
        "reconcile_available": session.receipt_complete and session.proof is None,
        "cleanup_proof_ref": session.proof.get("cleanup_proof_ref") if session.proof else None,
        "status": (
            "verified" if session.proof else "receipt_completed_pending_reconcile" if session.receipt_complete
            else "refused" if session.failed else "ready_to_finish" if index == 3 else "observing"
        ),
        "executable": False, "finding_authority": False, "promotion_authority": False,
    }


def _error(exc: Exception, fallback: str) -> HTTPException:
    reason = str(exc) if isinstance(exc, (
        H1InitialRetirementDenied, H1GuidedCaptureDenied, H1DerivedExemplarDenied,
        H1OneUseExemplarDenied, H1ActiveAdmissionError, AuthorizationDenied,
        H1NativeScanLeadDenied, NativeCaptureStoreError, ReceiptStoreError,
        H1OwnedCleanupObligationDenied,
    )) else fallback
    return HTTPException(status_code=409, detail=reason)


async def _recheck(session: _RetirementSession):
    req = session.request
    envelope, snapshot, admission, owner, member, sessions = await _context(
        envelope_id=req.envelope_id, capture_role="initial_scan_lead",
        h1_program_handle=req.h1_program_handle, identity_url=req.identity_url,
        owner_persona_id=req.owner_persona_id, member_persona_id=req.member_persona_id,
        expected_review_digest=session.bindings["review_digest"],
    )
    lead = _load_scan_lead(ref=req.original_scan_lead, snapshot=snapshot, owner=owner, member=member, sessions=sessions)
    if (
        lead is None or lead.schema_version != 2
        or lead.lead_manifest_digest != session.bindings["manifest_digest"]
        or envelope.attestation_signature != session.bindings["envelope_signature"]
        or snapshot.target_origin != session.bindings["target_origin"]
        or sessions[owner.persona_id] != session.bindings["source_session_id"]
        or sessions[member.persona_id] != session.bindings["peer_session_id"]
    ):
        _deny("h1_initial_retirement_context_changed")
    _, resource, marker = _load_owned_binding(lead, req.selection, admission)
    if (resource, marker) != (session.resource, session.marker):
        _deny("h1_initial_retirement_resource_changed")
    row = await H1_OWNED_CLEANUP_OBLIGATIONS.get_for_source_scan(lead.scan_id)
    expected_row = {
        "capture_role": "initial_scan_lead", "capture_ref": lead.capture_ref,
        "candidate_id": lead.candidate_id, "obligation_ref": lead.cleanup_obligation_ref,
        "retirement_manifest_digest": lead.lead_manifest_digest,
        "retirement_receipt_id": "behavioral-" + session.fingerprint,
        "envelope_id": lead.envelope_id, "h1_program_handle": lead.program_handle,
        "h1_review_digest": lead.review_digest, "target_origin": lead.target_origin,
        "owner_persona_id": lead.source_persona_id, "member_persona_id": lead.peer_persona_id,
    }
    if row is None or row.get("state") not in {"open", "abandoned"} or any(
        row.get(key) != value for key, value in expected_row.items()
    ):
        _deny("h1_initial_retirement_claim_changed")
    pointer = await _identity_pointer(
        identity_url=req.identity_url, origin=snapshot.target_origin,
        admission=admission, owner=owner, member=member, sessions=sessions,
    )
    if session.identity_email_pointer is None:
        session.identity_email_pointer = pointer
    elif pointer != session.identity_email_pointer:
        _deny("h1_initial_retirement_identity_shape_changed")
    return admission, sessions


@router.post("/h1-initial-retirement-start")
async def start_h1_initial_retirement(req: StartH1InitialRetirementRequest, response: Response, _: None = Depends(_operator_token)) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    async with _LOCK:
        try:
            _purge()
            if len(_SESSIONS) >= 4:
                _deny("h1_initial_retirement_session_capacity_exceeded")
            row = await H1_OWNED_CLEANUP_OBLIGATIONS.get_for_source_scan(req.original_scan_lead.scan_id)
            if row is None or row.get("retirement_receipt_id") is not None or row["state"] == "verified":
                _deny("h1_initial_retirement_unavailable_or_already_attempted")
            envelope, snapshot, admission, owner, member, sessions = await _context(
                envelope_id=req.envelope_id, capture_role="initial_scan_lead",
                h1_program_handle=req.h1_program_handle, identity_url=req.identity_url,
                owner_persona_id=req.owner_persona_id, member_persona_id=req.member_persona_id,
            )
            lead = _load_scan_lead(ref=req.original_scan_lead, snapshot=snapshot, owner=owner, member=member, sessions=sessions)
            if (
                lead is None or lead.schema_version != 2 or lead.envelope_id == envelope.envelope_id
                or lead.original_envelope_id == envelope.envelope_id
                or row["obligation_ref"] != lead.cleanup_obligation_ref
                or row["capture_ref"] != lead.capture_ref or row["candidate_id"] != lead.candidate_id
            ):
                _deny("h1_initial_retirement_initial_lead_required")
            loaded, resource, marker = _load_owned_binding(lead, req.selection, admission)
            driver.ensure_capture_available()
            lease_native_ordered_capture(
                loaded.capture_ref, requested_seconds=_SESSION_TTL,
                expected_target_origin=lead.target_origin,
                expected_source_persona_id=lead.source_persona_id,
                expected_peer_persona_id=lead.peer_persona_id,
                expected_envelope_id=lead.envelope_id,
                expected_envelope_signature=lead.envelope_signature,
                expected_source_session_id=lead.source_session_id,
                expected_peer_session_id=lead.peer_session_id,
            )
            bindings = {
                "scan_id": lead.scan_id, "manifest_digest": lead.lead_manifest_digest,
                "capture_ref": lead.capture_ref, "candidate_id": lead.candidate_id,
                "cleanup_obligation_ref": lead.cleanup_obligation_ref,
                "program_handle": snapshot.handle, "review_digest": snapshot.review_digest,
                "target_origin": snapshot.target_origin, "source_persona_id": owner.persona_id,
                "peer_persona_id": member.persona_id, "source_session_id": sessions[owner.persona_id],
                "peer_session_id": sessions[member.persona_id], "original_envelope_id": lead.envelope_id,
                "envelope_id": envelope.envelope_id, "envelope_signature": envelope.attestation_signature,
                "selection_digest": stable_hash("selection", req.selection.model_dump(mode="json")).split(":")[1],
                "resource_ref": stable_hash("h1_retirement_resource", resource),
                "marker_ref": stable_hash("h1_retirement_marker", marker),
            }
            fingerprint = request_fingerprint(h1_initial_retirement_receipt_input(bindings))
            reservation = BehavioralReceiptStore().reserve(fingerprint, context=redacted_receipt_context(
                target_origin=lead.target_origin, envelope_id=envelope.envelope_id,
                source_persona_id=owner.persona_id, peer_persona_id=member.persona_id,
            ))
            if not reservation.created:
                _deny("h1_initial_retirement_receipt_already_reserved")
            claimed = await H1_OWNED_CLEANUP_OBLIGATIONS.claim_initial_retirement(
                source_scan_id=lead.scan_id, capture_ref=lead.capture_ref, candidate_id=lead.candidate_id,
                receipt_id=reservation.receipt.receipt_id, manifest_digest=lead.lead_manifest_digest,
            )
            if not claimed:
                _deny("h1_initial_retirement_already_claimed")
            session = _RetirementSession(
                session_ref=stable_hash("h1_initial_retirement_session", secrets.token_hex(32)),
                request=req.model_copy(deep=True), bindings=bindings, fingerprint=fingerprint,
                reservation_token=reservation.reservation_token, resource=resource, marker=marker,
                started_at=time.monotonic(),
            )
            _SESSIONS[session.session_ref] = session
            try:
                await _recheck(session)
            except Exception:
                session.failed = True
                raise
            return _summary(session)
        except Exception as exc:
            raise _error(exc, "h1_initial_retirement_start_denied") from exc


@router.get("/h1-initial-retirement/{session_ref}/status")
async def h1_initial_retirement_status(session_ref: str, response: Response, _: None = Depends(_operator_token)) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    _purge()
    session = _SESSIONS.get(session_ref)
    if session is None:
        raise HTTPException(status_code=404, detail="h1_initial_retirement_session_unavailable")
    return _summary(session)


@router.post("/h1-initial-retirement-observe-phase")
async def observe_h1_initial_retirement(req: ObserveH1InitialRetirementRequest, response: Response, _: None = Depends(_operator_token)) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    async with _LOCK:
        session = None
        try:
            _purge()
            session = _SESSIONS.get(req.session_ref)
            if session is None or session.phase_live or session.failed or session.receipt_complete:
                _deny("h1_initial_retirement_session_unavailable")
            index = len(session.records)
            if index != req.phase_index or index in session.attempted_phases:
                _deny("h1_initial_retirement_phase_order_invalid")
            admission, sessions = await _recheck(session)
            owner_id = session.bindings["source_persona_id"]
            binding = await driver.persona_session_binding(owner_id)
            if (
                binding.session_id != sessions[owner_id]
                or not _exact_url(binding.current_url, session.bindings["target_origin"])
                or not admission.allows(binding.current_url)
            ):
                _deny("h1_initial_retirement_owner_window_changed")
            session.attempted_phases.add(index)
            async def recorded_started():
                session.phase_live = True
                await req._recorded_action()

            try:
                artifact = await driver.capture_persona_observation(
                    target_url=binding.current_url, persona_id=owner_id, dwell_seconds=req.dwell_seconds,
                    on_started=(recorded_started if req._recorded_action is not None
                                else lambda: setattr(session, "phase_live", True)),
                )
            finally:
                session.phase_live = False
            if artifact.persona_id != owner_id or artifact.session_id != sessions[owner_id] or artifact.limit_reached or len(artifact.records) != 1:
                _deny("h1_initial_retirement_phase_capture_ambiguous")
            _scope_records(artifact.records, admission)
            record = copy.deepcopy(artifact.records[0])
            _verify_phase(session, index, record)
            record["id"] = stable_hash("h1_initial_retirement_phase", {
                "session_ref": session.session_ref, "phase_index": index, "native_record_id": record.get("id"),
            })
            session.records.append(record)
            return _summary(session)
        except Exception as exc:
            if session is not None and len(session.attempted_phases) > len(session.records):
                session.failed = True
            raise _error(exc, "h1_initial_retirement_phase_denied") from exc


@router.post("/h1-initial-retirement-finish")
async def finish_h1_initial_retirement(req: FinishH1InitialRetirementRequest, response: Response, _: None = Depends(_operator_token)) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    async with _LOCK:
        try:
            _purge()
            session = _SESSIONS.get(req.session_ref)
            if session is None or session.failed or session.phase_live or len(session.records) != 3:
                _deny("h1_initial_retirement_incomplete")
            if not session.receipt_complete:
                admission, _ = await _recheck(session)
                _scope_records(session.records, admission)
                for index, record in enumerate(session.records):
                    _verify_phase(session, index, record)
                outcome = {
                    "kind": "h1_initial_retirement", "schema_version": 1, **session.bindings,
                    "capture_digest": ValueLineageLedger(session.records).capture_digest,
                    "phase_evidence": [{
                        "index": index, "actor_ref": stable_hash("world", session.bindings["source_persona_id"]),
                        "source_ref": stable_hash("source_ref", record["id"]),
                        "method": record["method"], "status": record["response_status"],
                    } for index, record in enumerate(session.records)],
                    "cleanup_verified": True, "finding": None, "finding_confirmed": False,
                    "finding_authority": False, "promotion_authority": False,
                }
                BehavioralReceiptStore().complete(
                    session.fingerprint, reservation_token=session.reservation_token, outcome=outcome,
                )
                session.receipt_complete = True
            try:
                session.proof = await H1_OWNED_CLEANUP_OBLIGATIONS.close_initial_verified(
                    source_scan_id=session.bindings["scan_id"], receipt_id="behavioral-" + session.fingerprint,
                )
            except H1OwnedCleanupObligationDenied:
                # Completed receipt is sufficient for a local-only retry. Never
                # rerun the owner action after the durable result exists.
                return _summary(session)
            return _summary(session)
        except Exception as exc:
            raise _error(exc, "h1_initial_retirement_finish_denied") from exc


@router.post("/h1-initial-retirement-reconcile")
async def reconcile_h1_initial_retirement(req: ReconcileH1InitialRetirementRequest, response: Response, _: None = Depends(_operator_token)) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    try:
        proof = await H1_OWNED_CLEANUP_OBLIGATIONS.close_initial_verified(source_scan_id=req.source_scan_id, receipt_id=req.receipt_id)
        for session in _SESSIONS.values():
            if "behavioral-" + session.fingerprint == req.receipt_id:
                session.proof = proof
        return {
            **proof, "source_scan_id": req.source_scan_id, "receipt_id": req.receipt_id,
            "session_ref": None,
            "original_scan_lead": {
                "scan_id": req.source_scan_id, "capture_ref": proof["capture_ref"],
                "candidate_id": proof["candidate_id"],
            },
            "cleanup_obligation_ref": proof["obligation_ref"],
            "phase_index": 3, "phase_label": None, "phase_live": False,
            "completed_phases": 3, "attempted_phases": 3, "failed_attempt": False,
            "status": "verified", "cleanup_verified": True, "complete": True,
            "reconcile_available": False, "target_requests": 0,
            "executable": False, "finding_authority": False, "promotion_authority": False,
        }
    except Exception as exc:
        raise _error(exc, "h1_initial_retirement_reconcile_denied") from exc
