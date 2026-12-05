"""Operator-observed H1 secure exemplar for a retained derived-artifact lead.

The server never submits the lifecycle actions. Each phase attaches to an
existing native persona window while the operator performs one ordinary
action. The compiler and private handoff grant no experiment authority.
"""

from __future__ import annotations

import asyncio
import copy
import json
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from core.behavior.active import CONTROLLED_WORKFLOW
from core.behavior.derived_artifact_exemplar_profile import (
    ExemplarProfileDenied,
    ExemplarProfileSelection,
    NativePhaseAttestation,
    compile_derived_artifact_exemplar_profile,
)
from core.behavior.derived_artifact_experiment import DERIVED_ARTIFACT_WORKFLOW
from core.behavior.derived_artifact_locator_suggestions import (
    DerivedLocatorSuggestionDenied,
    suggest_derived_artifact_exemplar_locators,
)
from core.behavior.lineage import RehydrationDenied, ValueLineageLedger
from core.behavior.native_capture_store import (
    LoadedNativeOrderedCapture,
    NativeCaptureStoreError,
    lease_native_ordered_capture,
    load_native_ordered_capture,
)
from core.behavior.normalize import stable_hash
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
from core.server.routers.derived_artifact import DerivedArtifactProfileInput, LocatorInput, _exact_url
from core.server.routers.h1_one_use_exemplar import (
    H1OneUseExemplarDenied,
    _identity_pointer,
    _scope_records,
    _unrestricted_observation_origin,
)
from core.server.routers.val_derived_exemplar import _operator_token


router = APIRouter(tags=["foundry"])
_PHASE_ROLES = ("member", "owner", "member", "member", "owner", "member")
_PHASE_LABELS = (
    "direct_before", "revoke", "stale_read", "direct_after", "cleanup",
    "post_cleanup",
)
_PHASE_METHODS = (
    frozenset({"GET"}), frozenset({"PATCH", "DELETE"}),
    frozenset({"GET"}), frozenset({"GET"}),
    frozenset({"PATCH", "DELETE"}), frozenset({"GET"}),
)
_PHASE_STATUSES = (
    frozenset(range(200, 300)), frozenset(range(200, 300)),
    frozenset({401, 403, 404}), frozenset({401, 403, 404}),
    frozenset(range(200, 300)), frozenset({401, 403, 404}),
)
_TTL_SECONDS = 14 * 60
_MAX_SESSIONS = 4
_MAX_PROPOSALS = 4
_MAX_STARTS = 32
_STARTED: dict[str, float] = {}
_SESSIONS: dict[str, _ExemplarSession] = {}
_PROPOSALS: dict[str, _PrivateProposal] = {}
_LOCK = asyncio.Lock()


class H1DerivedExemplarDenied(ValueError):
    """The selected capture and observed lifecycle cannot support a profile."""


class StartH1DerivedExemplarRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    exemplar_capture_envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    h1_program_handle: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$", max_length=128)
    identity_url: str = Field(min_length=8, max_length=4096)
    exemplar_capture_ref: str = Field(pattern=r"^native_ordered_capture:[0-9a-f]{64}$")
    exemplar_candidate_id: str = Field(pattern=r"^artifact_lineage_candidate:[0-9a-f]{64}$")
    owner_persona_id: str = Field(min_length=1, max_length=512)
    member_persona_id: str = Field(min_length=1, max_length=512)


class ObserveH1DerivedPhaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_ref: str = Field(pattern=r"^h1_derived_exemplar_session:[0-9a-f]{64}$")
    phase_index: int = Field(strict=True, ge=0, le=5)
    dwell_seconds: float = Field(default=10.0, strict=True, ge=0.1, le=30.0)


class ExemplarSelectionInput(BaseModel):
    """Locators only; candidate and phase refs come from private observations."""

    model_config = ConfigDict(extra="forbid")

    creation_marker_locator: LocatorInput
    creation_resource_locator: LocatorInput
    producer_resource_locator: LocatorInput
    baseline_resource_locator: LocatorInput
    producer_member_locator: LocatorInput
    producer_recipient_locator: LocatorInput
    revoke_resource_locator: LocatorInput
    revoke_member_locator: LocatorInput
    direct_resource_locator: LocatorInput
    cleanup_resource_locator: LocatorInput
    effect_pointer: str = Field(min_length=1, max_length=256, pattern=r"^/")
    revoke_pointer: str = Field(min_length=1, max_length=256, pattern=r"^/")
    cleanup_pointer: str = Field(min_length=1, max_length=256, pattern=r"^/")
    denial_pointer: str = Field(min_length=1, max_length=256, pattern=r"^/")

    def selected(
        self, *, exemplar_candidate: Any, exemplar_creation_ref: str,
        fresh_creation_ref: str, phase_refs: tuple[str, ...],
    ) -> ExemplarProfileSelection:
        return ExemplarProfileSelection(
            exemplar_candidate_id=exemplar_candidate.candidate_id,
            exemplar_creation_source_ref=exemplar_creation_ref,
            fresh_creation_source_ref=fresh_creation_ref,
            phase_source_refs=phase_refs,
            creation_marker_locator=self.creation_marker_locator.value(),
            creation_resource_locator=self.creation_resource_locator.value(),
            producer_resource_locator=self.producer_resource_locator.value(),
            baseline_resource_locator=self.baseline_resource_locator.value(),
            producer_member_locator=self.producer_member_locator.value(),
            producer_recipient_locator=self.producer_recipient_locator.value(),
            producer_handle_locator=exemplar_candidate.producer_locator,
            baseline_handle_locator=exemplar_candidate.consumer_locator,
            revoke_resource_locator=self.revoke_resource_locator.value(),
            revoke_member_locator=self.revoke_member_locator.value(),
            direct_resource_locator=self.direct_resource_locator.value(),
            cleanup_resource_locator=self.cleanup_resource_locator.value(),
            effect_pointer=self.effect_pointer,
            revoke_pointer=self.revoke_pointer,
            cleanup_pointer=self.cleanup_pointer,
            denial_pointer=self.denial_pointer,
        )


class FinishH1DerivedExemplarRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_ref: str = Field(pattern=r"^h1_derived_exemplar_session:[0-9a-f]{64}$")
    fresh_capture_ref: str = Field(pattern=r"^native_ordered_capture:[0-9a-f]{64}$")
    fresh_candidate_id: str = Field(pattern=r"^artifact_lineage_candidate:[0-9a-f]{64}$")
    selection: ExemplarSelectionInput


class SuggestH1DerivedLocatorsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_ref: str = Field(pattern=r"^h1_derived_exemplar_session:[0-9a-f]{64}$")
    fresh_capture_ref: str = Field(pattern=r"^native_ordered_capture:[0-9a-f]{64}$")
    fresh_candidate_id: str = Field(pattern=r"^artifact_lineage_candidate:[0-9a-f]{64}$")


class ReviewedH1DerivedProfileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    proposal_ref: str = Field(pattern=r"^derived_exemplar_profile_proposal:[0-9a-f]{64}$")
    reviewed_profile_envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class AbandonH1DerivedProposalRequest(BaseModel):
    """Explicitly close one private proposal without claiming target cleanup."""

    model_config = ConfigDict(extra="forbid")

    proposal_ref: str = Field(pattern=r"^derived_exemplar_profile_proposal:[0-9a-f]{64}$")
    profile_ref: str = Field(pattern=r"^derived_experiment_profile:[0-9a-f]{64}$")
    capture_ref: str = Field(pattern=r"^native_ordered_capture:[0-9a-f]{64}$")
    candidate_id: str = Field(pattern=r"^artifact_lineage_candidate:[0-9a-f]{64}$")


class CancelH1DerivedExemplarRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_ref: str = Field(pattern=r"^h1_derived_exemplar_session:[0-9a-f]{64}$")


@dataclass(repr=False)
class _ExemplarSession:
    session_ref: str
    exemplar_capture_ref: str
    exemplar_candidate_id: str
    exemplar_creation_ref: str
    exemplar_capture_envelope_id: str
    exemplar_capture_envelope_signature: str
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
    records: list[dict[str, Any]] = field(repr=False)
    phase_refs: list[str] = field(default_factory=list)
    attestations: list[NativePhaseAttestation] = field(default_factory=list)
    attempted_phases: set[int] = field(default_factory=set)
    started_at: float = 0.0
    phase_live: bool = False
    finish_attempted: bool = False
    attempted_fresh_capture_ref: str | None = None

    def __repr__(self) -> str:
        return f"_ExemplarSession({self.session_ref!r}, records=REDACTED)"


@dataclass(repr=False)
class _PrivateProposal:
    proposal_ref: str
    profile_ref: str
    profile_json: str = field(repr=False)
    exemplar_capture_ref: str
    capture_ref: str
    candidate_id: str
    exemplar_capture_envelope_id: str
    exemplar_capture_envelope_signature: str
    envelope_id: str
    envelope_signature: str
    h1_program_handle: str
    h1_review_digest: str
    target_origin: str
    identity_url: str
    owner_persona_id: str
    member_persona_id: str
    owner_session_id: str
    member_session_id: str
    expires_at: float
    durable_cleanup_obligation_bound: bool = False
    profile_released: bool = False

    def __repr__(self) -> str:
        return f"_PrivateProposal({self.proposal_ref!r}, profile=REDACTED)"


def _deny(reason: str) -> None:
    raise H1DerivedExemplarDenied(reason)


def _purge() -> None:
    now = time.monotonic()
    for ref, session in tuple(_SESSIONS.items()):
        if session.started_at + _TTL_SECONDS <= now and not session.phase_live:
            del _SESSIONS[ref]
    for ref, proposal in tuple(_PROPOSALS.items()):
        if proposal.expires_at <= now:
            del _PROPOSALS[ref]
    for ref, expires_at in tuple(_STARTED.items()):
        if expires_at <= now:
            del _STARTED[ref]


async def _context(
    *, envelope_id: str, h1_program_handle: str, identity_url: str,
    owner_persona_id: str, member_persona_id: str,
    exemplar_capture_envelope_id: str | None = None,
    expected_review_digest: str | None = None,
):
    if owner_persona_id == member_persona_id:
        _deny("h1_derived_distinct_accounts_required")
    envelope = get_envelope(envelope_id)
    capture_envelope = get_envelope(exemplar_capture_envelope_id or envelope_id)
    vault = PersonaVault()
    owner = vault.get_persona(owner_persona_id)
    member = vault.get_persona(member_persona_id)
    if envelope is None or capture_envelope is None or owner is None or member is None:
        _deny("h1_derived_context_unavailable")
    client = HackerOneClient()
    if (
        envelope.researcher_identity != client.credential_username()
        or capture_envelope.researcher_identity != envelope.researcher_identity
    ):
        _deny("h1_derived_researcher_identity_mismatch")
    snapshot = fetch_h1_active_snapshot(
        client, handle=h1_program_handle, target_url=identity_url,
    )
    if required_per_request_header(
        snapshot.program.policy, target_url=identity_url,
    ) is not None:
        _deny("h1_native_per_request_attribution_unavailable")
    _unrestricted_observation_origin(snapshot)
    admission = snapshot.admit(envelope, expected_review_digest=expected_review_digest)
    snapshot.admit(capture_envelope, expected_review_digest=expected_review_digest)
    origin = snapshot.target_origin
    if (
        envelope.authorized_origins != [origin]
        or capture_envelope.authorized_origins != [origin]
        or capture_envelope.target_handle != envelope.target_handle
        or capture_envelope.legal_posture != envelope.legal_posture
        or capture_envelope.provisioned_persona_ids_by_origin
        != envelope.provisioned_persona_ids_by_origin
        or capture_envelope.signup_persona_ids_by_origin
        != envelope.signup_persona_ids_by_origin
        or capture_envelope.signup_recipe_ids_by_origin
        != envelope.signup_recipe_ids_by_origin
        or capture_envelope.signup_recipe_ids_by_origin_and_persona
        != envelope.signup_recipe_ids_by_origin_and_persona
        or capture_envelope.h1_capture_urls_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or capture_envelope.max_accounts_per_service
        != envelope.max_accounts_per_service
        or not _exact_url(identity_url, origin)
        or not admission.allows(identity_url)
    ):
        _deny("h1_derived_exact_origin_or_identity_scope_invalid")
    envelope.authorize_action(target_origin=origin, workflow=DERIVED_ARTIFACT_WORKFLOW)
    envelope.authorize_action(target_origin=origin, workflow=CONTROLLED_WORKFLOW)
    capture_envelope.authorize_action(
        target_origin=origin, workflow=CONTROLLED_WORKFLOW,
    )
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
        _deny("h1_derived_native_sessions_invalid")
    sessions = {
        owner.persona_id: owner_binding.session_id,
        member.persona_id: member_binding.session_id,
    }
    return envelope, capture_envelope, snapshot, admission, owner, member, sessions


def _discovery(
    capture: LoadedNativeOrderedCapture, candidate_id: str,
    owner_id: str, member_id: str,
) -> tuple[str, str]:
    """Require one complete owner creation→producer→member baseline chain."""

    try:
        ledger = capture.ledger()
        candidate = next(item for item in ledger.artifact_candidates
                         if item.candidate_id == candidate_id)
        required = ledger.artifact_required_sources(candidate)
    except (StopIteration, RehydrationDenied, NativeCaptureStoreError) as exc:
        raise H1DerivedExemplarDenied("h1_derived_candidate_unavailable") from exc
    if (
        len(required) == 2
        and required == (
            candidate.producer_source_ref, candidate.consumer_source_ref
        )
    ):
        _deny("secure_exemplar_creation_record_required")
    if (
        len(required) != 3
        or required[-2:] != (
            candidate.producer_source_ref, candidate.consumer_source_ref
        )
        or sum(
            item.producer_source_ref == candidate.producer_source_ref
            and item.consumer_source_ref == candidate.consumer_source_ref
            for item in ledger.artifact_candidates
        ) != 1
    ):
        _deny("h1_derived_discovery_ambiguous")
    creation_ref = required[0]
    observations = {item.source_ref: item for item in ledger.observations}
    creation = observations[creation_ref]
    producer = observations[candidate.producer_source_ref]
    baseline = observations[candidate.consumer_source_ref]
    if (
        not creation.record_index < producer.record_index < baseline.record_index
        or creation.world_ref != stable_hash("world", owner_id)
        or producer.world_ref != stable_hash("world", owner_id)
        or baseline.world_ref != stable_hash("world", member_id)
        or baseline.record_index != len(capture.ordered_records) - 1
        or capture.ordered_records[creation.record_index].get("method") != "POST"
        or not 200 <= capture.ordered_records[creation.record_index].get("response_status", 0) < 300
        or not 200 <= capture.ordered_records[producer.record_index].get("response_status", 0) < 300
        or capture.ordered_records[baseline.record_index].get("method") != "GET"
        or not 200 <= capture.ordered_records[baseline.record_index].get("response_status", 0) < 300
    ):
        _deny("h1_derived_discovery_incomplete")
    return creation_ref, baseline.source_ref


def _session_summary(session: _ExemplarSession) -> dict[str, Any]:
    index = len(session.phase_refs) - 1
    summary = {
        "session_ref": session.session_ref,
        "status": (
            "terminal_finish_refused" if session.finish_attempted else
            "observing_secure_exemplar" if index < 6 else
            "ready_for_fresh_capture"
        ),
        "phase_index": index,
        "next_phase": _PHASE_LABELS[index] if index < 6 and not session.finish_attempted else None,
        "next_actor": _PHASE_ROLES[index] if index < 6 and not session.finish_attempted else None,
        "capture_live": session.phase_live,
        "expires_in_seconds": max(0, int(session.started_at + _TTL_SECONDS - time.monotonic())),
        "owned_cleanup_required_if_abandoned": True,
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
    }
    if session.finish_attempted:
        summary.update({
            "attempted_fresh_capture_ref": session.attempted_fresh_capture_ref,
            "manual_owner_cleanup_required": True,
            "manual_independent_retirement_verification_required": True,
            "cleanup_verified": False,
        })
    elif index == 6:
        summary.update({
            "fresh_capture_route": "/v1/foundry/h1-derived-guided-capture-start",
            "fresh_capture_role": "fresh_for_experiment",
            "fresh_capture_envelope_id": session.envelope_id,
            "required_envelope_workflows": [
                CONTROLLED_WORKFLOW, DERIVED_ARTIFACT_WORKFLOW,
            ],
        })
    return summary


def _reload_exemplar(
    session: _ExemplarSession, capture_envelope: Any,
) -> LoadedNativeOrderedCapture:
    """Keep the original private capture's bounded lifetime authoritative."""

    loaded = load_native_ordered_capture(
        session.exemplar_capture_ref,
        expected_target_origin=session.target_origin,
        expected_source_persona_id=session.owner_persona_id,
        expected_peer_persona_id=session.member_persona_id,
        expected_envelope_id=capture_envelope.envelope_id,
        expected_envelope_signature=capture_envelope.attestation_signature,
        expected_source_session_id=session.owner_session_id,
        expected_peer_session_id=session.member_session_id,
    )
    if (
        session.exemplar_candidate_id not in loaded.candidate_ids
        or session.records[:len(loaded.ordered_records)]
        != list(loaded.ordered_records)
    ):
        _deny("h1_derived_exemplar_capture_changed")
    return loaded


def _lease_bound_capture(
    capture_ref: str, *, target_origin: str, owner_persona_id: str,
    member_persona_id: str, envelope: Any, owner_session_id: str,
    member_session_id: str,
) -> float:
    """Return a conservative deadline for one exact live capture lease."""

    before = time.monotonic()
    remaining = lease_native_ordered_capture(
        capture_ref,
        requested_seconds=_TTL_SECONDS,
        expected_target_origin=target_origin,
        expected_source_persona_id=owner_persona_id,
        expected_peer_persona_id=member_persona_id,
        expected_envelope_id=envelope.envelope_id,
        expected_envelope_signature=envelope.attestation_signature,
        expected_source_session_id=owner_session_id,
        expected_peer_session_id=member_session_id,
    )
    return before + remaining


@router.post("/h1-derived-exemplar-start")
async def start_h1_derived_exemplar(
    req: StartH1DerivedExemplarRequest, response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    try:
        envelope, capture_envelope, snapshot, admission, owner, member, sessions = await _context(
            envelope_id=req.envelope_id,
            exemplar_capture_envelope_id=req.exemplar_capture_envelope_id,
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
            expected_envelope_id=capture_envelope.envelope_id,
            expected_envelope_signature=capture_envelope.attestation_signature,
            expected_source_session_id=sessions[owner.persona_id],
            expected_peer_session_id=sessions[member.persona_id],
        )
        _scope_records(loaded.ordered_records, admission)
        creation_ref, baseline_ref = _discovery(
            loaded, req.exemplar_candidate_id, owner.persona_id,
            member.persona_id,
        )
        async with _LOCK:
            _purge()
            if len(_SESSIONS) >= _MAX_SESSIONS:
                _deny("h1_derived_session_capacity_exceeded")
            if len(_STARTED) >= _MAX_STARTS:
                _deny("h1_derived_start_budget_exhausted")
            start_key = stable_hash("h1_derived_exemplar_start", {
                "capture_ref": loaded.capture_ref,
                "exemplar_capture_envelope_signature": capture_envelope.attestation_signature,
            })
            if start_key in _STARTED:
                _deny("h1_derived_exemplar_already_started")
            driver.ensure_capture_available()
            lease_deadline = _lease_bound_capture(
                loaded.capture_ref,
                target_origin=snapshot.target_origin,
                owner_persona_id=owner.persona_id,
                member_persona_id=member.persona_id,
                envelope=capture_envelope,
                owner_session_id=sessions[owner.persona_id],
                member_session_id=sessions[member.persona_id],
            )
            _STARTED[start_key] = time.monotonic() + 15 * 60
            pointer = await _identity_pointer(
                identity_url=req.identity_url, origin=snapshot.target_origin,
                admission=admission, owner=owner, member=member, sessions=sessions,
            )
            session_ref = stable_hash("h1_derived_exemplar_session", {
                "nonce": secrets.token_hex(16),
                "capture_ref": loaded.capture_ref,
                "candidate_id": req.exemplar_candidate_id,
                "envelope_signature": envelope.attestation_signature,
                "exemplar_capture_envelope_signature": capture_envelope.attestation_signature,
                "h1_review_digest": snapshot.review_digest,
            })
            session = _ExemplarSession(
                session_ref=session_ref,
                exemplar_capture_ref=loaded.capture_ref,
                exemplar_candidate_id=req.exemplar_candidate_id,
                exemplar_creation_ref=creation_ref,
                exemplar_capture_envelope_id=capture_envelope.envelope_id,
                exemplar_capture_envelope_signature=capture_envelope.attestation_signature,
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
                records=[copy.deepcopy(item) for item in loaded.ordered_records],
                phase_refs=[baseline_ref],
                attestations=[NativePhaseAttestation(
                    source_ref=baseline_ref,
                    record_index=len(loaded.ordered_records) - 1,
                    actor_persona_id=member.persona_id,
                    native_session_id=sessions[member.persona_id],
                )],
                started_at=min(time.monotonic(), lease_deadline - _TTL_SECONDS),
            )
            _SESSIONS[session_ref] = session
            return _session_summary(session)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, (
            H1DerivedExemplarDenied, H1OneUseExemplarDenied,
            H1ActiveAdmissionError, NativeCaptureStoreError, AuthorizationDenied,
        )) else "h1_derived_exemplar_start_denied"
        detail: str | dict[str, str] = reason
        if reason == "secure_exemplar_creation_record_required":
            detail = {
                "reason": reason,
                "guided_route": "/v1/foundry/h1-derived-guided-capture-start",
                "capture_role": "secure_exemplar",
                "required_envelope_workflows": CONTROLLED_WORKFLOW,
                "required_phases": (
                    "create_synthetic_resource, produce_derived_handle, "
                    "member_baseline_read"
                ),
                "next_step": (
                    "Start the guided capture with the same H1 program, identity "
                    "URL, provisioned owner and member personas, and a signed "
                    "controlled-only envelope. Observe owner creation, owner "
                    "derived-handle production, then member baseline read. Use "
                    "its retained capture and candidate refs here."
                ),
            }
        raise HTTPException(status_code=409, detail=detail) from exc


@router.get("/h1-derived-exemplar/{session_ref}/status")
async def h1_derived_exemplar_status(
    session_ref: str, _: None = Depends(_operator_token),
) -> dict[str, Any]:
    async with _LOCK:
        _purge()
        session = _SESSIONS.get(session_ref)
        if session is None:
            raise HTTPException(status_code=409, detail="h1_derived_session_unavailable")
        return _session_summary(session)


@router.post("/h1-derived-exemplar-suggest-locators")
async def suggest_h1_derived_exemplar_locators(
    req: SuggestH1DerivedLocatorsRequest, response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    """Show value-free field paths after exact scope and session rechecks."""

    response.headers["Cache-Control"] = "no-store"
    async with _LOCK:
        try:
            _purge()
            session = _SESSIONS.get(req.session_ref)
            if (
                session is None or session.phase_live or session.finish_attempted
                or len(session.phase_refs) != 7
                or req.fresh_capture_ref == session.exemplar_capture_ref
            ):
                _deny("h1_derived_suggestion_capture_unavailable")
            envelope, capture_envelope, snapshot, admission, owner, member, sessions = await _context(
                envelope_id=session.envelope_id,
                exemplar_capture_envelope_id=session.exemplar_capture_envelope_id,
                h1_program_handle=session.h1_program_handle,
                identity_url=session.identity_url,
                owner_persona_id=session.owner_persona_id,
                member_persona_id=session.member_persona_id,
                expected_review_digest=session.h1_review_digest,
            )
            if (
                envelope.attestation_signature != session.envelope_signature
                or capture_envelope.attestation_signature
                != session.exemplar_capture_envelope_signature
                or snapshot.target_origin != session.target_origin
                or sessions[owner.persona_id] != session.owner_session_id
                or sessions[member.persona_id] != session.member_session_id
            ):
                _deny("h1_derived_suggestion_binding_changed")
            _reload_exemplar(session, capture_envelope)
            _scope_records(session.records, admission)
            fresh = load_native_ordered_capture(
                req.fresh_capture_ref,
                expected_target_origin=session.target_origin,
                expected_source_persona_id=owner.persona_id,
                expected_peer_persona_id=member.persona_id,
                expected_envelope_id=envelope.envelope_id,
                expected_envelope_signature=envelope.attestation_signature,
                expected_source_session_id=session.owner_session_id,
                expected_peer_session_id=session.member_session_id,
            )
            _scope_records(fresh.ordered_records, admission)
            fresh_creation_ref, _ = _discovery(
                fresh, req.fresh_candidate_id, owner.persona_id,
                member.persona_id,
            )
            suggested = suggest_derived_artifact_exemplar_locators(
                exemplar_records=session.records,
                exemplar_candidate_id=session.exemplar_candidate_id,
                exemplar_creation_source_ref=session.exemplar_creation_ref,
                phase_source_refs=tuple(session.phase_refs),
                fresh_capture=fresh,
                fresh_candidate_id=req.fresh_candidate_id,
                fresh_creation_source_ref=fresh_creation_ref,
            )
            return {
                **suggested,
                "session_ref": session.session_ref,
                "fresh_capture_ref": fresh.capture_ref,
                "fresh_candidate_id": req.fresh_candidate_id,
                "target_traffic_sent": False,
            }
        except Exception as exc:
            reason = str(exc) if isinstance(exc, (
                H1DerivedExemplarDenied, H1OneUseExemplarDenied,
                H1ActiveAdmissionError, NativeCaptureStoreError,
                DerivedLocatorSuggestionDenied, AuthorizationDenied,
            )) else "h1_derived_suggestion_denied"
            raise HTTPException(status_code=409, detail=reason) from exc


@router.post("/h1-derived-exemplar-observe-phase")
async def observe_h1_derived_phase(
    req: ObserveH1DerivedPhaseRequest, response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    async with _LOCK:
        try:
            _purge()
            session = _SESSIONS.get(req.session_ref)
            if session is None or session.phase_live:
                _deny("h1_derived_session_unavailable")
            index = len(session.phase_refs) - 1
            if index != req.phase_index or index >= 6 or index in session.attempted_phases:
                _deny("h1_derived_phase_order_invalid")
            envelope, capture_envelope, snapshot, admission, _, _, sessions = await _context(
                envelope_id=session.envelope_id,
                exemplar_capture_envelope_id=session.exemplar_capture_envelope_id,
                h1_program_handle=session.h1_program_handle,
                identity_url=session.identity_url,
                owner_persona_id=session.owner_persona_id,
                member_persona_id=session.member_persona_id,
                expected_review_digest=session.h1_review_digest,
            )
            if (
                envelope.attestation_signature != session.envelope_signature
                or capture_envelope.attestation_signature
                != session.exemplar_capture_envelope_signature
                or snapshot.target_origin != session.target_origin
                or sessions[session.owner_persona_id] != session.owner_session_id
                or sessions[session.member_persona_id] != session.member_session_id
            ):
                _deny("h1_derived_phase_binding_changed")
            _reload_exemplar(session, capture_envelope)
            role = _PHASE_ROLES[index]
            persona_id = session.owner_persona_id if role == "owner" else session.member_persona_id
            binding = await driver.persona_session_binding(persona_id)
            if not _exact_url(binding.current_url, session.target_origin) or not admission.allows(binding.current_url):
                _deny("h1_derived_phase_window_out_of_scope")
            session.attempted_phases.add(index)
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
                _deny("h1_derived_phase_capture_ambiguous")
            _scope_records(artifact.records, admission)
            record = artifact.records[0]
            if (
                record.get("action") != "network_capture"
                or record.get("type") != "fetch"
                or record.get("method") not in _PHASE_METHODS[index]
                or record.get("response_status") not in _PHASE_STATUSES[index]
            ):
                _deny("h1_derived_phase_operation_invalid")
            copied = dict(record)
            copied["id"] = stable_hash("h1_derived_phase_record", {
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
                H1DerivedExemplarDenied, H1OneUseExemplarDenied,
                H1ActiveAdmissionError, NativeCaptureStoreError,
                AuthorizationDenied,
            )) else "h1_derived_phase_capture_denied"
            raise HTTPException(status_code=409, detail=reason) from exc


@router.post("/h1-derived-exemplar-finish")
async def finish_h1_derived_exemplar(
    req: FinishH1DerivedExemplarRequest, response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    async with _LOCK:
        session: _ExemplarSession | None = None
        try:
            _purge()
            session = _SESSIONS.get(req.session_ref)
            if (
                session is None or session.phase_live or session.finish_attempted
                or len(session.phase_refs) != 7
            ):
                _deny("h1_derived_phase_set_incomplete")
            envelope, capture_envelope, snapshot, admission, owner, member, sessions = await _context(
                envelope_id=session.envelope_id,
                exemplar_capture_envelope_id=session.exemplar_capture_envelope_id,
                h1_program_handle=session.h1_program_handle,
                identity_url=session.identity_url,
                owner_persona_id=session.owner_persona_id,
                member_persona_id=session.member_persona_id,
                expected_review_digest=session.h1_review_digest,
            )
            if (
                envelope.attestation_signature != session.envelope_signature
                or capture_envelope.attestation_signature
                != session.exemplar_capture_envelope_signature
                or snapshot.target_origin != session.target_origin
                or sessions[owner.persona_id] != session.owner_session_id
                or sessions[member.persona_id] != session.member_session_id
                or req.fresh_capture_ref == session.exemplar_capture_ref
            ):
                _deny("h1_derived_exemplar_binding_changed")
            _reload_exemplar(session, capture_envelope)
            _scope_records(session.records, admission)
            fresh = load_native_ordered_capture(
                req.fresh_capture_ref,
                expected_target_origin=session.target_origin,
                expected_source_persona_id=owner.persona_id,
                expected_peer_persona_id=member.persona_id,
                expected_envelope_id=envelope.envelope_id,
                expected_envelope_signature=envelope.attestation_signature,
                expected_source_session_id=session.owner_session_id,
                expected_peer_session_id=session.member_session_id,
            )
            _scope_records(fresh.ordered_records, admission)
            fresh_creation_ref, _ = _discovery(
                fresh, req.fresh_candidate_id, owner.persona_id,
                member.persona_id,
            )
            ledger = ValueLineageLedger(session.records)
            discovery = ValueLineageLedger(
                session.records[:session.attestations[0].record_index + 1]
            )
            try:
                exemplar_candidate = next(
                    item for item in discovery.artifact_candidates
                    if item.candidate_id == session.exemplar_candidate_id
                )
            except StopIteration as exc:
                raise H1DerivedExemplarDenied(
                    "h1_derived_exemplar_candidate_changed"
                ) from exc
            proposal = compile_derived_artifact_exemplar_profile(
                exemplar_records=session.records,
                exemplar_capture_digest=ledger.capture_digest,
                exemplar_owner_persona_id=session.owner_persona_id,
                exemplar_member_persona_id=session.member_persona_id,
                exemplar_owner_session_id=session.owner_session_id,
                exemplar_member_session_id=session.member_session_id,
                exemplar_native_phase_attestations=tuple(session.attestations),
                fresh_capture=fresh,
                fresh_candidate_id=req.fresh_candidate_id,
                fresh_owner_persona_id=session.owner_persona_id,
                fresh_member_persona_id=session.member_persona_id,
                selection=req.selection.selected(
                    exemplar_candidate=exemplar_candidate,
                    exemplar_creation_ref=session.exemplar_creation_ref,
                    fresh_creation_ref=fresh_creation_ref,
                    phase_refs=tuple(session.phase_refs),
                ),
            )
            profile = proposal.private_profile()
            profile["identity_response_format"] = "json_email"
            profile["identity_email_pointer"] = session.identity_email_pointer
            profile["h1_min_request_interval_seconds"] = 1.0
            profile_ref = DerivedArtifactProfileInput.model_validate(profile).reference()
            _purge()
            if (
                len(_PROPOSALS) >= _MAX_PROPOSALS
                or proposal.proposal_ref in _PROPOSALS
            ):
                _deny("h1_derived_proposal_capacity_exceeded")
            session.finish_attempted = True
            session.attempted_fresh_capture_ref = fresh.capture_ref
            pointer = await _identity_pointer(
                identity_url=session.identity_url, origin=session.target_origin,
                admission=admission, owner=owner, member=member,
                sessions=sessions,
            )
            if pointer != session.identity_email_pointer:
                _deny("h1_derived_identity_pointer_changed")
            exemplar_deadline = _lease_bound_capture(
                session.exemplar_capture_ref,
                target_origin=session.target_origin,
                owner_persona_id=owner.persona_id,
                member_persona_id=member.persona_id,
                envelope=capture_envelope,
                owner_session_id=session.owner_session_id,
                member_session_id=session.member_session_id,
            )
            fresh_deadline = _lease_bound_capture(
                fresh.capture_ref,
                target_origin=session.target_origin,
                owner_persona_id=owner.persona_id,
                member_persona_id=member.persona_id,
                envelope=envelope,
                owner_session_id=session.owner_session_id,
                member_session_id=session.member_session_id,
            )
            review_deadline = min(
                time.monotonic() + _TTL_SECONDS,
                exemplar_deadline,
                fresh_deadline,
            )
            durable_cleanup_obligation_bound = await H1_OWNED_CLEANUP_OBLIGATIONS.bind_proposal(
                capture_ref=fresh.capture_ref,
                candidate_id=req.fresh_candidate_id,
                proposal_ref=proposal.proposal_ref,
                profile_ref=profile_ref,
            )
            _PROPOSALS[proposal.proposal_ref] = _PrivateProposal(
                proposal_ref=proposal.proposal_ref,
                profile_ref=profile_ref,
                profile_json=json.dumps(profile, sort_keys=True, separators=(",", ":"), allow_nan=False),
                exemplar_capture_ref=session.exemplar_capture_ref,
                capture_ref=fresh.capture_ref,
                candidate_id=req.fresh_candidate_id,
                exemplar_capture_envelope_id=capture_envelope.envelope_id,
                exemplar_capture_envelope_signature=capture_envelope.attestation_signature,
                envelope_id=envelope.envelope_id,
                envelope_signature=envelope.attestation_signature,
                h1_program_handle=snapshot.handle,
                h1_review_digest=snapshot.review_digest,
                target_origin=session.target_origin,
                identity_url=session.identity_url,
                owner_persona_id=owner.persona_id,
                member_persona_id=member.persona_id,
                owner_session_id=session.owner_session_id,
                member_session_id=session.member_session_id,
                expires_at=review_deadline,
                durable_cleanup_obligation_bound=durable_cleanup_obligation_bound,
            )
            del _SESSIONS[session.session_ref]
            return {
                "status": "proposed",
                "proposal": proposal.summary(),
                "profile_ref": profile_ref,
                "capture_ref": fresh.capture_ref,
                "candidate_id": req.fresh_candidate_id,
                "review_expires_at": datetime.fromtimestamp(
                    time.time() + max(0, review_deadline - time.monotonic()),
                    timezone.utc,
                ).isoformat(),
                "fresh_owned_state_retained": True,
                "fresh_cleanup_required_if_abandoned": True,
                "durable_cleanup_obligation_bound": durable_cleanup_obligation_bound,
                "executable": False,
                "finding_authority": False,
                "promotion_authority": False,
            }
        except Exception as exc:
            reason = str(exc) if isinstance(exc, (
                H1DerivedExemplarDenied, H1OneUseExemplarDenied,
                H1ActiveAdmissionError, NativeCaptureStoreError,
                ExemplarProfileDenied, AuthorizationDenied,
                H1OwnedCleanupObligationDenied,
            )) else "h1_derived_exemplar_finish_denied"
            detail: str | dict[str, Any] = reason
            if session is not None and session.finish_attempted:
                detail = {
                    "reason": reason,
                    "status": "terminal_finish_refused",
                    "fresh_capture_ref": session.attempted_fresh_capture_ref,
                    "h1_program_handle": session.h1_program_handle,
                    "target_origin": session.target_origin,
                    "owner_persona_id": session.owner_persona_id,
                    "manual_owner_cleanup_required": True,
                    "manual_independent_retirement_verification_required": True,
                    "cleanup_verified": False,
                    "orphan_possible": True,
                    "proposal_created": False,
                }
            raise HTTPException(status_code=409, detail=detail) from exc


@router.post("/h1-derived-exemplar-reviewed-profile")
async def reviewed_h1_derived_profile(
    req: ReviewedH1DerivedProfileRequest, response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    """Release private profile only after a separate signed, capture-bound review."""

    response.headers["Cache-Control"] = "no-store"
    async with _LOCK:
        try:
            _purge()
            proposal = _PROPOSALS.get(req.proposal_ref)
            if proposal is None:
                _deny("h1_derived_proposal_unavailable")
            envelope, capture_envelope, snapshot, admission, owner, member, sessions = await _context(
                envelope_id=proposal.envelope_id,
                exemplar_capture_envelope_id=proposal.exemplar_capture_envelope_id,
                h1_program_handle=proposal.h1_program_handle,
                identity_url=proposal.identity_url,
                owner_persona_id=proposal.owner_persona_id,
                member_persona_id=proposal.member_persona_id,
                expected_review_digest=proposal.h1_review_digest,
            )
            reviewed = get_envelope(req.reviewed_profile_envelope_id)
            if reviewed is None or reviewed.envelope_id == envelope.envelope_id:
                _deny("h1_derived_review_envelope_unavailable")
            for workflow in (
                DERIVED_ARTIFACT_WORKFLOW,
                f"{DERIVED_ARTIFACT_WORKFLOW}:{proposal.profile_ref}",
                f"{DERIVED_ARTIFACT_WORKFLOW}:{proposal.capture_ref}:{proposal.profile_ref}",
            ):
                reviewed.authorize_action(
                    target_origin=proposal.target_origin, workflow=workflow,
                )
            snapshot.admit(reviewed, expected_review_digest=proposal.h1_review_digest)
            if (
                envelope.attestation_signature != proposal.envelope_signature
                or capture_envelope.attestation_signature
                != proposal.exemplar_capture_envelope_signature
                or snapshot.target_origin != proposal.target_origin
                or reviewed.researcher_identity != envelope.researcher_identity
                or reviewed.target_handle != envelope.target_handle
                or reviewed.authorization_basis != envelope.authorization_basis
                or reviewed.legal_posture != envelope.legal_posture
                or reviewed.authorized_origins != [proposal.target_origin]
                or reviewed.provisioned_persona_ids_by_origin
                != envelope.provisioned_persona_ids_by_origin
                or reviewed.signup_persona_ids_by_origin
                != envelope.signup_persona_ids_by_origin
                or reviewed.signup_recipe_ids_by_origin
                != envelope.signup_recipe_ids_by_origin
                or reviewed.signup_recipe_ids_by_origin_and_persona
                != envelope.signup_recipe_ids_by_origin_and_persona
                or reviewed.h1_capture_urls_by_origin_and_persona
                or envelope.h1_capture_urls_by_origin_and_persona
                or reviewed.max_accounts_per_service != envelope.max_accounts_per_service
                or sessions[owner.persona_id] != proposal.owner_session_id
                or sessions[member.persona_id] != proposal.member_session_id
                or not admission.allows(proposal.identity_url)
            ):
                _deny("h1_derived_review_binding_changed")
            exemplar = load_native_ordered_capture(
                proposal.exemplar_capture_ref,
                expected_target_origin=proposal.target_origin,
                expected_source_persona_id=owner.persona_id,
                expected_peer_persona_id=member.persona_id,
                expected_envelope_id=capture_envelope.envelope_id,
                expected_envelope_signature=capture_envelope.attestation_signature,
                expected_source_session_id=proposal.owner_session_id,
                expected_peer_session_id=proposal.member_session_id,
            )
            _scope_records(exemplar.ordered_records, admission)
            fresh = load_native_ordered_capture(
                proposal.capture_ref,
                expected_target_origin=proposal.target_origin,
                expected_source_persona_id=owner.persona_id,
                expected_peer_persona_id=member.persona_id,
                expected_envelope_id=envelope.envelope_id,
                expected_envelope_signature=envelope.attestation_signature,
                expected_source_session_id=proposal.owner_session_id,
                expected_peer_session_id=proposal.member_session_id,
            )
            if proposal.candidate_id not in fresh.candidate_ids:
                _deny("h1_derived_review_candidate_unavailable")
            _scope_records(fresh.ordered_records, admission)
            profile = json.loads(proposal.profile_json)
            if DerivedArtifactProfileInput.model_validate(profile).reference() != proposal.profile_ref:
                _deny("h1_derived_review_profile_changed")
            # Once the response is built, treat its private profile as released even
            # if the client disconnects. A later abandonment cannot revoke a copy.
            proposal.profile_released = True
            return {
                "status": "reviewed_profile_available",
                "proposal_ref": proposal.proposal_ref,
                "profile_ref": proposal.profile_ref,
                "capture_ref": proposal.capture_ref,
                "candidate_id": proposal.candidate_id,
                "profile": profile,
                "reviewed_profile_envelope_id": reviewed.envelope_id,
                "fresh_cleanup_required_if_abandoned": True,
                "durable_cleanup_obligation_bound": proposal.durable_cleanup_obligation_bound,
                "executable": False,
                "finding_authority": False,
                "promotion_authority": False,
            }
        except Exception as exc:
            reason = str(exc) if isinstance(exc, (
                H1DerivedExemplarDenied, H1OneUseExemplarDenied,
                H1ActiveAdmissionError, NativeCaptureStoreError,
                AuthorizationDenied,
            )) else "h1_derived_review_denied"
            raise HTTPException(status_code=409, detail=reason) from exc


@router.post("/h1-derived-exemplar-abandon")
async def abandon_h1_derived_proposal(
    req: AbandonH1DerivedProposalRequest, response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    """Close a proposal locally; leave the owned-object obligation visible.

    The compiled cleanup request has no independently observed owner read for
    the fresh object. A member denial alone cannot prove that it was retired,
    so this route must not dispatch cleanup or claim that the capture is safe
    to discard. No current H1 fetch or target request is needed for local
    abandonment, including when the program's scope has since changed.
    """

    response.headers["Cache-Control"] = "no-store"
    async with _LOCK:
        _purge()
        proposal = _PROPOSALS.get(req.proposal_ref)
        if proposal is None:
            raise HTTPException(status_code=409, detail="h1_derived_proposal_unavailable")
        if (
            proposal.profile_ref != req.profile_ref
            or proposal.capture_ref != req.capture_ref
            or proposal.candidate_id != req.candidate_id
        ):
            raise HTTPException(status_code=409, detail="h1_derived_abandon_binding_mismatch")
        try:
            obligation = await H1_OWNED_CLEANUP_OBLIGATIONS.mark_abandoned_proposal(
                capture_ref=proposal.capture_ref,
                candidate_id=proposal.candidate_id,
                proposal_ref=proposal.proposal_ref,
                profile_ref=proposal.profile_ref,
            )
        except H1OwnedCleanupObligationDenied as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        del _PROPOSALS[req.proposal_ref]
        cleanup_verified = obligation["state"] == "verified"
        return {
            "status": "abandoned",
            "proposal_ref": proposal.proposal_ref,
            "profile_ref": proposal.profile_ref,
            "capture_ref": proposal.capture_ref,
            "candidate_id": proposal.candidate_id,
            "h1_program_handle": proposal.h1_program_handle,
            "target_origin": proposal.target_origin,
            "owner_persona_id": proposal.owner_persona_id,
            "profile_previously_released": proposal.profile_released,
            "fresh_owned_state_retirement_unverified": not cleanup_verified,
            "fresh_capture_invalidated": False,
            "cleanup_verified": cleanup_verified,
            "verified_cleanup_receipt_id": obligation["verified_receipt_id"],
            "durable_cleanup_obligation_state": obligation["state"],
            "orphan_possible": not cleanup_verified,
            "manual_owner_cleanup_required": not cleanup_verified,
            "manual_independent_retirement_verification_required": not cleanup_verified,
            "executable": False,
            "finding_authority": False,
            "promotion_authority": False,
        }


@router.post("/h1-derived-exemplar-cancel")
async def cancel_h1_derived_exemplar(
    req: CancelH1DerivedExemplarRequest,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    async with _LOCK:
        session = _SESSIONS.get(req.session_ref)
        if session is None or session.phase_live:
            raise HTTPException(status_code=409, detail="h1_derived_session_unavailable")
        del _SESSIONS[req.session_ref]
        return {
            "status": "canceled",
            "owned_cleanup_required_if_abandoned": True,
            "h1_program_handle": session.h1_program_handle,
            "target_origin": session.target_origin,
            "owner_persona_id": session.owner_persona_id,
            "attempted_fresh_capture_ref": session.attempted_fresh_capture_ref,
            "manual_owner_cleanup_required": True,
            "manual_independent_retirement_verification_required": True,
            "cleanup_verified": False,
            "executable": False,
        }
