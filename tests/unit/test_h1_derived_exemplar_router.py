"""Hermetic H1 S24 native exemplar caller and signed review gate."""

from __future__ import annotations

import asyncio
import copy
import json
import uuid
from types import SimpleNamespace

import httpx
import pytest
from fastapi import HTTPException, Response
from pydantic import ValidationError

from core.behavior.active import CONTROLLED_WORKFLOW
from core.behavior.derived_artifact_experiment import DERIVED_ARTIFACT_WORKFLOW
from core.behavior.lineage import ValueLineageLedger
from core.behavior.native_capture_store import LoadedNativeOrderedCapture, NativeCaptureStoreError
from core.behavior.native_scan_lead_store import H1NativeScanLeadDenied
from core.behavior import h1_scan_profile_binding
from core.behavior.normalize import stable_hash
from core.bounty.h1_active_admission import H1ActiveAdmissionError
from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.foundry.authorization import AuthorizationEnvelope
from core.server.routers import h1_derived_exemplar as route
from core.server.routers.driver import PersonaCaptureArtifact
from tests.unit.test_derived_artifact_exemplar_profile import (
    MEMBER, ORIGIN, OWNER, SESSION_MEMBER, SESSION_OWNER, _fixture,
)
from tests.unit.test_h1_active_admission import (
    HANDLE as H1_HANDLE, ORIGIN as H1_ORIGIN, TARGET as H1_TARGET,
    _client as h1_client, _program as h1_program,
)


def _capture(records, envelope) -> LoadedNativeOrderedCapture:
    ledger = ValueLineageLedger(records)
    return LoadedNativeOrderedCapture(
        capture_ref=stable_hash("native_ordered_capture", ledger.capture_digest),
        target_origin=ORIGIN,
        source_persona_id=OWNER,
        peer_persona_id=MEMBER,
        envelope_id=envelope.envelope_id,
        envelope_signature=envelope.attestation_signature,
        source_session_id=SESSION_OWNER,
        peer_session_id=SESSION_MEMBER,
        candidate_ids=tuple(item.candidate_id for item in ledger.artifact_candidates),
        ordered_records=tuple(copy.deepcopy(records)),
    )


def _harness(monkeypatch, *, altered_phase=None, vulnerable=False):
    kwargs, old_values, fresh_values = _fixture(navigation=False)
    base_records = copy.deepcopy(kwargs["exemplar_records"][:3])
    phases = copy.deepcopy(kwargs["exemplar_records"][3:])
    assert len(phases) == 6
    if vulnerable:
        phases[2]["response_status"] = 200
        phases[2]["response_body"] = json.dumps({
            "documentId": old_values[0], "body": old_values[3],
        })
        owner_absence = copy.deepcopy(phases[0])
        owner_absence.update({
            "id": "p7-owner-absence", "persona_id": OWNER,
            "response_status": 404,
            "response_body": json.dumps({"error": "not_found"}),
        })
        phases.append(owner_absence)
    if altered_phase is not None:
        index, changes = altered_phase
        phases[index].update(changes)

    envelope = AuthorizationEnvelope(
        envelope_id="a" * 32,
        researcher_identity="owned_researcher",
        target_handle="owned_program",
        authorized_origins=[ORIGIN],
        authorization_basis="Reviewed current H1 policy and scope",
        disclosure_attestation=True,
        allowed_workflows=[CONTROLLED_WORKFLOW, DERIVED_ARTIFACT_WORKFLOW],
        provisioned_persona_ids_by_origin={ORIGIN: [OWNER, MEMBER]},
        max_accounts_per_service=2,
    )
    envelope.sign()
    capture_envelope = copy.deepcopy(envelope)
    capture_envelope.envelope_id = "b" * 32
    capture_envelope.allowed_workflows = [CONTROLLED_WORKFLOW]
    capture_envelope.sign()
    fresh_records = copy.deepcopy(kwargs["fresh_capture"].ordered_records)
    for record in fresh_records:
        if record["persona_id"] == "owner-fresh":
            record["persona_id"] = OWNER
    base = _capture(base_records, capture_envelope)
    fresh = _capture(fresh_records, envelope)
    captures = {base.capture_ref: base, fresh.capture_ref: fresh}
    owner = SimpleNamespace(persona_id=OWNER, email="owner@owned.test")
    member = SimpleNamespace(persona_id=MEMBER, email="member@example.test")
    admission = SimpleNamespace(allows=lambda url: url.startswith(ORIGIN + "/"))

    def admit(candidate, *, expected_review_digest=None):
        assert expected_review_digest in {None, "d" * 64}
        assert candidate.is_approved()
        return admission

    snapshot = SimpleNamespace(
        target_origin=ORIGIN, handle="owned_program",
        review_digest="d" * 64, admit=admit,
    )
    sessions = {OWNER: SESSION_OWNER, MEMBER: SESSION_MEMBER}

    async def context(**passed):
        assert passed["envelope_id"] == envelope.envelope_id
        assert passed["exemplar_capture_envelope_id"] == capture_envelope.envelope_id
        assert passed["h1_program_handle"] == snapshot.handle
        assert passed["owner_persona_id"] == OWNER
        assert passed["member_persona_id"] == MEMBER
        assert passed.get("expected_review_digest") in {None, snapshot.review_digest}
        return envelope, capture_envelope, snapshot, admission, owner, member, sessions

    identity_calls = []

    async def identity(**passed):
        assert passed["identity_url"] == ORIGIN + "/identity"
        identity_calls.append(passed)
        return "/account/email"

    def load(ref, **expected):
        selected = captures.get(ref)
        if selected is None:
            raise NativeCaptureStoreError("native_capture_unavailable")
        for key, value in expected.items():
            if value is not None and getattr(selected, key.removeprefix("expected_")) != value:
                raise NativeCaptureStoreError("native_capture_binding_mismatch")
        return selected

    lease_calls = []
    cleanup_calls = []

    class CleanupStore:
        async def close_exemplar_verified(self, **passed):
            cleanup_calls.append(("close_exemplar_verified", passed))
            return "h1_exemplar_cleanup_proof:" + "e" * 64

        async def bind_proposal(self, **passed):
            cleanup_calls.append(("bind_proposal", passed))
            return True

        async def mark_abandoned_proposal(self, **passed):
            cleanup_calls.append(("abandon_proposal", passed))
            return {"state": "abandoned", "verified_receipt_id": None}

    def lease(ref, *, requested_seconds, **expected):
        assert requested_seconds == route._TTL_SECONDS
        load(ref, **expected)
        lease_calls.append((ref, expected))
        return requested_seconds

    async def binding(persona_id):
        return SimpleNamespace(
            persona_id=persona_id,
            session_id=sessions[persona_id],
            current_url=ORIGIN + "/research",
        )

    observation_calls = []

    async def observe(*, target_url, persona_id, dwell_seconds, on_started):
        assert target_url == ORIGIN + "/research"
        assert dwell_seconds == 0.1
        index = len(observation_calls)
        record = copy.deepcopy(phases[index])
        assert record["persona_id"] == persona_id
        record["action"] = "network_capture"
        record["type"] = "fetch"
        observation_calls.append((persona_id, target_url))
        on_started()
        return PersonaCaptureArtifact(
            persona_id=persona_id, path="/private/unused",
            records=(record,), captured_bytes=1024,
            limit_reached=False, page_url=target_url,
            session_id=sessions[persona_id],
        )

    monkeypatch.setattr(route, "_context", context)
    monkeypatch.setattr(route, "_identity_pointer", identity)
    monkeypatch.setattr(route, "load_native_ordered_capture", load)
    monkeypatch.setattr(route, "lease_native_ordered_capture", lease)
    monkeypatch.setattr(route, "H1_OWNED_CLEANUP_OBLIGATIONS", CleanupStore())
    monkeypatch.setattr(route.driver, "persona_session_binding", binding)
    monkeypatch.setattr(route.driver, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(route.driver, "capture_persona_observation", observe)
    route._STARTED.clear()
    route._SESSIONS.clear()
    route._PROPOSALS.clear()
    return SimpleNamespace(
        kwargs=kwargs, old=old_values, fresh_values=fresh_values,
        envelope=envelope, capture_envelope=capture_envelope, base=base, fresh=fresh,
        phases=phases, identity_calls=identity_calls,
        observation_calls=observation_calls, lease_calls=lease_calls,
        cleanup_calls=cleanup_calls,
    )


def _start(harness):
    return route.StartH1DerivedExemplarRequest(
        envelope_id=harness.envelope.envelope_id,
        exemplar_capture_envelope_id=harness.capture_envelope.envelope_id,
        h1_program_handle="owned_program",
        identity_url=ORIGIN + "/identity",
        exemplar_capture_ref=harness.base.capture_ref,
        exemplar_candidate_id=harness.base.candidate_ids[0],
        owner_persona_id=OWNER,
        member_persona_id=MEMBER,
    )


def _selection(harness):
    source = harness.kwargs["selection"]
    return route.ExemplarSelectionInput.model_validate({
        name: value.to_dict() if hasattr(value, "to_dict") else value
        for name, value in vars(source).items()
        if name not in {
            "exemplar_candidate_id", "exemplar_creation_source_ref",
            "fresh_creation_source_ref", "phase_source_refs",
            "producer_handle_locator", "baseline_handle_locator",
        }
    })


def _linked_lead(monkeypatch, harness, *, exemplar_kind="secure_exemplar"):
    """Supply an already verified scan lead and two durable guided handoffs."""

    ref = route.H1ExemplarOriginalScanLead(
        scan_id=str(uuid.uuid4()),
        capture_ref="native_ordered_capture:" + "1" * 64,
        candidate_id="artifact_lineage_candidate:" + "2" * 64,
    )
    lead = SimpleNamespace(
        scan_id=ref.scan_id, capture_ref=ref.capture_ref,
        candidate_id=ref.candidate_id,
        lead_manifest_digest="3" * 64,
        shape_ref="h1_operation_shape:" + "4" * 64,
        program_handle="owned_program", review_digest="d" * 64,
        target_origin=ORIGIN, source_persona_id=OWNER,
        peer_persona_id=MEMBER, source_session_id=SESSION_OWNER,
        peer_session_id=SESSION_MEMBER,
    )
    exemplar = SimpleNamespace(
        capture_role=exemplar_kind,
        completion_ref="h1_guided_completion:" + "5" * 64,
        parent_manifest_digest=lead.lead_manifest_digest,
        shape_ref=lead.shape_ref,
        guided_capture_ref=harness.base.capture_ref,
        guided_candidate_id=harness.base.candidate_ids[0],
        guided_envelope_id=harness.capture_envelope.envelope_id,
        guided_envelope_signature=harness.capture_envelope.attestation_signature,
    )
    fresh = SimpleNamespace(
        capture_role="fresh_for_experiment",
        completion_ref="h1_guided_completion:" + "6" * 64,
        parent_manifest_digest=lead.lead_manifest_digest,
        shape_ref=lead.shape_ref,
        guided_capture_ref=harness.fresh.capture_ref,
        guided_candidate_id=harness.fresh.candidate_ids[0],
        guided_envelope_id=harness.envelope.envelope_id,
        guided_envelope_signature=harness.envelope.attestation_signature,
    )

    def load_lead(**passed):
        assert passed["scan_id"] == ref.scan_id
        assert passed["capture_ref"] == ref.capture_ref
        assert passed["candidate_id"] == ref.candidate_id
        assert passed["expected_program_handle"] == "owned_program"
        assert passed["expected_review_digest"] == "d" * 64
        assert passed["expected_target_origin"] == ORIGIN
        assert passed["expected_source_persona_id"] == OWNER
        assert passed["expected_peer_persona_id"] == MEMBER
        assert passed["expected_source_session_id"] == SESSION_OWNER
        assert passed["expected_peer_session_id"] == SESSION_MEMBER
        return lead

    def load_completion(*, lead: object, capture_role: str):
        assert lead is state.lead
        if capture_role == exemplar_kind:
            return state.exemplar
        assert capture_role == "fresh_for_experiment"
        return state.fresh

    state = SimpleNamespace(
        ref=ref, lead=lead, exemplar=exemplar, fresh=fresh,
        secure=exemplar if exemplar_kind == "secure_exemplar" else None,
        vulnerable=exemplar if exemplar_kind == "vulnerable_exemplar" else None,
    )
    monkeypatch.setattr(route, "load_h1_scan_lead", load_lead)
    monkeypatch.setattr(route, "load_guided_completion", load_completion)
    return state


def _reviewed_envelope(harness, profile_ref):
    reviewed = copy.deepcopy(harness.envelope)
    reviewed.envelope_id = "c" * 32
    reviewed.allowed_workflows += [
        f"{DERIVED_ARTIFACT_WORKFLOW}:{profile_ref}",
        f"{DERIVED_ARTIFACT_WORKFLOW}:{harness.fresh.capture_ref}:{profile_ref}",
    ]
    reviewed.sign()
    return reviewed


async def _observe_all(harness, session_ref):
    roles = route._phase_roles(route._SESSIONS[session_ref].exemplar_kind)
    for index, actor in enumerate(roles):
        status = await route.observe_h1_derived_phase(
            route.ObserveH1DerivedPhaseRequest(
                session_ref=session_ref, phase_index=index, dwell_seconds=0.1,
            ), Response(), None,
        )
        assert status["phase_index"] == index + 1
        assert status["executable"] is False
        expected_persona = OWNER if actor == "owner" else MEMBER
        assert harness.observation_calls[-1][0] == expected_persona


async def _propose(harness):
    session_ref = (await route.start_h1_derived_exemplar(
        _start(harness), Response(), None,
    ))["session_ref"]
    await _observe_all(harness, session_ref)
    return await route.finish_h1_derived_exemplar(
        route.FinishH1DerivedExemplarRequest(
            session_ref=session_ref,
            fresh_capture_ref=harness.fresh.capture_ref,
            fresh_candidate_id=harness.fresh.candidate_ids[0],
            selection=_selection(harness),
        ), Response(), None,
    )


def test_schema_rejects_client_raw_records_and_phase_url():
    with pytest.raises(ValidationError):
        route.StartH1DerivedExemplarRequest.model_validate({
            "envelope_id": "a" * 32,
            "exemplar_capture_envelope_id": "b" * 32,
            "h1_program_handle": "owned_program",
            "identity_url": ORIGIN + "/identity",
            "exemplar_capture_ref": "native_ordered_capture:" + "b" * 64,
            "exemplar_candidate_id": "artifact_lineage_candidate:" + "c" * 64,
            "owner_persona_id": OWNER,
            "member_persona_id": MEMBER,
            "raw_records": [],
        })
    with pytest.raises(ValidationError):
        route.ObserveH1DerivedPhaseRequest.model_validate({
            "session_ref": "h1_derived_exemplar_session:" + "d" * 64,
            "phase_index": 0,
            "phase_url": ORIGIN + "/api/private",
        })
    with pytest.raises(ValidationError):
        route.AbandonH1DerivedProposalRequest.model_validate({
            "proposal_ref": "derived_exemplar_profile_proposal:" + "a" * 64,
            "profile_ref": "derived_experiment_profile:" + "b" * 64,
            "capture_ref": "native_ordered_capture:" + "c" * 64,
            "candidate_id": "artifact_lineage_candidate:" + "d" * 64,
            "cleanup_url": ORIGIN + "/api/private",
        })


def test_mounted_h1_exemplar_route_requires_local_operator_token(monkeypatch):
    from core.server.api import app
    from core.server.routers import val_derived_exemplar

    monkeypatch.setattr(
        val_derived_exemplar, "get_config",
        lambda: SimpleNamespace(
            api_host="127.0.0.1",
            security=SimpleNamespace(api_token="synthetic-operator-token"),
        ),
    )
    start_payload = {
        "envelope_id": "a" * 32,
        "exemplar_capture_envelope_id": "b" * 32,
        "h1_program_handle": "owned_program",
        "identity_url": ORIGIN + "/identity",
        "exemplar_capture_ref": "native_ordered_capture:" + "c" * 64,
        "exemplar_candidate_id": "artifact_lineage_candidate:" + "d" * 64,
        "owner_persona_id": OWNER,
        "member_persona_id": MEMBER,
    }
    abandon_payload = {
        "proposal_ref": "derived_exemplar_profile_proposal:" + "a" * 64,
        "profile_ref": "derived_experiment_profile:" + "b" * 64,
        "capture_ref": "native_ordered_capture:" + "c" * 64,
        "candidate_id": "artifact_lineage_candidate:" + "d" * 64,
    }
    paths = (
        ("/v1/foundry/h1-derived-exemplar-start", start_payload),
        ("/v1/foundry/h1-derived-exemplar-suggest-locators", {
            "session_ref": "h1_derived_exemplar_session:" + "e" * 64,
            "fresh_capture_ref": "native_ordered_capture:" + "c" * 64,
            "fresh_candidate_id": "artifact_lineage_candidate:" + "d" * 64,
        }),
        ("/v1/foundry/h1-derived-exemplar-abandon", abandon_payload),
    )

    async def exercise():
        for path, payload in paths:
            assert path in app.openapi()["paths"]
            local = httpx.ASGITransport(app=app, client=("127.0.0.1", 1234))
            async with httpx.AsyncClient(transport=local, base_url="http://localhost") as client:
                denied = await client.post(path, json=payload)
            assert denied.status_code == 401
            assert denied.json()["detail"] == "val_exemplar_operator_token_required"

            remote = httpx.ASGITransport(app=app, client=("203.0.113.7", 1234))
            async with httpx.AsyncClient(transport=remote, base_url="http://localhost") as client:
                denied = await client.post(
                    path, json=payload,
                    headers={"Authorization": "Bearer synthetic-operator-token"},
                )
            assert denied.status_code == 403
            assert denied.json()["detail"] == "val_exemplar_local_operator_required"

    asyncio.run(exercise())


def test_secure_exemplar_compiles_inert_refs_and_separate_signed_review(monkeypatch):
    harness = _harness(monkeypatch)

    async def exercise():
        started = await route.start_h1_derived_exemplar(_start(harness), Response(), None)
        session_ref = started["session_ref"]
        assert started["next_phase"] == "direct_before"
        assert started["owned_cleanup_required_if_abandoned"] is True
        with pytest.raises(HTTPException, match="already_started"):
            await route.start_h1_derived_exemplar(_start(harness), Response(), None)
        assert len(harness.identity_calls) == 1
        await _observe_all(harness, session_ref)
        session = route._SESSIONS[session_ref]
        ledger = ValueLineageLedger(session.records)
        assert tuple(item.source_ref for item in ledger.observations if item.source_ref in session.phase_refs) == tuple(session.phase_refs)
        selection = _selection(harness)
        with pytest.raises(HTTPException, match="exemplar_owned_lineage_unconfirmed"):
            await route.finish_h1_derived_exemplar(
                route.FinishH1DerivedExemplarRequest(
                    session_ref=session_ref,
                    fresh_capture_ref=harness.fresh.capture_ref,
                    fresh_candidate_id=harness.fresh.candidate_ids[0],
                    selection=selection.model_copy(update={"effect_pointer": "/wrong"}),
                ), Response(), None,
            )
        assert len(harness.identity_calls) == 1
        assert session.finish_attempted is False
        finished = await route.finish_h1_derived_exemplar(
            route.FinishH1DerivedExemplarRequest(
                session_ref=session_ref,
                fresh_capture_ref=harness.fresh.capture_ref,
                fresh_candidate_id=harness.fresh.candidate_ids[0],
                selection=selection,
            ), Response(), None,
        )
        assert finished["status"] == "proposed"
        assert finished["durable_cleanup_obligation_bound"] is True
        assert finished["executable"] is False
        assert finished["finding_authority"] is False
        assert "profile" not in finished
        assert finished["profile_ref"].startswith("derived_experiment_profile:")
        public = json.dumps(finished)
        for secret in (*harness.old, *harness.fresh_values):
            assert secret not in public
        assert len(harness.identity_calls) == 2
        assert [ref for ref, _ in harness.lease_calls] == [
            harness.base.capture_ref,
            harness.base.capture_ref,
            harness.fresh.capture_ref,
        ]
        assert session_ref not in route._SESSIONS

        unreviewed = copy.deepcopy(harness.envelope)
        unreviewed.envelope_id = "d" * 32
        unreviewed.sign()
        monkeypatch.setattr(route, "get_envelope", lambda _envelope_id: unreviewed)
        with pytest.raises(HTTPException, match="does not permit workflow"):
            await route.reviewed_h1_derived_profile(
                route.ReviewedH1DerivedProfileRequest(
                    proposal_ref=finished["proposal"]["proposal_ref"],
                    reviewed_profile_envelope_id=unreviewed.envelope_id,
                ), Response(), None,
            )

        reviewed = copy.deepcopy(harness.envelope)
        reviewed.envelope_id = "c" * 32
        reviewed.allowed_workflows += [
            f"{DERIVED_ARTIFACT_WORKFLOW}:{finished['profile_ref']}",
            f"{DERIVED_ARTIFACT_WORKFLOW}:{harness.fresh.capture_ref}:{finished['profile_ref']}",
        ]
        reviewed.sign()
        monkeypatch.setattr(
            route, "get_envelope", lambda envelope_id: (
                reviewed if envelope_id == reviewed.envelope_id else None
            ),
        )
        request = route.ReviewedH1DerivedProfileRequest(
            proposal_ref=finished["proposal"]["proposal_ref"],
            reviewed_profile_envelope_id=reviewed.envelope_id,
        )
        released = await route.reviewed_h1_derived_profile(request, Response(), None)
        assert released["profile_ref"] == finished["profile_ref"]
        assert released["profile"]["identity_response_format"] == "json_email"
        assert released["fresh_cleanup_required_if_abandoned"] is True
        assert released["durable_cleanup_obligation_bound"] is True
        assert released["executable"] is False
        return finished

    finished = asyncio.run(exercise())
    assert finished["proposal"]["limitation"] == "secure_revocation_exemplar_only"


def test_vulnerable_exemplar_requires_scan_lead_before_context(monkeypatch):
    harness = _harness(monkeypatch, vulnerable=True)
    request = _start(harness).model_copy(update={
        "exemplar_kind": "vulnerable_exemplar",
    })
    with pytest.raises(HTTPException, match="vulnerable_scan_lead_required"):
        asyncio.run(route.start_h1_derived_exemplar(request, Response(), None))
    assert harness.identity_calls == []
    assert harness.lease_calls == []


def test_vulnerable_exemplar_refuses_secure_guided_role_before_identity(monkeypatch):
    harness = _harness(monkeypatch, vulnerable=True)
    linked = _linked_lead(monkeypatch, harness, exemplar_kind="vulnerable_exemplar")
    linked.vulnerable.capture_role = "secure_exemplar"
    request = _start(harness).model_copy(update={
        "original_scan_lead": linked.ref,
        "exemplar_kind": "vulnerable_exemplar",
    })
    with pytest.raises(HTTPException, match="vulnerable_scan_lead_binding_changed"):
        asyncio.run(route.start_h1_derived_exemplar(request, Response(), None))
    assert harness.identity_calls == []
    assert harness.lease_calls == []


def test_vulnerable_exemplar_requires_owner_absence_and_binds_cleanup_proof(monkeypatch):
    harness = _harness(monkeypatch, vulnerable=True)
    linked = _linked_lead(monkeypatch, harness, exemplar_kind="vulnerable_exemplar")
    binding_calls = []
    monkeypatch.setattr(
        route, "bind_h1_scan_profile",
        lambda **passed: (
            binding_calls.append(passed)
            or SimpleNamespace(binding_digest="d" * 64)
        ),
    )

    async def exercise():
        request = _start(harness).model_copy(update={
            "original_scan_lead": linked.ref,
            "exemplar_kind": "vulnerable_exemplar",
        })
        started = await route.start_h1_derived_exemplar(request, Response(), None)
        assert started["status"] == "observing_vulnerable_exemplar"
        assert started["vulnerable_completion_ref"] == linked.vulnerable.completion_ref
        assert "secure_completion_ref" not in started
        session_ref = started["session_ref"]
        await _observe_all(harness, session_ref)
        session = route._SESSIONS[session_ref]
        assert session.phase_refs[-1].startswith("source_ref:")
        assert session.attestations[-1].actor_persona_id == OWNER
        assert len(session.phase_refs) == 8
        assert (await route.h1_derived_exemplar_status(session_ref, None))[
            "status"
        ] == "ready_for_fresh_capture"
        finished = await route.finish_h1_derived_exemplar(
            route.FinishH1DerivedExemplarRequest(
                session_ref=session_ref,
                fresh_capture_ref=harness.fresh.capture_ref,
                fresh_candidate_id=harness.fresh.candidate_ids[0],
                selection=_selection(harness),
            ), Response(), None,
        )
        assert finished["status"] == "proposed"
        assert finished["exemplar_kind"] == "vulnerable_exemplar"
        assert finished["vulnerable_completion_ref"] == linked.vulnerable.completion_ref
        assert finished["exemplar_cleanup_proof_ref"] == (
            "h1_exemplar_cleanup_proof:" + "e" * 64
        )
        assert "secure_completion_ref" not in finished
        assert finished["executable"] is False
        assert len(harness.cleanup_calls) == 2
        close_call = harness.cleanup_calls[0]
        assert close_call[0] == "close_exemplar_verified"
        assert close_call[1] == {
            "capture_ref": harness.base.capture_ref,
            "candidate_id": harness.base.candidate_ids[0],
            "owner_absence_source_ref": session.phase_refs[-1],
            "exemplar_digest": ValueLineageLedger(session.records).capture_digest,
        }
        assert harness.cleanup_calls[1][0] == "bind_proposal"

        reviewed = _reviewed_envelope(harness, finished["profile_ref"])
        monkeypatch.setattr(
            route, "get_envelope",
            lambda envelope_id: reviewed if envelope_id == reviewed.envelope_id else None,
        )
        released = await route.reviewed_h1_derived_profile(
            route.ReviewedH1DerivedProfileRequest(
                proposal_ref=finished["proposal"]["proposal_ref"],
                reviewed_profile_envelope_id=reviewed.envelope_id,
            ), Response(), None,
        )
        assert released["exemplar_kind"] == "vulnerable_exemplar"
        assert released["profile_binding_digest"] == "d" * 64
        assert binding_calls[0]["exemplar_kind"] == "vulnerable_exemplar"
        assert binding_calls[0]["exemplar_completion"] == linked.vulnerable
        assert binding_calls[0]["exemplar_cleanup_proof_ref"] == (
            "h1_exemplar_cleanup_proof:" + "e" * 64
        )

    asyncio.run(exercise())


@pytest.mark.parametrize("phase_index,change,reason", [
    (2, {"response_body": '{"body":"owned-canary-000000000000000000000000"}'},
     "stale_marker_changed"),
    (2, {"response_status": 403}, "phase_operation_invalid"),
    (3, {"response_body": "__LEAK_OWNED_MARKER__"},
     "denial_leaked_owned_marker"),
    (6, {"response_status": 200}, "phase_operation_invalid"),
    (6, {"url": ORIGIN + "/api/documents/other"},
     "owner_absence_route_changed"),
])
def test_vulnerable_phase_refusals(monkeypatch, phase_index, change, reason):
    harness = _harness(monkeypatch, vulnerable=True,
                       altered_phase=(phase_index, change))
    if change.get("response_body") == "__LEAK_OWNED_MARKER__":
        harness.phases[phase_index]["response_body"] = json.dumps({
            "error": harness.old[3],
        })
    linked = _linked_lead(monkeypatch, harness, exemplar_kind="vulnerable_exemplar")

    async def exercise():
        started = await route.start_h1_derived_exemplar(
            _start(harness).model_copy(update={
                "original_scan_lead": linked.ref,
                "exemplar_kind": "vulnerable_exemplar",
            }), Response(), None,
        )
        for index in range(phase_index):
            await route.observe_h1_derived_phase(
                route.ObserveH1DerivedPhaseRequest(
                    session_ref=started["session_ref"], phase_index=index,
                    dwell_seconds=0.1,
                ), Response(), None,
            )
        with pytest.raises(HTTPException, match=reason):
            await route.observe_h1_derived_phase(
                route.ObserveH1DerivedPhaseRequest(
                    session_ref=started["session_ref"],
                    phase_index=phase_index, dwell_seconds=0.1,
                ), Response(), None,
            )
        assert harness.cleanup_calls == []
        assert route._PROPOSALS == {}

    asyncio.run(exercise())


def test_scan_lead_continues_through_secure_fresh_and_review(tmp_path, monkeypatch):
    harness = _harness(monkeypatch)
    linked = _linked_lead(monkeypatch, harness)
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    monkeypatch.setattr(
        h1_scan_profile_binding, "load_h1_scan_lead",
        lambda **_passed: linked.lead,
    )
    monkeypatch.setattr(
        h1_scan_profile_binding, "load_guided_completion",
        lambda *, lead, capture_role: (
            linked.secure if capture_role == "secure_exemplar" else linked.fresh
        ),
    )

    async def exercise():
        request = _start(harness).model_copy(update={
            "original_scan_lead": linked.ref,
        })
        started = await route.start_h1_derived_exemplar(request, Response(), None)
        assert started["original_scan_lead"] == linked.ref.model_dump()
        assert started["lead_manifest_digest"] == linked.lead.lead_manifest_digest
        assert started["secure_completion_ref"] == linked.secure.completion_ref
        assert len(harness.identity_calls) == 1
        await _observe_all(harness, started["session_ref"])
        proposed = await route.finish_h1_derived_exemplar(
            route.FinishH1DerivedExemplarRequest(
                session_ref=started["session_ref"],
                fresh_capture_ref=harness.fresh.capture_ref,
                fresh_candidate_id=harness.fresh.candidate_ids[0],
                selection=_selection(harness),
            ), Response(), None,
        )
        assert proposed["lead_manifest_digest"] == linked.lead.lead_manifest_digest
        assert proposed["fresh_completion_ref"] == linked.fresh.completion_ref
        proposed_public = json.dumps(proposed)
        for raw in (*harness.old, *harness.fresh_values):
            assert raw not in proposed_public
        reviewed = _reviewed_envelope(harness, proposed["profile_ref"])
        monkeypatch.setattr(
            route, "get_envelope",
            lambda envelope_id: reviewed if envelope_id == reviewed.envelope_id else None,
        )
        monkeypatch.setattr(
            h1_scan_profile_binding, "get_envelope",
            lambda envelope_id: reviewed if envelope_id == reviewed.envelope_id else None,
        )
        released = await route.reviewed_h1_derived_profile(
            route.ReviewedH1DerivedProfileRequest(
                proposal_ref=proposed["proposal"]["proposal_ref"],
                reviewed_profile_envelope_id=reviewed.envelope_id,
            ), Response(), None,
        )
        assert released["original_scan_lead"] == linked.ref.model_dump()
        assert released["lead_manifest_digest"] == linked.lead.lead_manifest_digest
        assert released["fresh_completion_ref"] == linked.fresh.completion_ref
        stored = h1_scan_profile_binding.load_h1_scan_profile(
            lead=linked.lead, profile_ref=proposed["profile_ref"],
            reviewed_envelope_id=reviewed.envelope_id,
            reviewed_envelope_signature=reviewed.attestation_signature,
        )
        assert released["profile_binding_digest"] == stored.binding_digest
        assert stored.secure_completion_ref == linked.secure.completion_ref
        assert stored.fresh_completion_ref == linked.fresh.completion_ref
        assert stored.fresh_capture_ref == harness.fresh.capture_ref

    asyncio.run(exercise())


def test_scan_lead_mismatch_refuses_start_before_identity_request(monkeypatch):
    harness = _harness(monkeypatch)
    linked = _linked_lead(monkeypatch, harness)
    linked.secure.guided_candidate_id = "artifact_lineage_candidate:" + "9" * 64
    request = _start(harness).model_copy(update={"original_scan_lead": linked.ref})
    with pytest.raises(HTTPException, match="secure_scan_lead_binding_changed"):
        asyncio.run(route.start_h1_derived_exemplar(request, Response(), None))
    assert harness.identity_calls == []
    assert harness.lease_calls == []
    assert route._SESSIONS == {}


def test_scan_lead_review_drift_refuses_start_before_identity_request(monkeypatch):
    harness = _harness(monkeypatch)
    linked = _linked_lead(monkeypatch, harness)
    monkeypatch.setattr(
        route, "load_h1_scan_lead",
        lambda **_passed: (_ for _ in ()).throw(
            H1NativeScanLeadDenied("h1_scan_lead_review_changed")
        ),
    )
    request = _start(harness).model_copy(update={"original_scan_lead": linked.ref})
    with pytest.raises(HTTPException, match="h1_scan_lead_review_changed"):
        asyncio.run(route.start_h1_derived_exemplar(request, Response(), None))
    assert harness.identity_calls == []


def test_scan_lead_fresh_completion_mismatch_refuses_profile_proposal(monkeypatch):
    harness = _harness(monkeypatch)
    linked = _linked_lead(monkeypatch, harness)

    async def exercise():
        started = await route.start_h1_derived_exemplar(
            _start(harness).model_copy(update={"original_scan_lead": linked.ref}),
            Response(), None,
        )
        await _observe_all(harness, started["session_ref"])
        linked.fresh.guided_candidate_id = "artifact_lineage_candidate:" + "9" * 64
        with pytest.raises(HTTPException, match="fresh_scan_lead_binding_changed"):
            await route.finish_h1_derived_exemplar(
                route.FinishH1DerivedExemplarRequest(
                    session_ref=started["session_ref"],
                    fresh_capture_ref=harness.fresh.capture_ref,
                    fresh_candidate_id=harness.fresh.candidate_ids[0],
                    selection=_selection(harness),
                ), Response(), None,
            )
        assert route._SESSIONS[started["session_ref"]].finish_attempted is False
        assert route._PROPOSALS == {}
        assert len(harness.identity_calls) == 1

    asyncio.run(exercise())


def test_scan_lead_completion_drift_refuses_review_release(monkeypatch):
    harness = _harness(monkeypatch)
    linked = _linked_lead(monkeypatch, harness)
    bound = []
    monkeypatch.setattr(
        route, "bind_h1_scan_profile", lambda **passed: bound.append(passed),
    )

    async def exercise():
        started = await route.start_h1_derived_exemplar(
            _start(harness).model_copy(update={"original_scan_lead": linked.ref}),
            Response(), None,
        )
        await _observe_all(harness, started["session_ref"])
        proposed = await route.finish_h1_derived_exemplar(
            route.FinishH1DerivedExemplarRequest(
                session_ref=started["session_ref"],
                fresh_capture_ref=harness.fresh.capture_ref,
                fresh_candidate_id=harness.fresh.candidate_ids[0],
                selection=_selection(harness),
            ), Response(), None,
        )
        reviewed = _reviewed_envelope(harness, proposed["profile_ref"])
        monkeypatch.setattr(
            route, "get_envelope",
            lambda envelope_id: reviewed if envelope_id == reviewed.envelope_id else None,
        )
        linked.fresh.completion_ref = "h1_guided_completion:" + "9" * 64
        proposal_ref = proposed["proposal"]["proposal_ref"]
        with pytest.raises(HTTPException, match="fresh_scan_lead_binding_changed"):
            await route.reviewed_h1_derived_profile(
                route.ReviewedH1DerivedProfileRequest(
                    proposal_ref=proposal_ref,
                    reviewed_profile_envelope_id=reviewed.envelope_id,
                ), Response(), None,
            )
        assert route._PROPOSALS[proposal_ref].profile_released is False
        assert bound == []

    asyncio.run(exercise())


def test_suggestions_use_bound_private_records_without_target_request(monkeypatch):
    harness = _harness(monkeypatch)

    async def exercise():
        session_ref = (await route.start_h1_derived_exemplar(
            _start(harness), Response(), None,
        ))["session_ref"]
        await _observe_all(harness, session_ref)
        identity_calls = len(harness.identity_calls)
        request = route.SuggestH1DerivedLocatorsRequest(
            session_ref=session_ref,
            fresh_capture_ref=harness.fresh.capture_ref,
            fresh_candidate_id=harness.fresh.candidate_ids[0],
        )
        result = await route.suggest_h1_derived_exemplar_locators(
            request, Response(), None,
        )
        assert result["status"] == "review_required"
        assert result["target_traffic_sent"] is False
        assert result["executable"] is False
        assert len(result["fields"]) == 14
        assert len(harness.identity_calls) == identity_calls
        public = json.dumps(result)
        for secret in (*harness.old, *harness.fresh_values):
            assert secret not in public
        with pytest.raises(HTTPException, match="suggestion_capture_unavailable"):
            await route.suggest_h1_derived_exemplar_locators(
                request.model_copy(update={
                    "fresh_capture_ref": harness.base.capture_ref,
                }), Response(), None,
            )
        with pytest.raises(HTTPException, match="candidate_unavailable"):
            await route.suggest_h1_derived_exemplar_locators(
                request.model_copy(update={
                    "fresh_candidate_id": "artifact_lineage_candidate:" + "f" * 64,
                }), Response(), None,
            )

    asyncio.run(exercise())


@pytest.mark.parametrize("failed_lease_index", [0, 1, 2])
def test_capture_lease_refusal_never_releases_a_proposal(monkeypatch, failed_lease_index):
    harness = _harness(monkeypatch)
    original_lease = route.lease_native_ordered_capture
    calls = 0

    def refuse(ref, *, requested_seconds, **expected):
        nonlocal calls
        index = calls
        calls += 1
        if index == failed_lease_index:
            raise NativeCaptureStoreError("native_capture_lease_limit_exceeded")
        return original_lease(
            ref, requested_seconds=requested_seconds, **expected,
        )

    monkeypatch.setattr(route, "lease_native_ordered_capture", refuse)

    async def exercise():
        if failed_lease_index == 0:
            with pytest.raises(HTTPException, match="native_capture_lease_limit_exceeded"):
                await route.start_h1_derived_exemplar(_start(harness), Response(), None)
            assert route._SESSIONS == {}
            assert route._STARTED == {}
            assert harness.identity_calls == []
            assert harness.observation_calls == []
            started = await route.start_h1_derived_exemplar(
                _start(harness), Response(), None,
            )
            assert started["session_ref"] in route._SESSIONS
        else:
            session_ref = (await route.start_h1_derived_exemplar(
                _start(harness), Response(), None,
            ))["session_ref"]
            await _observe_all(harness, session_ref)
            with pytest.raises(HTTPException, match="native_capture_lease_limit_exceeded") as error:
                await route.finish_h1_derived_exemplar(
                    route.FinishH1DerivedExemplarRequest(
                        session_ref=session_ref,
                        fresh_capture_ref=harness.fresh.capture_ref,
                        fresh_candidate_id=harness.fresh.candidate_ids[0],
                        selection=_selection(harness),
                    ), Response(), None,
                )
            assert route._SESSIONS[session_ref].finish_attempted is True
            assert error.value.detail["status"] == "terminal_finish_refused"
            assert error.value.detail["fresh_capture_ref"] == harness.fresh.capture_ref
            assert error.value.detail["manual_owner_cleanup_required"] is True
            assert error.value.detail["manual_independent_retirement_verification_required"] is True
            assert error.value.detail["cleanup_verified"] is False
            assert error.value.detail["proposal_created"] is False
            status = await route.h1_derived_exemplar_status(session_ref, None)
            assert status["status"] == "terminal_finish_refused"
            assert status["attempted_fresh_capture_ref"] == harness.fresh.capture_ref
            canceled = await route.cancel_h1_derived_exemplar(
                route.CancelH1DerivedExemplarRequest(session_ref=session_ref), None,
            )
            assert canceled["attempted_fresh_capture_ref"] == harness.fresh.capture_ref
            assert canceled["manual_owner_cleanup_required"] is True
            assert canceled["cleanup_verified"] is False
        assert route._PROPOSALS == {}

    asyncio.run(exercise())


def test_abandon_closes_only_exact_proposal_without_target_cleanup(monkeypatch):
    harness = _harness(monkeypatch)

    async def exercise():
        finished = await _propose(harness)
        ref = finished["proposal"]["proposal_ref"]
        request = route.AbandonH1DerivedProposalRequest(
            proposal_ref=ref,
            profile_ref=finished["profile_ref"],
            capture_ref=finished["capture_ref"],
            candidate_id=finished["candidate_id"],
        )
        with pytest.raises(HTTPException, match="h1_derived_abandon_binding_mismatch"):
            await route.abandon_h1_derived_proposal(
                request.model_copy(update={
                    "capture_ref": "native_ordered_capture:" + "f" * 64,
                }), Response(), None,
            )
        assert ref in route._PROPOSALS

        async def unexpected_context(**_kwargs):
            pytest.fail("abandonment must not fetch H1 context or target identity")

        monkeypatch.setattr(route, "_context", unexpected_context)
        monkeypatch.setattr(route, "_identity_pointer", unexpected_context)
        response = Response()
        abandoned = await route.abandon_h1_derived_proposal(request, response, None)
        assert response.headers["Cache-Control"] == "no-store"
        assert abandoned["status"] == "abandoned"
        assert abandoned["target_origin"] == ORIGIN
        assert abandoned["owner_persona_id"] == OWNER
        assert abandoned["profile_previously_released"] is False
        assert abandoned["fresh_owned_state_retirement_unverified"] is True
        assert abandoned["fresh_capture_invalidated"] is False
        assert abandoned["cleanup_verified"] is False
        assert abandoned["orphan_possible"] is True
        assert abandoned["manual_owner_cleanup_required"] is True
        assert abandoned["manual_independent_retirement_verification_required"] is True
        assert abandoned["durable_cleanup_obligation_state"] == "abandoned"
        assert abandoned["executable"] is False
        assert ref not in route._PROPOSALS
        with pytest.raises(HTTPException, match="h1_derived_proposal_unavailable"):
            await route.abandon_h1_derived_proposal(request, Response(), None)
        with pytest.raises(HTTPException, match="h1_derived_proposal_unavailable"):
            await route.reviewed_h1_derived_profile(
                route.ReviewedH1DerivedProfileRequest(
                    proposal_ref=ref, reviewed_profile_envelope_id="e" * 32,
                ), Response(), None,
            )

    asyncio.run(exercise())


def test_abandon_reports_a_previously_released_profile_without_revocation_claim(monkeypatch):
    harness = _harness(monkeypatch)

    async def exercise():
        finished = await _propose(harness)
        proposal = route._PROPOSALS[finished["proposal"]["proposal_ref"]]
        proposal.profile_released = True
        abandoned = await route.abandon_h1_derived_proposal(
            route.AbandonH1DerivedProposalRequest(
                proposal_ref=proposal.proposal_ref,
                profile_ref=proposal.profile_ref,
                capture_ref=proposal.capture_ref,
                candidate_id=proposal.candidate_id,
            ), Response(), None,
        )
        assert abandoned["profile_previously_released"] is True
        assert abandoned["manual_owner_cleanup_required"] is True
        assert abandoned["cleanup_verified"] is False

    asyncio.run(exercise())


def test_phase_denial_or_wrong_scope_cannot_be_retried(monkeypatch):
    harness = _harness(monkeypatch, altered_phase=(2, {"response_status": 200}))

    async def exercise():
        session_ref = (await route.start_h1_derived_exemplar(
            _start(harness), Response(), None,
        ))["session_ref"]
        await route.observe_h1_derived_phase(
            route.ObserveH1DerivedPhaseRequest(
                session_ref=session_ref, phase_index=0, dwell_seconds=0.1,
            ), Response(), None,
        )
        with pytest.raises(HTTPException, match="phase_order_invalid"):
            await route.observe_h1_derived_phase(
                route.ObserveH1DerivedPhaseRequest(
                    session_ref=session_ref, phase_index=0, dwell_seconds=0.1,
                ), Response(), None,
            )
        await route.observe_h1_derived_phase(
            route.ObserveH1DerivedPhaseRequest(
                session_ref=session_ref, phase_index=1, dwell_seconds=0.1,
            ), Response(), None,
        )
        with pytest.raises(HTTPException, match="phase_operation_invalid"):
            await route.observe_h1_derived_phase(
                route.ObserveH1DerivedPhaseRequest(
                    session_ref=session_ref, phase_index=2, dwell_seconds=0.1,
                ), Response(), None,
            )
        with pytest.raises(HTTPException, match="phase_order_invalid"):
            await route.observe_h1_derived_phase(
                route.ObserveH1DerivedPhaseRequest(
                    session_ref=session_ref, phase_index=2, dwell_seconds=0.1,
                ), Response(), None,
            )
        assert len(harness.observation_calls) == 3
        with pytest.raises(HTTPException, match="phase_set_incomplete"):
            await route.finish_h1_derived_exemplar(
                route.FinishH1DerivedExemplarRequest(
                    session_ref=session_ref,
                    fresh_capture_ref=harness.fresh.capture_ref,
                    fresh_candidate_id=harness.fresh.candidate_ids[0],
                    selection=_selection(harness),
                ), Response(), None,
            )
        assert route._PROPOSALS == {}

    asyncio.run(exercise())


def test_changed_h1_review_declines_before_operator_phase(monkeypatch):
    harness = _harness(monkeypatch)
    original_context = route._context

    async def changed(**passed):
        if passed.get("expected_review_digest") is not None:
            raise H1ActiveAdmissionError("h1_active_review_changed")
        return await original_context(**passed)

    monkeypatch.setattr(route, "_context", changed)

    async def exercise():
        session_ref = (await route.start_h1_derived_exemplar(
            _start(harness), Response(), None,
        ))["session_ref"]
        with pytest.raises(HTTPException, match="h1_active_review_changed"):
            await route.observe_h1_derived_phase(
                route.ObserveH1DerivedPhaseRequest(
                    session_ref=session_ref, phase_index=0, dwell_seconds=0.1,
                ), Response(), None,
            )
        assert harness.observation_calls == []

    asyncio.run(exercise())


def test_original_capture_expiry_declines_before_operator_phase(monkeypatch):
    harness = _harness(monkeypatch)
    original_load = route.load_native_ordered_capture

    async def exercise():
        session_ref = (await route.start_h1_derived_exemplar(
            _start(harness), Response(), None,
        ))["session_ref"]

        def expired(ref, **expected):
            if ref == harness.base.capture_ref:
                raise NativeCaptureStoreError("native_capture_unavailable")
            return original_load(ref, **expected)

        monkeypatch.setattr(route, "load_native_ordered_capture", expired)
        with pytest.raises(HTTPException, match="native_capture_unavailable"):
            await route.observe_h1_derived_phase(
                route.ObserveH1DerivedPhaseRequest(
                    session_ref=session_ref, phase_index=0, dwell_seconds=0.1,
                ), Response(), None,
            )
        assert harness.observation_calls == []

    asyncio.run(exercise())


def test_current_h1_context_binds_two_signed_envelopes_and_personas(monkeypatch):
    real_context = route._context
    harness = _harness(monkeypatch)
    monkeypatch.setattr(route, "_context", real_context)
    envelopes = {
        harness.envelope.envelope_id: harness.envelope,
        harness.capture_envelope.envelope_id: harness.capture_envelope,
    }
    monkeypatch.setattr(route, "get_envelope", envelopes.get)
    personas = {
        OWNER: SimpleNamespace(persona_id=OWNER, email="owner@owned.test"),
        MEMBER: SimpleNamespace(persona_id=MEMBER, email="member@example.test"),
    }
    monkeypatch.setattr(route.PersonaVault, "get_persona", lambda self, pid: personas.get(pid))
    monkeypatch.setattr(
        route, "HackerOneClient",
        lambda: SimpleNamespace(credential_username=lambda: "owned_researcher"),
    )
    admission = SimpleNamespace(allows=lambda url: url.startswith(ORIGIN + "/"))
    admitted = []

    def admit(envelope, *, expected_review_digest=None):
        assert envelope.is_approved()
        if expected_review_digest not in {None, "d" * 64}:
            raise H1ActiveAdmissionError("h1_active_review_changed")
        admitted.append(envelope.envelope_id)
        return admission

    snapshot = SimpleNamespace(
        target_origin=ORIGIN,
        review_digest="d" * 64,
        program=SimpleNamespace(policy=""),
        dto=SimpleNamespace(in_scope=[], out_of_scope=[]),
        admit=admit,
    )
    monkeypatch.setattr(
        route, "fetch_h1_active_snapshot",
        lambda client, *, handle, target_url: (
            snapshot if handle == "owned_program" and target_url == ORIGIN + "/identity"
            else pytest.fail("wrong H1 review target")
        ),
    )

    async def exercise():
        context = await route._context(
            envelope_id=harness.envelope.envelope_id,
            exemplar_capture_envelope_id=harness.capture_envelope.envelope_id,
            h1_program_handle="owned_program",
            identity_url=ORIGIN + "/identity",
            owner_persona_id=OWNER,
            member_persona_id=MEMBER,
            expected_review_digest="d" * 64,
        )
        assert context[0] is harness.envelope
        assert context[1] is harness.capture_envelope
        assert context[-1] == {OWNER: SESSION_OWNER, MEMBER: SESSION_MEMBER}
        assert admitted == [harness.envelope.envelope_id, harness.capture_envelope.envelope_id]
        with pytest.raises(H1ActiveAdmissionError, match="review_changed"):
            await route._context(
                envelope_id=harness.envelope.envelope_id,
                exemplar_capture_envelope_id=harness.capture_envelope.envelope_id,
                h1_program_handle="owned_program",
                identity_url=ORIGIN + "/identity",
                owner_persona_id=OWNER,
                member_persona_id=MEMBER,
                expected_review_digest="e" * 64,
            )

    asyncio.run(exercise())
    assert harness.observation_calls == []


def test_two_envelopes_pass_real_current_h1_admission_without_target_traffic(monkeypatch):
    client = h1_client(monkeypatch)
    snapshot = fetch_h1_active_snapshot(client, handle=H1_HANDLE, target_url=H1_TARGET)
    owner_id, member_id = "1" * 32, "2" * 32
    capture = AuthorizationEnvelope(
        envelope_id="3" * 32,
        researcher_identity=client.credential_username(),
        target_handle=H1_HANDLE,
        authorized_origins=[H1_ORIGIN],
        authorization_basis=f"Reviewed current H1 policy {snapshot.required_basis_marker}",
        disclosure_attestation=True,
        allowed_workflows=[CONTROLLED_WORKFLOW],
        provisioned_persona_ids_by_origin={H1_ORIGIN: [owner_id, member_id]},
        max_accounts_per_service=2,
    )
    capture.sign()
    execution = copy.deepcopy(capture)
    execution.envelope_id = "4" * 32
    execution.allowed_workflows = [CONTROLLED_WORKFLOW, DERIVED_ARTIFACT_WORKFLOW]
    execution.sign()
    envelopes = {capture.envelope_id: capture, execution.envelope_id: execution}
    monkeypatch.setattr(route, "get_envelope", envelopes.get)
    monkeypatch.setattr(route, "HackerOneClient", lambda: client)
    personas = {
        owner_id: SimpleNamespace(persona_id=owner_id, email="owner@research.test"),
        member_id: SimpleNamespace(persona_id=member_id, email="member@research.test"),
    }
    monkeypatch.setattr(route.PersonaVault, "get_persona", lambda self, pid: personas.get(pid))

    async def binding(pid):
        return SimpleNamespace(
            persona_id=pid,
            session_id="owner-native" if pid == owner_id else "member-native",
            current_url=H1_TARGET,
        )

    monkeypatch.setattr(route.driver, "persona_session_binding", binding)

    async def exercise():
        admitted = await route._context(
            envelope_id=execution.envelope_id,
            exemplar_capture_envelope_id=capture.envelope_id,
            h1_program_handle=H1_HANDLE,
            identity_url=H1_TARGET,
            owner_persona_id=owner_id,
            member_persona_id=member_id,
            expected_review_digest=snapshot.review_digest,
        )
        assert admitted[0] is execution
        assert admitted[1] is capture
        assert admitted[3].allows(H1_TARGET)
        monkeypatch.setattr(
            client, "fetch_program_via_api",
            lambda _handle: h1_program(policy="Changed policy"),
        )
        with pytest.raises(H1ActiveAdmissionError):
            await route._context(
                envelope_id=execution.envelope_id,
                exemplar_capture_envelope_id=capture.envelope_id,
                h1_program_handle=H1_HANDLE,
                identity_url=H1_TARGET,
                owner_persona_id=owner_id,
                member_persona_id=member_id,
                expected_review_digest=snapshot.review_digest,
            )

    asyncio.run(exercise())


def test_capture_session_binding_failure_precedes_identity_reads(monkeypatch):
    harness = _harness(monkeypatch)
    wrong = copy.deepcopy(harness.base)
    wrong = LoadedNativeOrderedCapture(
        capture_ref=wrong.capture_ref,
        target_origin=wrong.target_origin,
        source_persona_id=wrong.source_persona_id,
        peer_persona_id=wrong.peer_persona_id,
        envelope_id=wrong.envelope_id,
        envelope_signature=wrong.envelope_signature,
        source_session_id="other-session",
        peer_session_id=wrong.peer_session_id,
        candidate_ids=wrong.candidate_ids,
        ordered_records=wrong.ordered_records,
    )

    def load(ref, **expected):
        assert ref == wrong.capture_ref
        assert expected["expected_source_session_id"] == SESSION_OWNER
        raise NativeCaptureStoreError("native_capture_binding_mismatch")

    monkeypatch.setattr(route, "load_native_ordered_capture", load)
    with pytest.raises(HTTPException, match="native_capture_binding_mismatch"):
        asyncio.run(route.start_h1_derived_exemplar(_start(harness), Response(), None))
    assert harness.identity_calls == []


def test_incomplete_or_ambiguous_discovery_declines_without_identity_traffic(monkeypatch):
    harness = _harness(monkeypatch)
    extra = copy.deepcopy(harness.base.ordered_records[-1])
    extra["id"] = "later-api-read"
    extra["url"] = ORIGIN + "/static/after-baseline"
    extra["response_body"] = "{}"
    altered = _capture(list(harness.base.ordered_records) + [extra], harness.capture_envelope)
    monkeypatch.setattr(route, "load_native_ordered_capture", lambda _ref, **_expected: altered)
    request = _start(harness).model_copy(update={
        "exemplar_capture_ref": altered.capture_ref,
        "exemplar_candidate_id": altered.candidate_ids[0],
    })
    with pytest.raises(HTTPException, match="h1_derived_discovery_incomplete"):
        asyncio.run(route.start_h1_derived_exemplar(request, Response(), None))
    assert harness.identity_calls == []


def test_two_source_h1_lead_explains_required_guided_recapture(monkeypatch):
    harness = _harness(monkeypatch)
    two_source = _capture(
        list(harness.base.ordered_records[1:]), harness.capture_envelope,
    )
    monkeypatch.setattr(route, "load_native_ordered_capture", lambda _ref, **_expected: two_source)
    request = _start(harness).model_copy(update={
        "exemplar_capture_ref": two_source.capture_ref,
        "exemplar_candidate_id": two_source.candidate_ids[0],
    })
    with pytest.raises(HTTPException) as raised:
        asyncio.run(route.start_h1_derived_exemplar(request, Response(), None))
    assert raised.value.status_code == 409
    assert raised.value.detail["reason"] == "secure_exemplar_creation_record_required"
    assert raised.value.detail["guided_route"] == "/v1/foundry/h1-derived-guided-capture-start"
    assert raised.value.detail["capture_role"] == "secure_exemplar"
    assert raised.value.detail["required_envelope_workflows"] == CONTROLLED_WORKFLOW
    assert "controlled-only envelope" in raised.value.detail["next_step"]
    assert harness.identity_calls == []
