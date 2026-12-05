"""Hermetic H1 S24 guided capture and retained three-source handoff."""

from __future__ import annotations

import asyncio
import copy
import json
import sqlite3
from contextlib import nullcontext
from types import SimpleNamespace

import httpx
import pytest
from fastapi import HTTPException, Response
from pydantic import ValidationError

from core.behavior.active import CONTROLLED_WORKFLOW
from core.behavior.derived_artifact_experiment import DERIVED_ARTIFACT_WORKFLOW
from core.behavior.receipts import BehavioralReceiptStore
from core.behavior.native_artifact_lineage import prepare_native_ordered_artifact_leads
from core.behavior.native_capture_store import (
    NativeCaptureStoreError, NativeOrderedCaptureStore, load_native_ordered_capture,
    remember_native_ordered_capture,
)
from core.bounty.h1_active_admission import H1ActiveAdmissionError, fetch_h1_active_snapshot
from core.base import config as config_module
from core.base.config import SentinelConfig, StorageConfig
from core.data.db import Database
from core.data.h1_owned_cleanup_obligations import (
    H1OwnedCleanupObligationDenied, H1OwnedCleanupObligationStore,
)
from core.epistemic.ledger import EvidenceLedger
from core.foundry import authorization as foundry_authorization
from core.foundry.authorization import AuthorizationEnvelope
from core.foundry.vault import ResearchPersona
from core.reporting.submission_candidate import (
    render_submission_candidate, resolve_submission_candidate,
)
from core.server.routers import derived_artifact
from core.server.routers import h1_derived_exemplar as exemplar
from core.server.routers import h1_derived_guided_capture as route
from core.server.routers.driver import PersonaCaptureArtifact
from core.server.routers.h1_derived_exemplar import _discovery
from core.verify.workbench import CandidateWorkbenchStore
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse
from tests.unit.test_h1_derived_exemplar_router import _selection
from tests.unit.test_derived_artifact_exemplar_profile import (
    MEMBER, ORIGIN, OWNER, SESSION_MEMBER, SESSION_OWNER, _fixture,
)
from tests.unit.test_h1_active_admission import (
    HANDLE as H1_HANDLE, ORIGIN as H1_ORIGIN, TARGET as H1_TARGET,
    _client as h1_client, _program as h1_program,
)


def _harness(monkeypatch, *, role="secure_exemplar", altered=None):
    from core.behavior import native_capture_store

    kwargs, _, _ = _fixture(navigation=False)
    records = copy.deepcopy(
        kwargs["exemplar_records"][:3] if role == "secure_exemplar"
        else kwargs["fresh_capture"].ordered_records
    )
    for record in records:
        if record["persona_id"] == "owner-fresh":
            record["persona_id"] = OWNER
        record["action"] = "network_capture"
        record["type"] = "fetch"
    if altered is not None:
        index, fields = altered
        records[index].update(fields)

    workflows = [CONTROLLED_WORKFLOW]
    if role == "fresh_for_experiment":
        workflows.append(DERIVED_ARTIFACT_WORKFLOW)
    envelope = AuthorizationEnvelope(
        envelope_id=("a" if role == "secure_exemplar" else "b") * 32,
        researcher_identity="owned_researcher",
        target_handle="owned_program",
        authorized_origins=[ORIGIN],
        authorization_basis="Reviewed current H1 scope",
        disclosure_attestation=True,
        allowed_workflows=workflows,
        provisioned_persona_ids_by_origin={ORIGIN: [OWNER, MEMBER]},
        max_accounts_per_service=2,
    )
    envelope.sign()
    owner = SimpleNamespace(persona_id=OWNER, email="owner@owned.test")
    member = SimpleNamespace(persona_id=MEMBER, email="member@owned.test")
    admission = SimpleNamespace(allows=lambda url: url.startswith(ORIGIN + "/"))
    snapshot = SimpleNamespace(
        target_origin=ORIGIN, handle="owned_program", review_digest="d" * 64,
    )
    sessions = {OWNER: SESSION_OWNER, MEMBER: SESSION_MEMBER}
    context_calls = []
    identity_calls = []
    capture_calls = []
    cleanup_calls = []

    class CleanupStore:
        async def open_obligation(self, **passed):
            cleanup_calls.append(("open", passed))
            return "h1_owned_cleanup_obligation:" + "1" * 64

        async def bind_capture(self, **passed):
            cleanup_calls.append(("bind_capture", passed))

        async def mark_abandoned_guided(self, **passed):
            cleanup_calls.append(("abandon_guided", passed))
            return {"state": "abandoned", "verified_receipt_id": None}

        async def bind_proposal(self, **passed):
            cleanup_calls.append(("bind_proposal", passed))
            return True

        async def mark_abandoned_proposal(self, **passed):
            cleanup_calls.append(("abandon_proposal", passed))
            return {"state": "abandoned", "verified_receipt_id": None}

        async def close_verified(self, **passed):
            cleanup_calls.append(("close_verified", passed))
            return True

    async def context(**passed):
        context_calls.append(passed)
        assert passed["capture_role"] == role
        assert passed["envelope_id"] == envelope.envelope_id
        assert passed.get("expected_review_digest") in {None, snapshot.review_digest}
        return envelope, snapshot, admission, owner, member, sessions

    async def identity(**passed):
        identity_calls.append(passed)
        return "/account/email"

    async def binding(persona_id):
        return SimpleNamespace(
            persona_id=persona_id, session_id=sessions[persona_id],
            current_url=ORIGIN + "/research",
        )

    async def observe(*, target_url, persona_id, dwell_seconds, on_started):
        index = len(capture_calls)
        assert target_url == ORIGIN + "/research"
        assert persona_id == records[index]["persona_id"]
        assert dwell_seconds == 0.1
        capture_calls.append(index)
        on_started()
        return PersonaCaptureArtifact(
            persona_id=persona_id, path="/private/unused",
            records=(records[index],), captured_bytes=1024,
            limit_reached=False, page_url=target_url,
            session_id=sessions[persona_id],
        )

    monkeypatch.setattr(route, "_context", context)
    monkeypatch.setattr(route, "_identity_pointer", identity)
    monkeypatch.setattr(route.driver, "persona_session_binding", binding)
    monkeypatch.setattr(route.driver, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(route.driver, "capture_persona_observation", observe)
    cleanup_store = CleanupStore()
    monkeypatch.setattr(route, "H1_OWNED_CLEANUP_OBLIGATIONS", cleanup_store)
    monkeypatch.setattr(exemplar, "H1_OWNED_CLEANUP_OBLIGATIONS", cleanup_store)
    monkeypatch.setattr(derived_artifact, "H1_OWNED_CLEANUP_OBLIGATIONS", cleanup_store)
    monkeypatch.setattr(native_capture_store, "_NATIVE_CAPTURE_STORE", NativeOrderedCaptureStore())
    route._STARTED.clear()
    route._SESSIONS.clear()
    return SimpleNamespace(
        role=role, records=records, envelope=envelope, owner=owner, member=member,
        snapshot=snapshot, admission=admission, sessions=sessions,
        context_calls=context_calls, identity_calls=identity_calls,
        capture_calls=capture_calls, cleanup_calls=cleanup_calls,
    )


def _start(harness):
    return route.StartH1GuidedCaptureRequest(
        envelope_id=harness.envelope.envelope_id,
        capture_role=harness.role,
        h1_program_handle="owned_program",
        identity_url=ORIGIN + "/identity",
        owner_persona_id=OWNER,
        member_persona_id=MEMBER,
    )


async def _capture(harness):
    start = await route.start_h1_derived_guided_capture(_start(harness), Response(), None)
    assert start["capture_role"] == harness.role
    ref = start["session_ref"]
    for index in range(3):
        step = await route.observe_h1_derived_guided_phase(
            route.ObserveH1GuidedCaptureRequest(
                session_ref=ref, phase_index=index, dwell_seconds=0.1,
            ), Response(), None,
        )
        assert step["phase_index"] == index + 1
    return ref


@pytest.mark.parametrize("role", ["secure_exemplar", "fresh_for_experiment"])
def test_both_roles_retain_complete_private_capture_and_redact_public_result(monkeypatch, role):
    harness = _harness(monkeypatch, role=role)

    async def exercise():
        ref = await _capture(harness)
        with pytest.raises(HTTPException, match="h1_guided_phase_order_invalid"):
            await route.observe_h1_derived_guided_phase(
                route.ObserveH1GuidedCaptureRequest(
                    session_ref=ref, phase_index=2, dwell_seconds=0.1,
                ), Response(), None,
            )
        finished = await route.finish_h1_derived_guided_capture(
            route.FinishH1GuidedCaptureRequest(session_ref=ref), Response(), None,
        )
        assert finished["capture_role"] == role
        assert finished["status"] == "retained_complete_discovery"
        assert finished["executable"] is False
        assert finished["finding_authority"] is False
        assert finished["owned_cleanup_required_if_abandoned"] is True
        assert len(harness.identity_calls) == 2
        assert harness.capture_calls == [0, 1, 2]
        assert [name for name, _ in harness.cleanup_calls] == ["open", "bind_capture"]
        loaded = load_native_ordered_capture(
            finished["capture_ref"], expected_target_origin=ORIGIN,
            expected_source_persona_id=OWNER, expected_peer_persona_id=MEMBER,
            expected_envelope_id=harness.envelope.envelope_id,
            expected_envelope_signature=harness.envelope.attestation_signature,
            expected_source_session_id=SESSION_OWNER,
            expected_peer_session_id=SESSION_MEMBER,
        )
        creation_ref, baseline_ref = _discovery(
            loaded, finished["candidate_id"], OWNER, MEMBER,
        )
        assert creation_ref != baseline_ref
        assert len(loaded.ordered_records) == 3
        public = json.dumps(finished)
        for raw in ("owned-canary", "documentId", "export_handle", "member@example.test"):
            assert raw not in public
        with pytest.raises(HTTPException, match="h1_guided_phase_set_incomplete"):
            await route.finish_h1_derived_guided_capture(
                route.FinishH1GuidedCaptureRequest(session_ref=ref), Response(), None,
            )

    asyncio.run(exercise())


def test_capacity_refusal_reports_terminal_manual_cleanup_obligation(monkeypatch):
    harness = _harness(monkeypatch)

    def full_store(*_args, **_kwargs):
        raise NativeCaptureStoreError("native_capture_capacity_exceeded")

    monkeypatch.setattr(route, "remember_native_ordered_capture", full_store)

    async def exercise():
        ref = await _capture(harness)
        with pytest.raises(HTTPException, match="native_capture_capacity_exceeded") as error:
            await route.finish_h1_derived_guided_capture(
                route.FinishH1GuidedCaptureRequest(session_ref=ref), Response(), None,
            )
        assert error.value.detail["status"] == "terminal_finish_refused"
        assert error.value.detail["manual_owner_cleanup_required"] is True
        assert error.value.detail["manual_independent_retirement_verification_required"] is True
        assert error.value.detail["cleanup_verified"] is False
        assert error.value.detail["capture_retained"] is False
        assert error.value.detail["capture_ref"].startswith("native_ordered_capture:")
        assert [name for name, _ in harness.cleanup_calls] == ["open", "bind_capture"]
        status = await route.h1_derived_guided_capture_status(ref, None)
        assert status["status"] == "terminal_finish_refused"
        assert status["attempted_capture_ref"] == error.value.detail["capture_ref"]
        canceled = await route.cancel_h1_derived_guided_capture(
            route.CancelH1GuidedCaptureRequest(session_ref=ref), None,
        )
        assert canceled["manual_owner_cleanup_required"] is True
        assert canceled["cleanup_verified"] is False

    asyncio.run(exercise())


def test_retention_refusal_preserves_bound_durable_cleanup_row(monkeypatch, tmp_path):
    harness = _harness(monkeypatch)
    config = SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "cleanup"))
    monkeypatch.setattr(config_module, "_config", config)
    database = Database()
    store = H1OwnedCleanupObligationStore(database=database)
    monkeypatch.setattr(route, "H1_OWNED_CLEANUP_OBLIGATIONS", store)

    def full_store(*_args, **_kwargs):
        raise NativeCaptureStoreError("native_capture_capacity_exceeded")

    monkeypatch.setattr(route, "remember_native_ordered_capture", full_store)

    async def exercise():
        ref = await _capture(harness)
        with pytest.raises(HTTPException, match="native_capture_capacity_exceeded") as error:
            await route.finish_h1_derived_guided_capture(
                route.FinishH1GuidedCaptureRequest(session_ref=ref), Response(), None,
            )
        assert error.value.detail["capture_retained"] is False
        rows = await store.list_pending()
        assert len(rows) == 1
        assert rows[0]["guided_session_ref"] == ref
        assert rows[0]["capture_ref"] == error.value.detail["capture_ref"]
        assert rows[0]["candidate_id"] == error.value.detail["candidate_id"]
        assert rows[0]["state"] == "open"
        await database.close()

    asyncio.run(exercise())


def test_cleanup_journal_bind_failure_prevents_private_capture_retention(monkeypatch):
    harness = _harness(monkeypatch)
    store = route.H1_OWNED_CLEANUP_OBLIGATIONS
    remember_calls = []

    async def unavailable(**_passed):
        raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_persist_failed")

    def remember(*_args, **_kwargs):
        remember_calls.append(True)
        return True

    monkeypatch.setattr(store, "bind_capture", unavailable)
    monkeypatch.setattr(route, "remember_native_ordered_capture", remember)

    async def exercise():
        ref = await _capture(harness)
        with pytest.raises(HTTPException, match="h1_owned_cleanup_persist_failed") as error:
            await route.finish_h1_derived_guided_capture(
                route.FinishH1GuidedCaptureRequest(session_ref=ref), Response(), None,
            )
        detail = error.value.detail
        assert detail["capture_retained"] is False
        assert detail["capture_ref"].startswith("native_ordered_capture:")
        assert route._SESSIONS[ref].capture_retained_at_finish_attempt is False
        assert remember_calls == []
        with pytest.raises(NativeCaptureStoreError, match="native_capture_unavailable"):
            load_native_ordered_capture(detail["capture_ref"])
        identity_count = len(harness.identity_calls)
        capture_count = len(harness.capture_calls)
        with pytest.raises(HTTPException, match="h1_guided_phase_set_incomplete"):
            await route.finish_h1_derived_guided_capture(
                route.FinishH1GuidedCaptureRequest(session_ref=ref), Response(), None,
            )
        assert len(harness.identity_calls) == identity_count
        assert len(harness.capture_calls) == capture_count

    asyncio.run(exercise())


def test_cleanup_obligation_persist_failure_prevents_owner_create_observation(monkeypatch):
    harness = _harness(monkeypatch)
    from core.data.h1_owned_cleanup_obligations import H1OwnedCleanupObligationDenied

    store = route.H1_OWNED_CLEANUP_OBLIGATIONS
    original_open = store.open_obligation

    async def unavailable(**_passed):
        raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_persist_failed")

    monkeypatch.setattr(store, "open_obligation", unavailable)

    async def exercise():
        started = await route.start_h1_derived_guided_capture(
            _start(harness), Response(), None,
        )
        ref = started["session_ref"]
        request = route.ObserveH1GuidedCaptureRequest(
            session_ref=ref, phase_index=0, dwell_seconds=0.1,
        )
        with pytest.raises(HTTPException, match="h1_owned_cleanup_persist_failed"):
            await route.observe_h1_derived_guided_phase(request, Response(), None)
        assert harness.capture_calls == []
        assert route._SESSIONS[ref].attempted_phases == set()
        monkeypatch.setattr(store, "open_obligation", original_open)
        observed = await route.observe_h1_derived_guided_phase(
            request, Response(), None,
        )
        assert observed["phase_index"] == 1
        assert harness.capture_calls == [0]

    asyncio.run(exercise())


@pytest.mark.parametrize("altered", [
    (0, {"request_body_truncated": True}),
    (1, {"transport_state": "network_error"}),
    (2, {"response_body_truncated": True}),
])
def test_truncated_or_non_target_transport_is_rejected_before_retention(monkeypatch, altered):
    harness = _harness(monkeypatch, altered=altered)

    async def exercise():
        started = await route.start_h1_derived_guided_capture(
            _start(harness), Response(), None,
        )
        for index in range(3):
            context = (
                pytest.raises(HTTPException, match="h1_one_use_records_scope_or_integrity_invalid")
                if index == altered[0] else nullcontext()
            )
            with context:
                await route.observe_h1_derived_guided_phase(
                    route.ObserveH1GuidedCaptureRequest(
                        session_ref=started["session_ref"],
                        phase_index=index, dwell_seconds=0.1,
                    ), Response(), None,
                )
            if index == altered[0]:
                break
        assert harness.capture_calls == list(range(altered[0] + 1))
        assert len(harness.identity_calls) == 1
        assert started["session_ref"] in route._SESSIONS
        assert len(route._SESSIONS[started["session_ref"]].records) == altered[0]

    asyncio.run(exercise())


def test_wrong_method_and_no_lineage_cannot_reach_retention(monkeypatch):
    harness = _harness(monkeypatch, altered=(1, {"method": "DELETE"}))

    async def wrong_method():
        started = await route.start_h1_derived_guided_capture(
            _start(harness), Response(), None,
        )
        await route.observe_h1_derived_guided_phase(
            route.ObserveH1GuidedCaptureRequest(
                session_ref=started["session_ref"], phase_index=0, dwell_seconds=0.1,
            ), Response(), None,
        )
        with pytest.raises(HTTPException, match="h1_guided_phase_operation_invalid"):
            await route.observe_h1_derived_guided_phase(
                route.ObserveH1GuidedCaptureRequest(
                    session_ref=started["session_ref"], phase_index=1, dwell_seconds=0.1,
                ), Response(), None,
            )
        assert len(route._SESSIONS[started["session_ref"]].records) == 1

    asyncio.run(wrong_method())

    harness = _harness(monkeypatch)
    harness.records[2]["url"] = ORIGIN + "/api/document-exports/unrelated"

    async def no_lineage():
        ref = await _capture(harness)
        with pytest.raises(HTTPException, match="h1_guided_complete_candidate_not_unique"):
            await route.finish_h1_derived_guided_capture(
                route.FinishH1GuidedCaptureRequest(session_ref=ref), Response(), None,
            )
        assert len(harness.identity_calls) == 1

    asyncio.run(no_lineage())


def test_h1_review_drift_blocks_next_phase_and_invalid_client_role_denied(monkeypatch):
    harness = _harness(monkeypatch)

    async def exercise():
        started = await route.start_h1_derived_guided_capture(
            _start(harness), Response(), None,
        )

        async def drift(**_passed):
            raise H1ActiveAdmissionError("h1_review_digest_changed")

        monkeypatch.setattr(route, "_context", drift)
        with pytest.raises(HTTPException, match="h1_review_digest_changed"):
            await route.observe_h1_derived_guided_phase(
                route.ObserveH1GuidedCaptureRequest(
                    session_ref=started["session_ref"], phase_index=0, dwell_seconds=0.1,
                ), Response(), None,
            )
        assert harness.capture_calls == []

    asyncio.run(exercise())
    with pytest.raises(ValidationError):
        route.StartH1GuidedCaptureRequest.model_validate({
            **_start(harness).model_dump(), "capture_role": "arbitrary",
        })
    with pytest.raises(ValidationError):
        route.StartH1GuidedCaptureRequest.model_validate({
            **_start(harness).model_dump(), "raw_records": [],
        })


def test_both_roles_require_exact_signed_workflow_set_under_current_h1(monkeypatch):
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
            persona_id=pid, session_id="owner-native" if pid == owner_id else "member-native",
            current_url=H1_TARGET,
        )

    monkeypatch.setattr(route.driver, "persona_session_binding", binding)

    async def exercise():
        for role, envelope in (
            ("secure_exemplar", capture), ("fresh_for_experiment", execution),
        ):
            admitted = await route._context(
                envelope_id=envelope.envelope_id, capture_role=role,
                h1_program_handle=H1_HANDLE, identity_url=H1_TARGET,
                owner_persona_id=owner_id, member_persona_id=member_id,
                expected_review_digest=snapshot.review_digest,
            )
            assert admitted[0] is envelope
            assert admitted[2].allows(H1_TARGET)
        with pytest.raises(route.H1GuidedCaptureDenied, match="h1_guided_role_origin_or_identity_scope_invalid"):
            await route._context(
                envelope_id=capture.envelope_id, capture_role="fresh_for_experiment",
                h1_program_handle=H1_HANDLE, identity_url=H1_TARGET,
                owner_persona_id=owner_id, member_persona_id=member_id,
            )
        with pytest.raises(route.H1GuidedCaptureDenied, match="h1_guided_role_origin_or_identity_scope_invalid"):
            await route._context(
                envelope_id=execution.envelope_id, capture_role="secure_exemplar",
                h1_program_handle=H1_HANDLE, identity_url=H1_TARGET,
                owner_persona_id=owner_id, member_persona_id=member_id,
            )
        monkeypatch.setattr(
            client, "fetch_program_via_api", lambda _handle: h1_program(policy="Changed policy"),
        )
        with pytest.raises(H1ActiveAdmissionError):
            await route._context(
                envelope_id=capture.envelope_id, capture_role="secure_exemplar",
                h1_program_handle=H1_HANDLE, identity_url=H1_TARGET,
                owner_persona_id=owner_id, member_persona_id=member_id,
                expected_review_digest=snapshot.review_digest,
            )

    asyncio.run(exercise())


def test_mounted_guided_route_requires_local_operator_token(monkeypatch):
    from core.server.api import app
    from core.server.routers import val_derived_exemplar

    monkeypatch.setattr(
        val_derived_exemplar, "get_config",
        lambda: SimpleNamespace(
            api_host="127.0.0.1",
            security=SimpleNamespace(api_token="synthetic-operator-token"),
        ),
    )
    path = "/v1/foundry/h1-derived-guided-capture-start"
    assert path in app.openapi()["paths"]
    payload = {
        "envelope_id": "a" * 32,
        "capture_role": "secure_exemplar",
        "h1_program_handle": "owned_program",
        "identity_url": ORIGIN + "/identity",
        "owner_persona_id": OWNER,
        "member_persona_id": MEMBER,
    }

    async def exercise():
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


@pytest.mark.parametrize(("vulnerable", "close_refusal"), [
    (False, False), (True, False), (False, True), (True, True),
])
def test_two_source_lead_guided_recapture_exemplar_fresh_and_signed_profile(
    monkeypatch, tmp_path, vulnerable, close_refusal,
):
    """Real private handoffs reach a bounded experiment and report gate."""

    from core.behavior import native_capture_store
    from core.wraith.bola_replay import SNDReplayTransport

    kwargs, old_values, fresh_values = _fixture(navigation=False)
    original = copy.deepcopy(kwargs["exemplar_records"][:3])
    phases = copy.deepcopy(kwargs["exemplar_records"][3:])
    fresh_records = copy.deepcopy(kwargs["fresh_capture"].ordered_records)
    assert len(phases) == 6
    for record in (*original, *phases, *fresh_records):
        record["url"] = record["url"].replace(ORIGIN, H1_ORIGIN, 1)
        if record["persona_id"] == "owner-fresh":
            record["persona_id"] = OWNER
        record["action"] = "network_capture"
        record["type"] = "fetch"

    client = h1_client(monkeypatch)
    snapshot = fetch_h1_active_snapshot(client, handle=H1_HANDLE, target_url=H1_TARGET)
    base_kwargs = dict(
        researcher_identity=client.credential_username(),
        target_handle=H1_HANDLE,
        authorized_origins=[H1_ORIGIN],
        authorization_basis=f"Reviewed current H1 policy {snapshot.required_basis_marker}",
        disclosure_attestation=True,
        provisioned_persona_ids_by_origin={H1_ORIGIN: [OWNER, MEMBER]},
        max_accounts_per_service=2,
    )
    capture_envelope = AuthorizationEnvelope(
        envelope_id="1" * 32, allowed_workflows=[CONTROLLED_WORKFLOW],
        **base_kwargs,
    )
    capture_envelope.sign()
    execution_envelope = AuthorizationEnvelope(
        envelope_id="2" * 32,
        allowed_workflows=[CONTROLLED_WORKFLOW, DERIVED_ARTIFACT_WORKFLOW],
        **base_kwargs,
    )
    execution_envelope.sign()
    envelopes = {
        capture_envelope.envelope_id: capture_envelope,
        execution_envelope.envelope_id: execution_envelope,
    }
    personas = {
        OWNER: ResearchPersona(OWNER, "owner", "owner@research.test"),
        MEMBER: ResearchPersona(MEMBER, "member", "member@example.test"),
    }
    sessions = {OWNER: SESSION_OWNER, MEMBER: SESSION_MEMBER}
    monkeypatch.setattr(native_capture_store, "_NATIVE_CAPTURE_STORE", NativeOrderedCaptureStore())
    config = SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "canonical"))
    monkeypatch.setattr(config_module, "_config", config)
    monkeypatch.setattr(
        "core.data.blackbox.BlackBox.instance",
        lambda: type("QuietBlackBox", (), {"start": lambda self: None})(),
    )
    database = Database()
    monkeypatch.setattr(Database, "instance", staticmethod(lambda: database))
    obligation_store = H1OwnedCleanupObligationStore(
        database=database,
        receipt_store=BehavioralReceiptStore(root=tmp_path / "production-receipts"),
    )
    for module in (route, exemplar, derived_artifact):
        monkeypatch.setattr(module, "H1_OWNED_CLEANUP_OBLIGATIONS", obligation_store)
    for module in (route, exemplar):
        monkeypatch.setattr(module, "get_envelope", envelopes.get)
        monkeypatch.setattr(module, "HackerOneClient", lambda: client)
        monkeypatch.setattr(module.PersonaVault, "get_persona", lambda self, pid: personas.get(pid))
    identity_reads = []

    async def identity(**passed):
        identity_reads.append(passed)
        return "/account/email"

    async def binding(pid):
        return SimpleNamespace(
            persona_id=pid, session_id=SESSION_OWNER if pid == OWNER else SESSION_MEMBER,
            current_url=H1_TARGET,
        )

    pending = []
    native_observations = []

    async def observe(*, target_url, persona_id, dwell_seconds, on_started):
        assert target_url == H1_TARGET
        assert dwell_seconds == 0.1
        record = pending.pop(0)
        assert record["persona_id"] == persona_id
        native_observations.append((persona_id, record["id"]))
        on_started()
        return PersonaCaptureArtifact(
            persona_id=persona_id, path="/private/unused",
            records=(record,), captured_bytes=1024,
            limit_reached=False, page_url=target_url,
            session_id=SESSION_OWNER if persona_id == OWNER else SESSION_MEMBER,
        )

    async def no_server_send(*_args, **_kwargs):
        raise AssertionError("server-dispatched target request")

    monkeypatch.setattr(route, "_identity_pointer", identity)
    monkeypatch.setattr(exemplar, "_identity_pointer", identity)
    monkeypatch.setattr(route.driver, "persona_session_binding", binding)
    monkeypatch.setattr(route.driver, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(route.driver, "capture_persona_observation", observe)
    monkeypatch.setattr(SNDReplayTransport, "send_bound", no_server_send)
    route._STARTED.clear()
    route._SESSIONS.clear()
    exemplar._STARTED.clear()
    exemplar._SESSIONS.clear()
    exemplar._PROPOSALS.clear()

    # A normal ordered owner-producer/member-baseline lead lacks owner creation.
    two_source = prepare_native_ordered_artifact_leads(
        original[1:2], original[2:3],
        source_persona_id=OWNER, peer_persona_id=MEMBER,
        source_capture_persona_id=OWNER, peer_capture_persona_id=MEMBER,
        source_limit_reached=False, peer_limit_reached=False,
        scope_filter=lambda url: url.startswith(H1_ORIGIN + "/"),
    )
    assert remember_native_ordered_capture(
        two_source, target_origin=H1_ORIGIN,
        source_persona_id=OWNER, peer_persona_id=MEMBER,
        envelope_id=capture_envelope.envelope_id,
        envelope_signature=capture_envelope.attestation_signature,
        source_session_id=SESSION_OWNER, peer_session_id=SESSION_MEMBER,
    )
    two_source_candidate = next(
        item["candidate_id"] for item in two_source.summary["candidates"]
        if len(item["required_source_refs"]) == 2
    )

    def exemplar_start(capture_ref, candidate_id):
        return exemplar.StartH1DerivedExemplarRequest(
            envelope_id=execution_envelope.envelope_id,
            exemplar_capture_envelope_id=capture_envelope.envelope_id,
            h1_program_handle=H1_HANDLE, identity_url=H1_TARGET,
            exemplar_capture_ref=capture_ref,
            exemplar_candidate_id=candidate_id,
            owner_persona_id=OWNER, member_persona_id=MEMBER,
        )

    async def guided(role, envelope, records):
        pending.extend(records)
        started = await route.start_h1_derived_guided_capture(
            route.StartH1GuidedCaptureRequest(
                envelope_id=envelope.envelope_id,
                capture_role=role, h1_program_handle=H1_HANDLE,
                identity_url=H1_TARGET, owner_persona_id=OWNER,
                member_persona_id=MEMBER,
            ), Response(), None,
        )
        ref = started["session_ref"]
        for index in range(3):
            await route.observe_h1_derived_guided_phase(
                route.ObserveH1GuidedCaptureRequest(
                    session_ref=ref, phase_index=index, dwell_seconds=0.1,
                ), Response(), None,
            )
        finished = await route.finish_h1_derived_guided_capture(
            route.FinishH1GuidedCaptureRequest(session_ref=ref), Response(), None,
        )
        assert pending == []
        return finished

    async def exercise():
        with pytest.raises(HTTPException) as missing:
            await exemplar.start_h1_derived_exemplar(
                exemplar_start(two_source.summary["capture_ref"], two_source_candidate),
                Response(), None,
            )
        assert missing.value.detail["guided_route"] == "/v1/foundry/h1-derived-guided-capture-start"
        assert missing.value.detail["capture_role"] == "secure_exemplar"
        assert identity_reads == []

        original_result = await guided("secure_exemplar", capture_envelope, original)
        assert original_result["capture_ref"] != two_source.summary["capture_ref"]
        started = await exemplar.start_h1_derived_exemplar(
            exemplar_start(original_result["capture_ref"], original_result["candidate_id"]),
            Response(), None,
        )
        pending.extend(phases)
        for index in range(6):
            ready = await exemplar.observe_h1_derived_phase(
                exemplar.ObserveH1DerivedPhaseRequest(
                    session_ref=started["session_ref"], phase_index=index,
                    dwell_seconds=0.1,
                ), Response(), None,
            )
        assert ready["fresh_capture_route"] == "/v1/foundry/h1-derived-guided-capture-start"
        assert ready["fresh_capture_role"] == "fresh_for_experiment"
        assert ready["fresh_capture_envelope_id"] == execution_envelope.envelope_id
        assert pending == []

        fresh_result = await guided("fresh_for_experiment", execution_envelope, fresh_records)
        assert fresh_result["capture_ref"] != original_result["capture_ref"]
        assert fresh_result["capture_role"] == "fresh_for_experiment"
        selection = _selection(SimpleNamespace(kwargs=kwargs))
        proposed = await exemplar.finish_h1_derived_exemplar(
            exemplar.FinishH1DerivedExemplarRequest(
                session_ref=started["session_ref"],
                fresh_capture_ref=fresh_result["capture_ref"],
                fresh_candidate_id=fresh_result["candidate_id"],
                selection=selection,
            ), Response(), None,
        )
        assert proposed["status"] == "proposed"
        assert proposed["capture_ref"] == fresh_result["capture_ref"]
        assert proposed["executable"] is False

        reviewed = AuthorizationEnvelope(
            envelope_id="3" * 32,
            allowed_workflows=[
                CONTROLLED_WORKFLOW, DERIVED_ARTIFACT_WORKFLOW,
                f"{DERIVED_ARTIFACT_WORKFLOW}:{proposed['profile_ref']}",
                f"{DERIVED_ARTIFACT_WORKFLOW}:{fresh_result['capture_ref']}:{proposed['profile_ref']}",
            ], **base_kwargs,
        )
        reviewed.sign()
        envelopes[reviewed.envelope_id] = reviewed
        released = await exemplar.reviewed_h1_derived_profile(
            exemplar.ReviewedH1DerivedProfileRequest(
                proposal_ref=proposed["proposal"]["proposal_ref"],
                reviewed_profile_envelope_id=reviewed.envelope_id,
            ), Response(), None,
        )
        assert released["profile_ref"] == proposed["profile_ref"]
        assert released["reviewed_profile_envelope_id"] == reviewed.envelope_id
        assert released["fresh_cleanup_required_if_abandoned"] is True
        assert released["executable"] is False
        assert len(native_observations) == 12
        assert len(identity_reads) == 6
        for result in (original_result, fresh_result, proposed):
            public = json.dumps(result)
            for raw in (*old_values, *fresh_values):
                assert raw not in public

        profile = derived_artifact.DerivedArtifactProfileInput.model_validate(
            released["profile"]
        )
        assert profile.reference() == released["profile_ref"]
        assert profile.member_handle == fresh_values[2]
        assert profile.marker == fresh_values[3]
        experiment = derived_artifact.RunDerivedArtifactExperimentRequest(
            envelope_id=execution_envelope.envelope_id,
            target_origin=H1_ORIGIN,
            capture_ref=fresh_result["capture_ref"],
            candidate_id=fresh_result["candidate_id"],
            owner_persona_id=OWNER,
            member_persona_id=MEMBER,
            identity_url=H1_TARGET,
            credential_mode="native_cookie",
            reviewed_profile_ref=released["profile_ref"],
            profile=profile,
            reviewed_profile_envelope_id=reviewed.envelope_id,
            h1_program_handle=H1_HANDLE,
            promote_confirmed_effect=True,
        )
        monkeypatch.setattr(derived_artifact, "_controlled_origin", lambda _origin: False)
        monkeypatch.setattr(derived_artifact, "get_envelope", envelopes.get)
        monkeypatch.setattr(foundry_authorization, "get_envelope", envelopes.get)
        monkeypatch.setattr(derived_artifact, "HackerOneClient", lambda: client)
        monkeypatch.setattr(derived_artifact, "persona_session_binding", binding)
        monkeypatch.setattr(
            "core.bounty.h1_derived_assessment_session.HackerOneClient",
            lambda: client,
        )

        class NoWaitPacer:
            def __init__(self, *, minimum_interval_seconds):
                assert minimum_interval_seconds >= 1.0

            async def before_request(self):
                pass

        monkeypatch.setattr(derived_artifact, "H1RequestPacer", NoWaitPacer)
        monkeypatch.setattr(
            derived_artifact, "BehavioralReceiptStore",
            lambda: BehavioralReceiptStore(root=tmp_path / "production-receipts"),
        )
        experiment_calls = []
        state = {"revoked": False, "cleaned": False}
        export_url = fresh_records[2]["url"]

        class TwinTransport:
            def __init__(self, *, scope_filter):
                self.scope_filter = scope_filter

            async def send_bound(self, persona_id, session_id, request, **kwargs):
                assert kwargs == {}
                assert session_id == sessions[persona_id]
                assert request.redirect_mode == "manual"
                assert self.scope_filter(request.url)
                assert request.headers["X-HackerOne-Research"] == client.credential_username()
                experiment_calls.append((persona_id, request.method, request.url))
                if request.url == H1_TARGET:
                    assert request.method == "GET"
                    status = 200
                    body = {"account": {"email": personas[persona_id].email}}
                elif request.url == export_url:
                    assert persona_id == MEMBER and request.method == "GET"
                    if state["cleaned"]:
                        status, body = 404, {"error": "not_found"}
                    elif state["revoked"] and not vulnerable:
                        status, body = 403, {"error": "revoked"}
                    else:
                        status, body = 200, {
                            "documentId": fresh_values[0], "body": fresh_values[3],
                        }
                elif request.url == profile.direct_control.url:
                    assert request.method == "GET"
                    if state["cleaned"]:
                        status, body = 404, {"error": "not_found"}
                    elif state["revoked"] and persona_id == MEMBER:
                        status, body = 403, {"error": "forbidden"}
                    else:
                        status, body = 200, {
                            "documentId": fresh_values[0], "body": fresh_values[3],
                        }
                elif request.url == profile.revoke.url:
                    assert persona_id == OWNER and request.method == "PATCH"
                    assert json.loads(request.body) == {"active": False}
                    state["revoked"] = True
                    status, body = 200, {"revoked": fresh_values[2]}
                elif request.url == profile.cleanup.url:
                    assert persona_id == OWNER and request.method == "PATCH"
                    assert json.loads(request.body) == {"deleted": True}
                    state["cleaned"] = True
                    status, body = 200, {"deleted": True}
                else:
                    raise AssertionError("unreviewed experiment URL")
                return SessionBoundReplayResponse(
                    ReplayResponse(status, json.dumps(body)), persona_id, session_id,
                )

        monkeypatch.setattr(derived_artifact, "SNDReplayTransport", TwinTransport)
        if close_refusal:
            async def unavailable(**_passed):
                raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_persist_failed")

            monkeypatch.setattr(obligation_store, "close_verified", unavailable)
        try:
            result = await derived_artifact.run_derived_artifact_experiment_endpoint(
                experiment, _=True,
            )
            assert result["capture_ref"] == fresh_result["capture_ref"]
            assert result["profile_ref"] == released["profile_ref"]
            assert result["cleanup_verified"] is True
            assert result["durable_cleanup_obligation_verified"] is not close_refusal
            assert result["cleanup_obligation_reconciliation_required"] is close_refusal
            assert result["cleanup_obligation_reconciliation_reason"] == (
                "h1_owned_cleanup_persist_failed" if close_refusal else None
            )
            assert result["cleanup_obligation_reconciliation_route"] == (
                "/v1/foundry/h1-owned-cleanup-obligations/reconcile"
                if close_refusal else None
            )
            pending_cleanup = await obligation_store.list_pending()
            assert len(pending_cleanup) == (2 if close_refusal else 1)
            original_pending = next(
                row for row in pending_cleanup
                if row["capture_role"] == "secure_exemplar"
            )
            assert original_pending["capture_ref"] == original_result["capture_ref"]
            assert state == {"revoked": True, "cleaned": True}
            assert len(experiment_calls) == 13
            if vulnerable:
                assert result["verdict"] == "vulnerable_stale_artifact_effect"
                promotion = result["canonical_promotion"]
                assert promotion["state"] == "promoted"
                receipts = BehavioralReceiptStore(root=tmp_path / "production-receipts")
                read_model = EvidenceLedger(config, receipt_store=receipts).session_read_model(
                    promotion["assessment_session_id"]
                )
                assert [item.id for item in read_model.findings] == [
                    promotion["canonical_finding_id"]
                ]
                with sqlite3.connect(config.storage.db_path) as conn:
                    stored = conn.execute(
                        "SELECT h1_report_review FROM sessions WHERE id = ?",
                        (promotion["assessment_session_id"],),
                    ).fetchone()
                assert stored is not None
                assert json.loads(stored[0])["review_digest"] == snapshot.review_digest
                workbench = CandidateWorkbenchStore(
                    tmp_path / "workbenches", config=config, receipt_store=receipts,
                )
                draft = resolve_submission_candidate(
                    read_model, finding_id=promotion["canonical_finding_id"],
                    workbench_store=workbench,
                )
                rendered = render_submission_candidate(draft)
                assert "Reviewer Validation with Fresh Owned Objects" in rendered.markdown
                assert profile.marker not in rendered.markdown
            else:
                assert result["verdict"] == "secure_revocation_honored"
                assert result["canonical_promotion"] == {
                    "state": "ineligible", "reason": "not_confirmed_stale_effect",
                }
                with sqlite3.connect(config.storage.db_path) as conn:
                    session_count = conn.execute(
                        "SELECT COUNT(*) FROM sessions",
                    ).fetchone()[0]
                assert session_count == 0
        finally:
            await database.close()

    asyncio.run(exercise())
