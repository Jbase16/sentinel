"""Bounded Scan-to-Foundry workflow promotion and local recovery contracts."""

from __future__ import annotations

import asyncio
import json

import pytest
from fastapi import HTTPException

from core.base.config import SentinelConfig, StorageConfig
from core.behavior.receipts import (
    BehavioralReceiptStore,
    redacted_workflow_effect_evidence_outcome,
)
from core.behavior.workflow_effect_promotion import (
    WORKFLOW_FINDING_PROMOTION_ENV,
    WorkflowEffectPromotionService,
)
from core.epistemic.ledger import EvidenceLedger
from core.verify.workbench import CandidateWorkbenchStore
from core.server.routers.foundry import (
    RunBehavioralAuthorizationFromURLRequest,
    run_behavioral_authorization_from_url_endpoint,
)
from core.server.routers.scans import ScanRequest, _run_behavioral_one_click_phase
from core.server.state import ApplicationState
from core.wraith.bola_replay import ReplayResponse, SNDReplayTransport
from tests.unit.test_behavior_workflow_invariant_effect_one_click import ORIGIN, _case
from tests.unit.test_scan_behavioral_one_click import _Session


def _setup(tmp_path, monkeypatch, *, secure=False):
    from core.behavior import workflow_effect_promotion as promotion_module
    from core.server.routers import driver

    monkeypatch.setenv("SENTINELFORGE_BEHAVIOR_RECEIPTS", str(tmp_path / "receipts"))
    monkeypatch.setenv("SENTINELFORGE_BEHAVIOR_PRIMARY", "1")
    monkeypatch.setenv("SENTINELFORGE_BEHAVIOR_WORKFLOW_EFFECT_EXECUTION", "1")
    monkeypatch.setenv(
        "SENTINELFORGE_BEHAVIOR_WORKFLOW_EVIDENCE_CLASSIFICATION",
        "controlled_in_memory_twin",
    )
    monkeypatch.delenv(WORKFLOW_FINDING_PROMOTION_ENV, raising=False)
    monkeypatch.delenv("SENTINELFORGE_ORDINARY_CLICK_ORCHESTRATION", raising=False)
    config = SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "evidence"))
    monkeypatch.setattr(promotion_module, "get_config", lambda: config)
    _, _, specification, target, _, vault, envelope, source, records = _case(
        tmp_path, monkeypatch, secure=secure
    )
    peer = vault.add_persona(label="workflow-peer", email="peer@research.example")
    peer_records = ({"id": "peer-capture", "url": f"{ORIGIN}/peer", "method": "GET"},)
    captures = []

    async def capture_pair(**kwargs):
        captures.append(kwargs)
        return (
            driver.PersonaCaptureArtifact(
                persona_id=source.persona_id,
                path="/private/workflow-source.jsonl",
                records=records,
                captured_bytes=10,
                limit_reached=False,
                page_url=f"{ORIGIN}/app",
            ),
            driver.PersonaCaptureArtifact(
                persona_id=peer.persona_id,
                path="/private/workflow-peer.jsonl",
                records=peer_records,
                captured_bytes=10,
                limit_reached=False,
                page_url=f"{ORIGIN}/app",
            ),
            (),
        )

    async def validate_windows(persona_ids):
        assert tuple(persona_ids) == (source.persona_id, peer.persona_id)

    async def fake_send(_transport, persona_id, replay_request):
        assert persona_id == source.persona_id
        status, payload = await target.send(
            replay_request.method,
            replay_request.url,
            json.loads(replay_request.body),
            _redirect_mode=replay_request.redirect_mode,
        )
        return ReplayResponse(status, json.dumps(payload))

    monkeypatch.setattr(driver, "capture_persona_pair", capture_pair)
    monkeypatch.setattr(driver, "validate_persona_windows", validate_windows)
    monkeypatch.setattr(SNDReplayTransport, "send", fake_send)

    def request(session_id="original-scan-session", *, target_url=None):
        value = RunBehavioralAuthorizationFromURLRequest(
            target_url=target_url or f"{ORIGIN}/app",
            envelope_id=envelope.envelope_id,
            source_persona_id=source.persona_id,
            peer_persona_id=peer.persona_id,
            workflow_effect=specification,
        )
        value._assessment_session_id = session_id
        return value

    return config, target, captures, request, envelope, source, peer, specification


def _service(config):
    return WorkflowEffectPromotionService(
        config, receipt_store=BehavioralReceiptStore()
    )


def test_workflow_execution_gate_off_does_not_capture(tmp_path, monkeypatch):
    _, target, captures, request, *_ = _setup(tmp_path, monkeypatch)
    monkeypatch.delenv("SENTINELFORGE_BEHAVIOR_WORKFLOW_EFFECT_EXECUTION")

    response = asyncio.run(
        run_behavioral_authorization_from_url_endpoint(request(), _=True)
    )

    assert response["status"] == "no_executable_candidate"
    assert response["workflow_invariant_effect_one_click"]["status"] == (
        "selected_execution_disabled"
    )
    assert captures == []
    assert target.calls == []


def test_workflow_scan_promotes_in_original_session_and_retains_redacted_source(
    tmp_path, monkeypatch
):
    config, target, captures, _request, envelope, source, peer, specification = _setup(
        tmp_path, monkeypatch
    )
    monkeypatch.setenv(WORKFLOW_FINDING_PROMOTION_ENV, "1")
    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)
    session = _Session()
    session.id = "original-scan-session"
    state.scan_state = {"session_id": session.id}
    scan = ScanRequest(
        target=f"{ORIGIN}/app",
        mode="bug_bounty",
        behavioral_one_click={
            "mode": "workflow_effect",
            "completion": "behavioral_phase_only",
            "envelope_id": envelope.envelope_id,
            "source_persona_id": source.persona_id,
            "peer_persona_id": peer.persona_id,
            "workflow_effect": specification,
        },
    )

    response = asyncio.run(_run_behavioral_one_click_phase(scan, session=session))

    promotion = response["workflow_effect_promotion"]
    assert promotion["promotion_state"] == "promoted"
    assert promotion["assessment_session_id"] == session.id
    assert len(captures) == 1
    assert [body["kind"] for _, body in target.calls] == [
        "operation", "operation", "cleanup"
    ]
    read_model = EvidenceLedger(config).session_read_model(session.id)
    assert [item.id for item in read_model.findings] == [
        promotion["canonical_finding_id"]
    ]
    assert [item.id for item in read_model.observations] == [
        promotion["canonical_observation_id"]
    ]
    outer_id = response["orchestration_receipt"]["receipt_id"]
    outer = BehavioralReceiptStore().load(outer_id.removeprefix("behavioral-"))
    assert outer is not None and outer.state == "completed"
    assert outer.outcome == redacted_workflow_effect_evidence_outcome(response)
    assert set(outer.outcome) == {
        "kind", "status", "workflow_effect_evidence", "finding",
        "finding_confirmed", "promotion_authority", "finding_authority",
    }
    assert "owner@research.example" not in json.dumps(outer.outcome)
    summary = state.scan_state["behavioral_one_click"]
    assert summary["status"] == "confirmed_finding"
    assert summary["assessment_session_id"] == session.id
    assert summary["canonical_finding_id"] == promotion["canonical_finding_id"]
    assert session.findings.added == []
    assert response["finding"] is None

    # The promoted local finding can produce only a receipt-bound,
    # non-replayable evidence attestation; report assembly sends no traffic.
    from core.epistemic import ledger as ledger_module
    from core.server.routers import scans
    from core.verify import workbench as workbench_module

    monkeypatch.setattr(
        ledger_module, "load_canonical_session_read_model", lambda _id: read_model
    )
    store = CandidateWorkbenchStore(
        tmp_path / "workbench", receipt_store=BehavioralReceiptStore()
    )
    monkeypatch.setattr(workbench_module, "CandidateWorkbenchStore", lambda: store)
    report = asyncio.run(scans.get_session_bounty_report(session.id))
    assert report["count"] == 1
    assert len(report["candidate_digests"]) == 1
    assert report["triage"]["hold"] == 0
    assert report["reports"][0]["reproduction_kind"] == "evidence_attestation"
    assert report["reports"][0]["attestation"]["evidence_root"] == (
        response["workflow_effect_evidence"]["evidence_root"]
    )
    assert "non-replayable" in report["markdown"]
    assert "No request endpoint or replay recipe" in report["markdown"]
    assert len(target.calls) == 3


def test_workflow_duplicate_is_local_and_wrong_session_is_refused(
    tmp_path, monkeypatch
):
    _, target, captures, request, *_ = _setup(tmp_path, monkeypatch)
    monkeypatch.setenv(WORKFLOW_FINDING_PROMOTION_ENV, "1")
    first = asyncio.run(
        run_behavioral_authorization_from_url_endpoint(request(), _=True)
    )
    calls_before = len(target.calls)
    repeated = asyncio.run(
        run_behavioral_authorization_from_url_endpoint(request(), _=True)
    )
    assert repeated["status"] == "already_executed"
    assert repeated["orchestration_receipt"]["reused"] is True
    assert repeated["workflow_effect_promotion"] == first["workflow_effect_promotion"]
    assert len(captures) == 1
    assert len(target.calls) == calls_before

    with pytest.raises(HTTPException) as error:
        asyncio.run(
            run_behavioral_authorization_from_url_endpoint(
                request("different-scan-session"), _=True
            )
        )
    assert error.value.status_code == 409
    assert len(captures) == 1
    assert len(target.calls) == calls_before


def test_second_outer_url_reuses_inner_receipt_without_stranding_outer(
    tmp_path, monkeypatch
):
    _, target, captures, request, *_ = _setup(tmp_path, monkeypatch)
    first = asyncio.run(
        run_behavioral_authorization_from_url_endpoint(request(), _=True)
    )
    calls_before = len(target.calls)

    second = asyncio.run(
        run_behavioral_authorization_from_url_endpoint(
            request(target_url=f"{ORIGIN}/app?view=alternate"), _=True
        )
    )

    assert first["orchestration_receipt"]["receipt_id"] != (
        second["orchestration_receipt"]["receipt_id"]
    )
    assert second["orchestration_receipt"]["state"] == "completed"
    assert second["orchestration_receipt"]["reused"] is False
    assert len(captures) == 2
    assert len(target.calls) == calls_before == 3
    assert second["workflow_effect_evidence"] == first["workflow_effect_evidence"]
    assert second["workflow_effect_promotion"] == first["workflow_effect_promotion"]
    second_id = second["orchestration_receipt"]["receipt_id"]
    outer = BehavioralReceiptStore().load(second_id.removeprefix("behavioral-"))
    assert outer is not None and outer.state == "completed"
    assert outer.outcome == redacted_workflow_effect_evidence_outcome(first)
    assert "owner@research.example" not in json.dumps(outer.outcome)


def test_no_evidence_workflow_outer_refuses_wrong_session_before_recapture(
    tmp_path, monkeypatch
):
    _, target, captures, request, *_ = _setup(
        tmp_path, monkeypatch, secure=True
    )
    first = asyncio.run(
        run_behavioral_authorization_from_url_endpoint(request(), _=True)
    )
    outer_id = first["orchestration_receipt"]["receipt_id"]
    outer = BehavioralReceiptStore().load(outer_id.removeprefix("behavioral-"))
    assert outer is not None and outer.state == "completed"
    assert "workflow_effect_evidence" not in first
    assert "workflow_effect_evidence" not in outer.outcome
    calls_before = len(target.calls)

    with pytest.raises(HTTPException) as error:
        asyncio.run(
            run_behavioral_authorization_from_url_endpoint(
                request("different-scan-session"), _=True
            )
        )

    assert error.value.status_code == 409
    assert len(captures) == 1
    assert len(target.calls) == calls_before


def test_ordinary_workflow_promotion_is_held_without_an_r7_candidate(
    tmp_path, monkeypatch
):
    from core.server.routers import foundry

    config, target, captures, _request, envelope, source, peer, specification = _setup(
        tmp_path, monkeypatch
    )
    monkeypatch.setenv(WORKFLOW_FINDING_PROMOTION_ENV, "1")
    monkeypatch.setenv("SENTINELFORGE_ORDINARY_CLICK_ORCHESTRATION", "1")
    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)
    session = _Session()
    session.id = "ordinary-workflow-session"
    state.scan_state = {"session_id": session.id}
    native_route = foundry.run_behavioral_authorization_from_url_endpoint

    async def execute_family(request, _):
        if request.workflow_effect is None:
            return {
                "kind": "proof_experiment_generalized_authorization",
                "status": "completed",
                "oracle_verdict": "refuted",
                "finding": None,
            }
        return await native_route(request, _=_)

    monkeypatch.setattr(
        foundry, "run_behavioral_authorization_from_url_endpoint", execute_family
    )
    scan = ScanRequest(
        target=f"{ORIGIN}/app",
        mode="bug_bounty",
        behavioral_one_click={
            "mode": "workflow_effect",
            "completion": "behavioral_phase_only",
            "envelope_id": envelope.envelope_id,
            "source_persona_id": source.persona_id,
            "peer_persona_id": peer.persona_id,
            "workflow_effect": specification,
        },
    )

    response = asyncio.run(_run_behavioral_one_click_phase(scan, session=session))

    assert response["status"] == "incomplete"
    assert response["submission_candidates"] == []
    assert response["families"][3]["failure_code"] == "candidate_handoff_failed"
    assert response["families"][3]["candidate"] is None
    assert len(captures) == 1
    assert [body["kind"] for _, body in target.calls] == [
        "operation", "operation", "cleanup"
    ]
    read_model = EvidenceLedger(config).session_read_model(session.id)
    assert len(read_model.findings) == 1
    summary = state.scan_state["behavioral_one_click"]
    assert summary["promotion_state"] == "promoted"
    assert summary["assessment_session_id"] == session.id
    assert summary["canonical_finding_id"] == read_model.findings[0].id


def test_workflow_restart_reconciles_only_local_receipt(tmp_path, monkeypatch):
    config, target, captures, request, *_ = _setup(tmp_path, monkeypatch)
    first = asyncio.run(
        run_behavioral_authorization_from_url_endpoint(request(), _=True)
    )
    assert first["workflow_effect_promotion"]["promotion_state"] == "blocked_by_policy"
    calls_before = len(target.calls)
    monkeypatch.setenv(WORKFLOW_FINDING_PROMOTION_ENV, "1")

    recovered = _service(config).reconcile()

    assert len(recovered) == 1
    assert recovered[0].promotion_state == "promoted"
    assert recovered[0].assessment_session_id == "original-scan-session"
    assert len(EvidenceLedger(config).session_read_model("original-scan-session").findings) == 1
    assert _service(config).reconcile() == ()
    duplicate = asyncio.run(
        run_behavioral_authorization_from_url_endpoint(request(), _=True)
    )
    assert duplicate["workflow_effect_promotion"]["promotion_state"] == "promoted"
    assert len(captures) == 1
    assert len(target.calls) == calls_before


def test_invalid_inner_receipt_cannot_reconcile_a_finding(tmp_path, monkeypatch):
    config, target, _captures, request, *_ = _setup(tmp_path, monkeypatch)
    first = asyncio.run(
        run_behavioral_authorization_from_url_endpoint(request(), _=True)
    )
    source_id = first["workflow_effect_promotion"]["source_receipt_id"]
    path = tmp_path / "receipts" / f"{source_id}.json"
    stored = json.loads(path.read_text())
    stored["outcome"]["workflow_effect_evidence"]["evidence_root"] = "0" * 64
    path.write_text(json.dumps(stored))
    calls_before = len(target.calls)
    monkeypatch.setenv(WORKFLOW_FINDING_PROMOTION_ENV, "1")

    with pytest.raises(HTTPException) as error:
        asyncio.run(
            run_behavioral_authorization_from_url_endpoint(request(), _=True)
        )
    assert error.value.status_code == 503
    assert len(target.calls) == calls_before

    recovered = _service(config).reconcile()

    assert len(recovered) == 1
    assert recovered[0].promotion_state == "invalid_evidence"
    assert EvidenceLedger(config).session_read_model("original-scan-session").findings == ()
    assert len(target.calls) == calls_before
