"""Acquired native accounts reach research without exposing or swapping sessions."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.server import h1_account_flow as flow
from core.server.routers import foundry, scans
from core.server.state import ApplicationState
from tests.unit.test_h1_account_flow import _case, _different_resource_contexts, _prepare, harness  # noqa: F401
from tests.unit.test_h1_derived_artifact_path import _h1_capture_context


@pytest.mark.asyncio
@pytest.mark.parametrize("provided", [0, 2])
async def test_account_flow_exports_exact_verified_bindings_only_to_private_caller(harness, provided):  # noqa: F811
    case = _case(harness, provided=provided)
    plan = await _prepare(case)
    native_sessions = {}
    result = await flow.execute_account_flow(plan, session_bindings=native_sessions)
    assert native_sessions == {pid: harness.state.windows[pid] for pid in plan.persona_ids}
    assert len(set(native_sessions.values())) == 2
    assert all(value not in json.dumps(result) for value in native_sessions.values())
    # A second run verifies/reuses the same pair; it does not create another login.
    next_sessions = {}
    await flow.execute_account_flow(await _prepare(case), session_bindings=next_sessions)
    assert next_sessions == native_sessions


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403])
async def test_recovered_account_exports_replacement_session_and_preserves_peer(harness, status):  # noqa: F811
    case = _case(harness, provided=0)
    _different_resource_contexts(case)
    plan = await _prepare(case)
    original_sessions = {}
    await flow.execute_account_flow(plan, session_bindings=original_sessions)
    source, peer = plan.persona_ids
    harness.state.auth_statuses[original_sessions[source]] = status
    recovered_sessions = {}
    result = await flow.execute_account_flow(await _prepare(case), session_bindings=recovered_sessions)
    assert result["status"] == "ready"
    assert recovered_sessions[source] != original_sessions[source]
    assert recovered_sessions[peer] == original_sessions[peer]
    assert recovered_sessions == {pid: harness.state.windows[pid] for pid in plan.persona_ids}
    assert ("retire", original_sessions[source]) in harness.state.calls
    assert all(value not in json.dumps(result) for value in recovered_sessions.values())


@pytest.mark.parametrize("changed", [False, True])
def test_research_witness_requires_the_sessions_proven_by_account_phase(monkeypatch, tmp_path, changed):
    _, _, request, calls, _ = _h1_capture_context(monkeypatch, tmp_path)
    request._expected_native_session_ids = {
        request.source_persona_id: "different-native" if changed else "source-native-session",
        request.peer_persona_id: "peer-native-session",
    }
    assert "_expected_native_session_ids" not in request.model_dump()
    assert "source-native-session" not in request.model_dump_json()
    if changed:
        with pytest.raises(HTTPException, match="h1_account_research_native_session_changed"):
            asyncio.run(foundry.run_behavioral_authorization_from_url_endpoint(request, _=True))
        assert calls == []
    else:
        result = asyncio.run(foundry.run_behavioral_authorization_from_url_endpoint(request, _=True))
        assert result["native_artifact_lineage"]["candidate_count"] == 1
        assert len(calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("missing_sessions", [False, True])
async def test_real_scan_research_phase_passes_private_bindings_and_persists_public_context(monkeypatch, missing_sessions):
    state = ApplicationState()
    state.scan_state = {"session_id": "account-research-phase"}
    monkeypatch.setattr(ApplicationState, "_instance", state)
    request = scans.ScanRequest(target="https://notes.example.test/app", mode="bug_bounty", account_flow=True)
    # This is the server-only binding made after profile admission, not caller input.
    request.bounty_handle = "notes"
    request.behavioral_one_click = scans.BehavioralOneClickProfile(
        mode="h1_derived_artifact_capture", completion="behavioral_phase_only",
        envelope_id="a" * 32, source_persona_id="b" * 32, peer_persona_id="c" * 32,
    )
    request._account_research_context = scans._account_research_context(
        request.behavioral_one_click,
        SimpleNamespace(program_handle="notes", origin="https://notes.example.test",
                        identity_url="https://notes.example.test/api/me", email_pointer="/email",
                        auth_mode="cookie_only"),
    )
    expected = {"b" * 32: "source-native", "c" * 32: "peer-native"}
    session = SimpleNamespace(
        id="account-research-phase", knowledge={} if missing_sessions else {"account_research_native_sessions": expected},
        log=lambda _message: None, findings=SimpleNamespace(get_all=lambda: []),
    )
    monkeypatch.setattr(scans, "_behavioral_scan_scope_authorizer", lambda _session: lambda _url: True)
    calls = []

    async def capture(req, _):
        calls.append(req)
        assert req._expected_native_session_ids == expected
        assert "source-native" not in req.model_dump_json()
        return {
            "kind": "cross_principal_witness_only", "status": "captured_no_proposal",
            "finding": None, "finding_confirmed": False, "finding_authority": False,
            "promotion_authority": False,
            "native_artifact_lineage": {
                "status": "analyzed", "candidate_count": 0, "candidates": [],
                "capture_ref": "native_ordered_capture:" + "d" * 64,
                "executable": False, "finding_authority": False, "promotion_authority": False,
            },
        }

    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", capture)
    if missing_sessions:
        with pytest.raises(ValueError, match="h1_account_research_sessions_unavailable"):
            await scans._run_behavioral_one_click_phase(request, session=session)
        assert calls == []
    else:
        await scans._run_behavioral_one_click_phase(request, session=session)
        assert len(calls) == 1
        summary = session.behavioral_one_click_summary
        assert summary["profile_mode"] == "h1_derived_artifact_capture"
        assert summary["account_flow_research"] == request._account_research_context
        assert summary["native_artifact_lineage"]["candidate_count"] == 0
        assert all(value not in json.dumps(summary) for value in expected.values())
