"""The registered scan start runs account preparation before target research."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
import asyncio

import pytest
from pydantic import ValidationError

from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.bounty.h1_client import (
    H1ProgramSnapshot, H1ScopeDTO, H1ScopeElement, H1ScopeExclusionsSnapshot,
    HackerOneClient,
)
from core.errors import SentinelError
from core.foundry.authorization import create_envelope
from core.server import h1_account_flow as flow
from core.server.routers import scans
from core.server.state import ApplicationState


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authority"))


class Session:
    def __init__(self, target):
        self.id = "account-flow-scan-test"
        self.target, self.status = target, "created"
        self.knowledge = {}
        self.findings = SimpleNamespace(get_all=lambda: [])
        self.issues = SimpleNamespace(get_all=lambda: [])

    def log(self, _message):
        pass

    def set_external_log_sink(self, _sink):
        pass

    def close_log_file(self):
        pass

    def close(self):
        pass

    def to_dict(self):
        return {"id": self.id, "target": self.target, "status": self.status}


def setup_scan(monkeypatch, *, account_error=False, origin="https://notes.example.test", research=False):
    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)
    handle = "notes"
    scope = H1ScopeDTO(handle, [H1ScopeElement(origin, "URL", True, "")])
    program = H1ProgramSnapshot(handle, "Use owned test accounts", "open", "a" * 64)
    monkeypatch.setattr(HackerOneClient, "fetch_via_api", lambda *_: scope)
    monkeypatch.setattr(HackerOneClient, "fetch_program_via_api", lambda *_: program)
    monkeypatch.setattr(HackerOneClient, "fetch_scope_exclusions_via_api",
                        lambda *_: H1ScopeExclusionsSnapshot(handle, (), "b" * 64))
    current = fetch_h1_active_snapshot(HackerOneClient(), handle=handle, target_url=origin + "/app")
    envelope = create_envelope(
        researcher_identity="researcher", target_handle=handle,
        authorized_origins=[origin], authorization_basis=current.required_basis_marker,
        allowed_workflows=[flow.ELECTION_WORKFLOW], disclosure_attestation=True,
        provisioned_persona_ids_by_origin={origin: ["a" * 32, "b" * 32]},
    )
    plan = SimpleNamespace(
        election_envelope_id=envelope.envelope_id,
        persona_ids=("a" * 32, "b" * 32),
        profile=SimpleNamespace(
            research_mode="h1_derived_artifact_capture" if research else None,
            program_handle=handle, origin=origin, identity_url=origin + "/api/me",
            email_pointer="/email", auth_mode="cookie_only",
        ),
    )
    calls = []

    async def resolve(target_url):
        calls.append("resolve")
        assert target_url == origin + "/app"
        return handle

    async def prepare(*, target_url, current, scope_filter):
        calls.append("prepare")
        assert current.handle == handle and target_url == origin + "/app"
        assert scope_filter(origin + "/login")
        assert not scope_filter("https://outside.example.test/login")
        return plan

    async def accounts(selected, *, session_bindings=None):
        calls.append("accounts")
        assert selected is plan
        if account_error:
            raise flow.AccountFlowError("h1_account_flow_login_not_verified")
        if session_bindings is not None:
            session_bindings.update({plan.persona_ids[0]: "source-native", plan.persona_ids[1]: "peer-native"})
        return {"status": "ready", "accounts": [
            {"persona_id": value, "state": "verified"} for value in plan.persona_ids
        ]}

    async def election(req, *, session):
        calls.append("election")
        assert state.scan_state["account_flow"]["status"] == "ready"
        assert req.authorization_envelope_id == envelope.envelope_id
        assert session.scope_context.h1_active_admission.authorization_envelope_id == envelope.envelope_id
        return {"status": "declined", "reason": "no_owned_object_observed"}

    async def reasoning(**_kwargs):
        calls.append("reasoning")

    async def research_phase(req, *, session):
        if not research:
            return
        calls.append("research")
        profile = req.behavioral_one_click
        assert profile.is_h1_derived_artifact_capture and profile.is_behavioral_phase_only
        assert profile.source_persona_id == plan.persona_ids[0]
        assert profile.peer_persona_id == plan.persona_ids[1]
        assert profile.envelope_id == envelope.envelope_id
        assert req.authorization_envelope_id is None and not req.personas
        assert session.scope_context.h1_active_admission.authorization_envelope_id == envelope.envelope_id
        assert session.knowledge["account_research_native_sessions"] == {
            plan.persona_ids[0]: "source-native", plan.persona_ids[1]: "peer-native",
        }
        assert state.scan_state["account_flow"]["status"] == "ready"
        assert state.scan_state["account_flow"]["research"] == scans._account_research_context(profile, plan.profile)

    monkeypatch.setattr(flow, "resolve_account_program", resolve)
    monkeypatch.setattr(flow, "prepare_account_flow", prepare)
    monkeypatch.setattr(flow, "execute_account_flow", accounts)
    monkeypatch.setattr("core.server.cross_principal_scan.run_cross_principal_election", election)
    monkeypatch.setattr("core.cortex.reasoning.reasoning_engine.start_scan", reasoning)
    if research:
        monkeypatch.setattr(scans, "_run_behavioral_one_click_phase", research_phase)
    # The test ends at the real scan's account/election/reasoning handoff. No
    # unrelated proof family or target transport is exercised by this fixture.
    monkeypatch.setattr(scans, "_should_run_active_verification", lambda *_args, **_kw: False)
    monkeypatch.setattr("core.base.session.ScanSession", Session)
    monkeypatch.setattr("core.toolkit.tools.get_installed_tools", lambda: {})
    monkeypatch.setattr("core.cortex.events.get_event_bus", lambda: MagicMock())
    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr(scans.Database, "instance", lambda: database)
    return state, calls


@pytest.mark.parametrize("origin", ["https://notes.example.test", "https://tasks.example.test"])
@pytest.mark.asyncio
async def test_url_account_flow_reaches_existing_scan_handoff(monkeypatch, origin):
    state, calls = setup_scan(monkeypatch, origin=origin)
    result = await scans.start_scan(scans.ScanRequest(
        target=origin + "/app", mode="bug_bounty", account_flow=True,
    ))
    await state.active_scan_task
    assert result["session_id"] == "account-flow-scan-test"
    assert calls == ["resolve", "prepare", "accounts", "election", "reasoning"]
    assert state.scan_state["status"] == "completed"


@pytest.mark.asyncio
async def test_account_verification_failure_blocks_election_and_scan(monkeypatch):
    state, calls = setup_scan(monkeypatch, account_error=True)
    await scans.start_scan(scans.ScanRequest(
        target="https://notes.example.test/app", mode="bug_bounty", account_flow=True,
    ))
    await state.active_scan_task
    assert calls == ["resolve", "prepare", "accounts"]
    assert state.scan_state["status"] == "error"
    assert state.scan_state["account_flow"]["status"] == "incomplete"
    assert state.scan_state["account_flow"]["reason"] == "h1_account_flow_login_not_verified"


@pytest.mark.asyncio
async def test_scan_stop_cancels_account_phase_before_election(monkeypatch):
    state, calls = setup_scan(monkeypatch)
    entered = asyncio.Event()

    async def accounts(_plan):
        calls.append("accounts")
        entered.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(flow, "execute_account_flow", accounts)
    await scans.start_scan(scans.ScanRequest(
        target="https://notes.example.test/app", mode="bug_bounty", account_flow=True,
    ))
    await asyncio.wait_for(entered.wait(), 3)
    response = await scans.cancel_scan()
    assert response.status_code == 202
    await state.active_scan_task
    assert calls == ["resolve", "prepare", "accounts"]
    assert state.scan_state["status"] == "cancelled"
    assert state.scan_state["account_flow"]["status"] == "cancelled"


@pytest.mark.asyncio
async def test_manual_target_deny_precedes_account_preparation(monkeypatch):
    _state, calls = setup_scan(monkeypatch)
    with pytest.raises(SentinelError, match="outside the declared scope"):
        await scans.start_scan(scans.ScanRequest(
            target="https://notes.example.test/app", mode="bug_bounty", account_flow=True,
            scope=["!https://notes.example.test"],
        ))
    assert calls == ["resolve"]


@pytest.mark.parametrize("conflict", [
    {"mode": "standard"}, {"personas": [{"name": "manual"}]},
    {"authorization_envelope_id": "a" * 32},
    {"signup_execution_envelope_id": "a" * 32},
    {"h1_scope_review_envelope_id": "a" * 32},
    {"bounty_json": {"handle": "notes", "in_scope": [], "out_of_scope": []}},
    {"behavioral_one_click": {"mode": "anonymous_passive", "envelope_id": "a" * 32}},
])
def test_account_flow_rejects_conflicting_authority(conflict):
    with pytest.raises(ValidationError, match="Foundry account flow requires"):
        scans.ScanRequest(**{
            "target": "https://notes.example.test/app", "mode": "bug_bounty",
            "account_flow": True, **conflict,
        })


def test_existing_request_does_not_enable_account_creation():
    assert scans.ScanRequest(target="https://notes.example.test").account_flow is False


@pytest.mark.asyncio
async def test_configured_research_consumes_acquired_pair_with_current_scan_authority(monkeypatch):
    state, calls = setup_scan(monkeypatch, research=True)
    await scans.start_scan(scans.ScanRequest(
        target="https://notes.example.test/app", mode="bug_bounty", account_flow=True,
    ))
    await state.active_scan_task
    assert calls == ["resolve", "prepare", "accounts", "research"]
    assert state.scan_state["status"] == "completed"


@pytest.mark.asyncio
async def test_failed_account_proof_never_enters_configured_research(monkeypatch):
    state, calls = setup_scan(monkeypatch, research=True, account_error=True)
    await scans.start_scan(scans.ScanRequest(
        target="https://notes.example.test/app", mode="bug_bounty", account_flow=True,
    ))
    await state.active_scan_task
    assert calls == ["resolve", "prepare", "accounts"]
    assert state.scan_state["status"] == "error"
