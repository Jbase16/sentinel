"""Production owns recorded actions and fails before dispatch on binding drift."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from core.foundry.recorded_research import PHASE_ACTORS, recorded_research_digest
from core.foundry.vault import ResearchPersona
from core.server import h1_recorded_research as route
from core.server.routers import scans
from tests.unit.test_h1_initial_retirement_router import _selection
from tests.unit.test_scan_account_flow import setup_scan


def _case(monkeypatch, *, fail=None):
    origin = "https://notes.example.test"
    contract = {
        "phases": [{"phase": name, "actor": actor, "steps": [
            {"kind": "navigate", "url": origin + "/recorded/" + name,
             "metadata": {"query_bindings": {"peer_email": "peer:email"}}},
            {"kind": "wait_for", "selector": {"by": "css", "value": "button"}},
            {"kind": "fill", "selector": {"by": "css", "value": "input"},
             "value_binding": "peer:email"},
            {"kind": "click", "selector": {"by": "css", "value": "button"}},
        ]} for name, actor in PHASE_ACTORS],
        "retirement_selection": _selection(),
    }
    ids = ("a" * 32, "b" * 32)
    h = SimpleNamespace(events=[], live=False, obligation=False, drift=False, scope_changed=False,
                        pages={pid: origin + "/settings" for pid in ids},
                        sessions={pid: "native-" + pid for pid in ids})
    persons = {pid: ResearchPersona(persona_id=pid, label=role, email=role + "+tag@example.test", extra={"username": role})
               for pid, role in zip(ids, ("owner", "member"))}
    marker = recorded_research_digest(contract, program_handle="notes", origin=origin)
    parent = SimpleNamespace(permits_workflow=lambda _: True, authorization_basis="current-review " + marker,
                             researcher_identity="researcher")
    profile = SimpleNamespace(recorded_research=contract, program_handle="notes", origin=origin,
                              identity_url=origin + "/api/me", native_resource_manifest_digest=None,
                              max_accounts=2)
    h.plan = SimpleNamespace(profile=profile, persona_ids=ids, review_marker="current-review",
                             election_envelope_id="c" * 32)
    h.session = SimpleNamespace(id="00000000-0000-4000-8000-000000000001",
                               knowledge={"account_research_native_sessions": dict(h.sessions)})
    h.cancel = asyncio.Event()
    admission = SimpleNamespace(allows=lambda url: fail != "scope" and not h.scope_changed and url.startswith(origin + "/"))
    snapshot = SimpleNamespace(required_basis_marker="current-review", review_digest="d" * 64,
                               admit=lambda _: admission)
    monkeypatch.setattr(route, "_parent", lambda *_: parent)

    def parent_current(*_):
        if h.drift:
            raise ValueError("h1_account_flow_profile_changed")

    monkeypatch.setattr(route, "_retained_parent_current", parent_current)
    monkeypatch.setattr(route, "fetch_h1_active_snapshot", lambda *_a, **_k: snapshot)
    monkeypatch.setattr(route, "HackerOneClient", lambda: None)
    monkeypatch.setattr(route, "PersonaVault", lambda: SimpleNamespace(get_persona=persons.get))
    children = iter(("e" * 32, "f" * 32))
    monkeypatch.setattr(route, "_child", lambda *_a, **_k: SimpleNamespace(envelope_id=next(children)))

    async def binding(pid):
        return SimpleNamespace(session_id="swapped" if fail == "session" else h.sessions[pid], current_url=h.pages[pid])

    monkeypatch.setattr(route.driver, "persona_session_binding", binding)

    class Native:
        def __init__(self, pid):
            self.pid = pid

        @classmethod
        async def from_pending_window(cls, session_id, pid):
            assert session_id == h.sessions[pid]
            return cls(pid)

        def set_h1_research_username(self, username):
            assert username == "researcher"

        async def navigate(self, page):
            assert h.obligation and not h.live
            assert "%2Btag%40example.test" in page
            h.pages[self.pid] = page
            h.events.append(("navigate", self.pid))

        async def current_url(self):
            return h.pages[self.pid]

        async def wait_for(self, *_):
            h.events.append(("wait", self.pid))
            if fail == "recipe":
                h.drift = True
            if fail == "late_session":
                h.sessions[self.pid] = "replacement-native-session"
            if fail == "late_scope":
                h.scope_changed = True
            if fail == "review":
                snapshot.required_basis_marker = "changed-review"

        async def fill(self, selector, value):
            assert h.live and h.obligation
            assert value == persons[ids[1] if self.pid == ids[0] else ids[0]].email
            h.events.append(("fill", self.pid))

        async def click(self, selector):
            assert h.live and h.obligation
            h.events.append(("click", self.pid))
            if fail == "cancel":
                raise asyncio.CancelledError
            if fail == "click":
                raise RuntimeError("uncertain native action")

    monkeypatch.setattr(route, "GhostNativeDriver", Native)

    async def open_obligation(**_):
        h.obligation = True
        return "owned-obligation"

    monkeypatch.setattr(route.H1_OWNED_CLEANUP_OBLIGATIONS, "open_obligation", open_obligation)
    guided_ref = "h1_guided_artifact_session:" + "1" * 64
    retired_ref = "h1_initial_retirement_session:" + "2" * 64

    async def start(req, *_a, **_k):
        if fail == "existing_candidate":
            raise HTTPException(409, "h1_initial_scan_lineage_invalid")
        assert req.source_scan_id == h.session.id
        assert req.envelope_id != req.source_scan_envelope_id
        return {"session_ref": guided_ref}

    async def observe(req, *_a, **_k):
        assert "_recorded_action" not in req.model_dump()
        h.live = True
        try:
            await req._recorded_action()
        finally:
            h.live = False
        return {}

    capture = "native_ordered_capture:" + "3" * 64
    candidate = "artifact_lineage_candidate:" + "4" * 64
    monkeypatch.setattr(route.guided, "start_h1_derived_guided_capture", start)
    monkeypatch.setattr(route.guided, "observe_h1_derived_guided_phase", observe)
    monkeypatch.setattr(route.guided, "finish_h1_derived_guided_capture", AsyncMock(return_value={
        "capture_ref": capture, "candidate_id": candidate,
    }))
    monkeypatch.setattr(route.retirement, "start_h1_initial_retirement", AsyncMock(return_value={"session_ref": retired_ref}))
    monkeypatch.setattr(route.retirement, "observe_h1_initial_retirement", observe)
    monkeypatch.setattr(route.retirement, "finish_h1_initial_retirement", AsyncMock(return_value={
        "status": "verified", "cleanup_verified": True, "receipt_id": "behavioral-" + "5" * 64,
    }))
    return h


async def _run(h):
    return await route.run_recorded_research(plan=h.plan, session=h.session,
                                           scope_filter=lambda _: True, cancel_requested=h.cancel)


@pytest.mark.asyncio
async def test_production_runs_six_recorded_phases_inside_observation_and_retires(monkeypatch):
    h = _case(monkeypatch)
    result = await _run(h)
    assert result["status"] == "completed" and result["cleanup_verified"]
    assert result["completed_phase_count"] == 6
    assert result["original_scan_lead"]["scan_id"] == h.session.id
    assert [pid for action, pid in h.events if action == "click"] == [
        h.plan.persona_ids[0], h.plan.persona_ids[0], h.plan.persona_ids[1],
        h.plan.persona_ids[0], h.plan.persona_ids[0], h.plan.persona_ids[0],
    ]
    assert not h.live


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["scope", "session", "existing_candidate"])
async def test_preflight_failure_sends_no_recorded_action(monkeypatch, failure):
    h = _case(monkeypatch, fail=failure)
    with pytest.raises((route.RecordedResearchDenied, HTTPException)):
        await _run(h)
    assert h.events == [] and not h.obligation


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["recipe", "late_session", "late_scope", "review", "click", "cancel"])
async def test_late_failure_preserves_obligation_and_never_retries(monkeypatch, failure):
    h = _case(monkeypatch, fail=failure)
    with pytest.raises((ValueError, RuntimeError, asyncio.CancelledError)):
        await _run(h)
    assert h.obligation and not h.live
    assert len([event for event in h.events if event[0] == "click"]) == (1 if failure in {"click", "cancel"} else 0)
    route.retirement.finish_h1_initial_retirement.assert_not_awaited()


@pytest.mark.parametrize("kind", ["guided", "retirement"])
def test_public_observation_cannot_supply_recorded_callback(kind):
    model = (route.guided.ObserveH1GuidedCaptureRequest if kind == "guided"
             else route.retirement.ObserveH1InitialRetirementRequest)
    prefix = "h1_guided_artifact_session:" if kind == "guided" else "h1_initial_retirement_session:"
    with pytest.raises(ValidationError):
        model.model_validate({"session_ref": prefix + "1" * 64, "phase_index": 0,
                              "_recorded_action": "untrusted action"})


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [None, "error", "cancel"])
async def test_scan_runs_continuation_after_persistence_and_preserves_witness(monkeypatch, failure):
    from core.server import h1_account_flow

    state, calls = setup_scan(monkeypatch, research=True)
    prepare = h1_account_flow.prepare_account_flow

    async def configured(**kwargs):
        plan = await prepare(**kwargs)
        plan.profile.recorded_research = {"configured": True}
        return plan

    monkeypatch.setattr(h1_account_flow, "prepare_account_flow", configured)
    database = scans.Database.instance()

    async def continuation(*, session, **_):
        calls.append("recorded")
        assert state.scan_state["status"] not in {"completed", "error", "cancelled"}
        assert database.blackbox.enqueue.call_args.args[1]["status"] == "completed"
        if failure == "error":
            raise ValueError("h1_recorded_research_test_denied")
        if failure == "cancel":
            raise asyncio.CancelledError
        return {"status": "completed", "cleanup_verified": True}

    monkeypatch.setattr(route, "run_recorded_research", continuation)
    await scans.start_scan(scans.ScanRequest(target="https://notes.example.test/app", mode="bug_bounty", account_flow=True))
    await state.active_scan_task
    assert calls == ["resolve", "prepare", "accounts", "research", "recorded"]
    assert database.blackbox.enqueue.call_args.args[1]["status"] == "completed"
    assert state.scan_state["status"] == ({None: "completed", "error": "error", "cancel": "cancelled"}[failure])
