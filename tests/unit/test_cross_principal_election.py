"""Scan election, source draw, and the authority-free witness boundary."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from core.behavior.cross_principal_election import (
    ElectionDenied,
    authorized_witness_election,
    elect_from_records,
    observed_ownership_records,
    resolve_account_sources,
)
from core.behavior.normalize import stable_hash
from core.behavior.payout_goals import ProofTopology, SecurityProperty
from core.behavior.receipts import (
    BehavioralReceiptStore,
    ReceiptStoreError,
    redacted_outcome,
)
from core.foundry.authorization import create_envelope
from core.foundry.vault import PersonaVault
from core.server.routers.driver import PersonaCaptureArtifact
from core.server.routers.scans import ScanRequest


ORIGIN = "https://election.example.test"
FLAGS = (
    "finding_confirmed", "finding_authority", "promotion_authority",
    "owned_target_origin_bound", "live_observed",
    "real_concurrency_effect_observed",
)


@pytest.fixture
def sources(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "vault"))
    monkeypatch.setenv("SENTINELFORGE_BEHAVIOR_RECEIPTS", str(tmp_path / "receipts"))
    vault = PersonaVault()
    alice = vault.add_persona(label="Alice", email="alice@research.test")
    bob = vault.add_persona(label="Bob", email="bob@research.test")
    carol = vault.add_persona(label="Carol", email="carol@research.test")
    return vault, alice, bob, carol


def _envelope(*, provisioned=(), signup=(), recipe_id=None, **overrides):
    kwargs = dict(
        researcher_identity="researcher",
        target_handle="election-target",
        authorized_origins=[ORIGIN],
        authorization_basis="operator-owned test",
        allowed_workflows=["behavioral_object_authorization", "signup-service"],
        disclosure_attestation=True,
        max_accounts_per_service=2,
        provisioned_persona_ids_by_origin={ORIGIN: list(provisioned)},
        signup_persona_ids_by_origin={ORIGIN: list(signup)},
        signup_recipe_ids_by_origin=(
            {ORIGIN: recipe_id} if recipe_id is not None else {}
        ),
    )
    kwargs.update(overrides)
    return create_envelope(**kwargs)


def _record(persona_id, *, owner=True, origin=ORIGIN, resource_id=1, owner_value=7):
    return {
        "id": f"owned-basket-read-{resource_id}",
        "persona_id": persona_id,
        "method": "GET",
        "url": f"{origin}/rest/basket/{resource_id}",
        "response_status": 200,
        "response_body": json.dumps(
            {"data": {"id": resource_id, "UserId": owner_value} if owner else {"id": resource_id}}
        ),
    }


def _capture(persona_id, record):
    return PersonaCaptureArtifact(
        persona_id=persona_id,
        path="/unused/test-capture",
        records=(record,),
        captured_bytes=150,
        limit_reached=False,
        page_url=f"{ORIGIN}/rest/basket/1",
    )


def _session():
    return SimpleNamespace(knowledge={})


def test_signed_source_bindings_and_planner_elect_only_observed_owner(sources):
    vault, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))
    assert resolve_account_sources(
        envelope, target_origin=ORIGIN, vault=vault
    ).required_worlds == 2
    records = observed_ownership_records(
        [_record(alice.persona_id)], target_origin=ORIGIN,
        world_id=alice.persona_id,
    )
    plan = elect_from_records(
        records, target_origin=ORIGIN, envelope=envelope,
        owned_persona_ids=[alice.persona_id, bob.persona_id],
    )
    assert plan.status == "ready"
    assert plan.selected is not None
    assert plan.selected.goal.security_property is SecurityProperty.OBJECT_AUTHORIZATION
    assert plan.selected.world_requirement.topology is ProofTopology.PAIRED_OWNED_ACCOUNTS
    assert plan.selected.world_requirement.min_owned_worlds == 2
    assert not plan.executable
    assert observed_ownership_records(
        [_record(alice.persona_id, owner=False)],
        target_origin=ORIGIN, world_id=alice.persona_id,
    ) == ()
    assert observed_ownership_records(
        [_record(alice.persona_id, origin="https://outside.test")],
        target_origin=ORIGIN, world_id=alice.persona_id,
    ) == ()


@pytest.mark.parametrize("override, reason", [
    ({"authorized_origins": ["https://outside.test"]}, "object_authorization_not_authorized"),
    ({"allowed_workflows": ["signup-service"]}, "object_authorization_not_authorized"),
    ({"max_accounts_per_service": 1}, "account_budget_below_topology_minimum"),
])
def test_source_admission_declines_before_capture(sources, override, reason):
    vault, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id), **override)
    with pytest.raises(ElectionDenied, match=reason):
        resolve_account_sources(envelope, target_origin=ORIGIN, vault=vault)


def test_tampered_identity_binding_and_unsigned_signup_decline(sources):
    vault, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))
    envelope.provisioned_persona_ids_by_origin[ORIGIN][0] = "f" * 32
    with pytest.raises(ElectionDenied, match="object_authorization_not_authorized"):
        resolve_account_sources(envelope, target_origin=ORIGIN, vault=vault)
    envelope = _envelope(signup=(alice.persona_id, bob.persona_id))
    with pytest.raises(ElectionDenied, match="signup_not_explicitly_permitted"):
        resolve_account_sources(envelope, target_origin=ORIGIN, vault=vault)


def test_scan_request_keeps_election_separate_from_manual_personas():
    with pytest.raises(ValidationError):
        ScanRequest(
            target=ORIGIN, mode="standard",
            authorization_envelope_id="1" * 32,
        )
    with pytest.raises(ValidationError):
        ScanRequest(
            target=ORIGIN, mode="bug_bounty",
            authorization_envelope_id="1" * 32,
            personas=[{"name": "manual"}],
        )


def test_witness_request_rejects_active_profile():
    from core.server.routers.foundry import RunBehavioralAuthorizationFromURLRequest

    with pytest.raises(ValidationError, match="witness-only capture forbids active"):
        RunBehavioralAuthorizationFromURLRequest(
            target_url=f"{ORIGIN}/rest/basket/1",
            envelope_id="1" * 32,
            source_persona_id="2" * 32,
            peer_persona_id="3" * 32,
            witness_only=True,
            workflow_effect={"effect": "unpermitted"},
        )


@pytest.mark.asyncio
async def test_witness_route_rejects_off_origin_and_unbound_persona_before_capture(
    sources, monkeypatch
):
    from core.server.routers import driver, foundry

    _, alice, bob, carol = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))

    async def forbidden_capture(**kwargs):
        raise AssertionError("capture should not run")

    monkeypatch.setattr(driver, "capture_persona_pair", forbidden_capture)
    base = dict(
        envelope_id=envelope.envelope_id,
        source_persona_id=alice.persona_id,
        peer_persona_id=bob.persona_id,
        witness_only=True,
    )
    with pytest.raises(HTTPException) as outside:
        await foundry.run_behavioral_authorization_from_url_endpoint(
            foundry.RunBehavioralAuthorizationFromURLRequest(
                target_url="https://outside.test/rest/basket/1", **base
            ),
            _=True,
        )
    assert outside.value.status_code == 409
    with pytest.raises(HTTPException) as unbound:
        await foundry.run_behavioral_authorization_from_url_endpoint(
            foundry.RunBehavioralAuthorizationFromURLRequest(
                target_url=f"{ORIGIN}/rest/basket/1",
                **{**base, "peer_persona_id": carol.persona_id},
            ),
            _=True,
        )
    assert unbound.value.status_code == 409


@pytest.mark.asyncio
async def test_no_envelope_and_no_indication_are_election_noops(sources, monkeypatch):
    from core.server import cross_principal_scan as scan

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))
    calls = []

    async def capture(*, target_url, persona_id):
        calls.append(persona_id)
        return _capture(persona_id, _record(persona_id, owner=False))

    monkeypatch.setattr(scan, "capture_persona_once", capture)
    session = _session()
    assert await scan.run_cross_principal_election(
        ScanRequest(target=ORIGIN, mode="bug_bounty"), session=session
    ) is None
    assert calls == []
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=ORIGIN, mode="bug_bounty",
            authorization_envelope_id=envelope.envelope_id,
        ),
        session=session,
    )
    assert result["status"] == "declined"
    assert result["reason"] == "ownership_indication_unavailable"
    assert calls == [alice.persona_id]
    assert result["trace"] == [
        "account_sources_authorized", "source_world_ready", "source_capture_complete"
    ]
    assert "cross_principal_election" not in session.knowledge
    assert all(result[flag] is False for flag in FLAGS)


@pytest.mark.asyncio
async def test_provisioned_draw_feeds_existing_one_click_inputs(sources, monkeypatch):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry

    _, alice, bob, carol = sources
    envelope = _envelope(
        provisioned=(alice.persona_id, bob.persona_id, carol.persona_id),
    )
    captured = []
    routed = []

    async def capture(*, target_url, persona_id):
        captured.append(persona_id)
        return _capture(persona_id, _record(persona_id))

    async def witness(request, _):
        routed.append(request)
        return {
            "kind": "cross_principal_witness_only",
            "status": "constructed",
            "witness_run_id": stable_hash("behavioral_shadow_run", {"test": 1}),
            "proposal_count": 1,
            "proposal_refs": [stable_hash("authorization_proposal", {"test": 1})],
            "finding": None,
            **{flag: False for flag in FLAGS},
            "orchestration_receipt": {
                "receipt_id": "behavioral-" + "a" * 64,
                "state": "completed",
            },
        }

    monkeypatch.setattr(scan, "capture_persona_once", capture)
    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", witness)
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=f"{ORIGIN}/rest/basket/1", mode="bug_bounty",
            authorization_envelope_id=envelope.envelope_id,
        ),
        session=_session(),
    )
    assert result["status"] == "witness_constructed"
    assert result["account_source"] == "provisioned"
    assert result["trace"] == [
        "account_sources_authorized", "source_world_ready",
        "source_capture_complete", "ownership_indication_observed",
        "paired_worlds_ready", "planner_elected", "witness_constructed",
    ]
    assert captured == [alice.persona_id]
    assert len(routed) == 1
    assert routed[0].witness_only is True
    assert routed[0].source_persona_id == alice.persona_id
    assert routed[0].peer_persona_id == bob.persona_id
    assert carol.persona_id not in (routed[0].source_persona_id, routed[0].peer_persona_id)
    assert all(result[flag] is False for flag in FLAGS)


@pytest.mark.asyncio
async def test_paired_capture_without_proposal_does_not_elect(sources, monkeypatch):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))

    async def capture(*, target_url, persona_id):
        return _capture(persona_id, _record(persona_id))

    async def witness(request, _):
        return {
            "kind": "cross_principal_witness_only",
            "status": "captured_no_proposal",
            "witness_run_id": stable_hash("behavioral_shadow_run", {"empty": True}),
            "proposal_count": 0,
            "proposal_refs": [],
            "finding": None,
            **{flag: False for flag in FLAGS},
            "orchestration_receipt": {
                "receipt_id": "behavioral-" + "c" * 64,
                "state": "completed",
            },
        }

    monkeypatch.setattr(scan, "capture_persona_once", capture)
    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", witness)
    session = _session()
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=ORIGIN, mode="bug_bounty",
            authorization_envelope_id=envelope.envelope_id,
        ),
        session=session,
    )
    assert result["status"] == "declined"
    assert result["reason"] == "paired_capture_no_proposal"
    assert "cross_principal_election" not in session.knowledge
    assert all(result[flag] is False for flag in FLAGS)


@pytest.mark.asyncio
async def test_signup_bootstrap_then_second_only_after_indication(sources, monkeypatch):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry

    _, alice, bob, _ = sources
    envelope = _envelope(
        signup=(alice.persona_id, bob.persona_id), recipe_id="d" * 32,
    )
    actions = []
    indicated = False

    async def signup(persona, **kwargs):
        actions.append(("signup", persona.persona_id))

    async def capture(*, target_url, persona_id):
        actions.append(("capture", persona_id))
        return _capture(persona_id, _record(persona_id, owner=indicated))

    async def witness(request, _):
        actions.append(("witness", request.source_persona_id, request.peer_persona_id))
        return {
            "kind": "cross_principal_witness_only",
            "status": "constructed",
            "witness_run_id": stable_hash("behavioral_shadow_run", {"test": 2}),
            "proposal_count": 1,
            "proposal_refs": [stable_hash("authorization_proposal", {"test": 2})],
            "finding": None,
            **{flag: False for flag in FLAGS},
            "orchestration_receipt": {
                "receipt_id": "behavioral-" + "b" * 64,
                "state": "completed",
            },
        }

    monkeypatch.setattr(scan, "_ensure_signup_window", signup)
    monkeypatch.setattr(scan, "capture_persona_once", capture)
    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", witness)
    req = ScanRequest(
        target=f"{ORIGIN}/rest/basket/1", mode="bug_bounty",
        authorization_envelope_id=envelope.envelope_id,
    )
    declined = await scan.run_cross_principal_election(req, session=_session())
    assert declined["status"] == "declined"
    assert actions == [("signup", alice.persona_id), ("capture", alice.persona_id)]
    actions.clear()
    indicated = True
    selected = await scan.run_cross_principal_election(req, session=_session())
    assert selected["status"] == "witness_constructed"
    assert selected["account_source"] == "self_registration"
    assert selected["trace"].index("ownership_indication_observed") < selected["trace"].index("paired_worlds_ready")
    assert actions == [
        ("signup", alice.persona_id),
        ("capture", alice.persona_id),
        ("signup", bob.persona_id),
        ("witness", alice.persona_id, bob.persona_id),
    ]


@pytest.mark.asyncio
async def test_signup_uses_bound_recipe_and_service_account_budget(sources, monkeypatch):
    from core.server import cross_principal_scan as scan
    from core.foundry.signup import SignupJobState

    vault, alice, bob, _ = sources
    envelope = _envelope(
        signup=(alice.persona_id, bob.persona_id), recipe_id="d" * 32,
    )
    started = []

    class Orchestrator:
        async def start(self, recipe_id, persona_id, *, envelope_id):
            started.append((recipe_id, persona_id, envelope_id))
            return SimpleNamespace(job_id="job")

        async def wait_for_job(self, job_id):
            return SimpleNamespace(state=SignupJobState.COMPLETED)

    async def no_window_check(_ids):
        return None

    monkeypatch.setattr(scan, "get_orchestrator", lambda: Orchestrator())
    monkeypatch.setattr(scan, "validate_persona_windows", no_window_check)
    monkeypatch.setattr(
        scan, "load_recipe",
        lambda _id: SimpleNamespace(origin="https://outside.test", service_handle="signup-service"),
    )
    with pytest.raises(ElectionDenied, match="signup_recipe_origin_mismatch"):
        await scan._ensure_signup_window(
            alice, envelope=envelope, target_origin=ORIGIN,
            recipe_id="d" * 32, vault=vault,
        )
    assert started == []
    monkeypatch.setattr(
        scan, "load_recipe",
        lambda _id: SimpleNamespace(origin=ORIGIN, service_handle="signup-service"),
    )
    await scan._ensure_signup_window(
        alice, envelope=envelope, target_origin=ORIGIN,
        recipe_id="d" * 32, vault=vault,
    )
    assert started == [("d" * 32, alice.persona_id, envelope.envelope_id)]
    vault.record_account_creation(
        persona_id=alice.persona_id,
        service_handle="signup-service",
        recipe_id="d" * 32,
    )
    vault.record_account_creation(
        persona_id="e" * 32,
        service_handle="signup-service",
        recipe_id="e" * 32,
    )
    with pytest.raises(ElectionDenied, match="signup_account_budget_exhausted"):
        await scan._ensure_signup_window(
            bob, envelope=envelope, target_origin=ORIGIN,
            recipe_id="d" * 32, vault=vault,
        )
    assert len(started) == 1


@pytest.mark.asyncio
async def test_witness_route_receipt_is_authority_free_and_gate_requires_it(sources, monkeypatch):
    from core.server.routers import driver, foundry

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))
    source_record = _record(alice.persona_id)
    peer_record = _record(bob.persona_id, resource_id=2, owner_value=8)

    async def no_window_check(_ids):
        return None

    async def captures(**kwargs):
        return (
            _capture(alice.persona_id, source_record),
            _capture(bob.persona_id, peer_record),
            (),
        )

    monkeypatch.setattr(driver, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(driver, "validate_persona_windows", no_window_check)
    monkeypatch.setattr(driver, "capture_persona_pair", captures)
    result = await foundry.run_behavioral_authorization_from_url_endpoint(
        foundry.RunBehavioralAuthorizationFromURLRequest(
            target_url=f"{ORIGIN}/rest/basket/1",
            envelope_id=envelope.envelope_id,
            source_persona_id=alice.persona_id,
            peer_persona_id=bob.persona_id,
            witness_only=True,
        ),
        _=True,
    )
    assert result["kind"] == "cross_principal_witness_only"
    assert result["proposal_count"] > 0
    assert result["proposal_refs"]
    assert result["finding"] is None
    assert all(result[flag] is False for flag in FLAGS)
    tampered = dict(result)
    tampered.pop("orchestration_receipt")
    tampered["finding_authority"] = True
    with pytest.raises(ReceiptStoreError):
        redacted_outcome(tampered)
    receipt_id = result["orchestration_receipt"]["receipt_id"]
    receipt = BehavioralReceiptStore().load(receipt_id.removeprefix("behavioral-"))
    assert receipt is not None and receipt.state == "completed"
    assert receipt.outcome["finding"] is None
    assert all(receipt.outcome[flag] is False for flag in FLAGS)
    marker = {
        "cross_principal_election": {
            "envelope_id": envelope.envelope_id,
            "persona_ids": [alice.persona_id, bob.persona_id],
            "receipt_id": receipt_id,
            "witness_run_id": result["witness_run_id"],
        },
    }
    assert authorized_witness_election(marker, target_url=ORIGIN)
    assert not authorized_witness_election(marker, target_url="https://outside.test")
    marker["cross_principal_election"]["persona_ids"] = [bob.persona_id, alice.persona_id]
    assert not authorized_witness_election(marker, target_url=ORIGIN)


@pytest.mark.asyncio
async def test_elected_persona_tool_never_runs_finding_scanner(sources, monkeypatch):
    from core.behavior import cross_principal_election as election
    from core.server import state
    from core.toolkit.internal_tools.persona_diff import WraithPersonaDiffTool

    _, alice, bob, _ = sources
    session = SimpleNamespace(knowledge={"cross_principal_election": {"persona_ids": [alice.persona_id, bob.persona_id]}})

    async def get_session(_id):
        return session

    monkeypatch.setattr(state, "get_state", lambda: SimpleNamespace(get_session=get_session))
    monkeypatch.setattr(election, "authorized_witness_election", lambda *args, **kwargs: True)
    tool = WraithPersonaDiffTool()
    result = await tool.execute(
        ORIGIN,
        SimpleNamespace(session_id="scan", existing_findings=[]),
        asyncio.Queue(),
    )
    assert result == []


def test_strategos_gate_accepts_only_positive_witness_election(monkeypatch):
    from core.behavior import cross_principal_election as election
    from core.scheduler.modes import ScanMode
    from core.scheduler.strategos import ScanContext, Strategos, Verdict
    from core.scheduler.registry import ToolRegistry

    strategos = Strategos()
    strategos.context = ScanContext(target=ORIGIN)
    monkeypatch.setattr(
        ToolRegistry, "get_tools_for_intent",
        lambda intent, mode: ["wraith_persona_diff"],
    )
    monkeypatch.setattr(
        ToolRegistry, "get",
        lambda name, mode: {"name": name, "cost": 1},
    )
    monkeypatch.setattr(
        strategos._capability_gate, "evaluate_tool",
        lambda *args, **kwargs: SimpleNamespace(approved=True),
    )
    monkeypatch.setattr(
        strategos.tool_selection_policy, "evaluate",
        lambda *args: SimpleNamespace(allowed=True),
    )
    monkeypatch.setattr(
        strategos.arbitrator, "review",
        lambda *args: SimpleNamespace(verdict=Verdict.APPROVE),
    )
    monkeypatch.setattr(strategos, "_calculate_score", lambda *args: 1)
    def select():
        return strategos._select_tools(
            "verification", ["wraith_persona_diff"], ScanMode.BUG_BOUNTY
        )
    assert select() == []
    strategos.context.knowledge["cross_principal_election"] = {"receipt_id": "bad"}
    monkeypatch.setattr(election, "authorized_witness_election", lambda *args, **kwargs: False)
    assert select() == []
    monkeypatch.setattr(election, "authorized_witness_election", lambda *args, **kwargs: True)
    assert select() == ["wraith_persona_diff"]


@pytest.mark.asyncio
async def test_scan_runner_elects_before_reasoning(sources, monkeypatch):
    from unittest.mock import AsyncMock, MagicMock

    from core.errors import ErrorCode, SentinelError
    from core.server import cross_principal_scan
    from core.server.routers.scans import begin_scan_logic
    from core.server.state import ApplicationState
    from tests.unit.test_scan_behavioral_one_click import (
        _RunnerEventBus,
        _RunnerSession,
    )

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))
    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)
    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr(
        "core.server.routers.scans.Database.instance", lambda: database
    )
    monkeypatch.setattr("core.base.session.ScanSession", _RunnerSession)
    monkeypatch.setattr("core.toolkit.tools.get_installed_tools", lambda: {})
    monkeypatch.setattr(
        "core.cortex.events.get_event_bus", lambda: _RunnerEventBus()
    )
    sequence = []

    async def elect(req, *, session):
        sequence.append("election")
        session.knowledge["cross_principal_election"] = {"witness": "bounded"}
        return {"status": "witness_constructed", "reason": "paired_elected"}

    async def reasoning(**kwargs):
        sequence.append("reasoning")
        assert kwargs["knowledge"]["cross_principal_election"] == {"witness": "bounded"}
        assert state.scan_state["cross_principal_election"]["status"] == "witness_constructed"
        raise SentinelError(ErrorCode.SCAN_TARGET_INVALID, "stop after ordering check")

    monkeypatch.setattr(cross_principal_scan, "run_cross_principal_election", elect)
    monkeypatch.setattr(
        "core.cortex.reasoning.reasoning_engine.start_scan", reasoning
    )
    session_id = await begin_scan_logic(
        ScanRequest(
            target=ORIGIN, mode="bug_bounty", scope=["election.example.test"],
            scope_strict=True,
            authorization_envelope_id=envelope.envelope_id,
        )
    )
    await state.active_scan_task
    assert sequence == ["election", "reasoning"]
    assert state.scan_state["status"] == "error"
    assert (await state.get_session(session_id)).status == "error"
