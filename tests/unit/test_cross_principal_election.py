"""Scan election, source draw, and the authority-free witness boundary."""

from __future__ import annotations

import asyncio
import json
import uuid
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from core.base.context import ScopeContext
from core.base.scope import AssetType, ScopeDecision, ScopeRegistry, ScopeRule
from core.bounty.h1_active_admission import H1ActiveAdmission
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
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.recipe_store import save_recipe
from core.foundry.vault import PersonaVault
from core.net.egress import scope_context_authorizer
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


def _envelope(*, provisioned=(), signup=(), recipe_id=None,
              origin=ORIGIN, **overrides):
    kwargs = dict(
        researcher_identity="researcher",
        target_handle="election-target",
        authorized_origins=[origin],
        authorization_basis="operator-owned test",
        allowed_workflows=["behavioral_object_authorization", "signup-service"],
        disclosure_attestation=True,
        max_accounts_per_service=2,
        provisioned_persona_ids_by_origin={origin: list(provisioned)},
        signup_persona_ids_by_origin={origin: list(signup)},
        signup_recipe_ids_by_origin=(
            {origin: recipe_id} if recipe_id is not None else {}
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


def _session(registry=None):
    if registry is None:
        registry = ScopeRegistry(bounty_mode=True)
        for origin in (ORIGIN, "https://app.sentinel-lab.test:8443"):
            registry.add_rule(ScopeRule(
                asset_type=AssetType.ORIGIN, target=origin,
                decision=ScopeDecision.ALLOW,
            ))
    return SimpleNamespace(
        id=str(uuid.uuid4()),
        knowledge={},
        scope_context=ScopeContext(registry=registry, mode="BOUNTY", strict_scope=True),
    )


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


@pytest.mark.asyncio
async def test_zero_provisioned_signed_signup_prepares_owner_before_capture(
    sources, monkeypatch
):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry

    vault, alice, bob, _ = sources
    envelope = _envelope(
        signup=(alice.persona_id, bob.persona_id), recipe_id="d" * 32,
    )
    selected = resolve_account_sources(envelope, target_origin=ORIGIN, vault=vault)
    assert not selected.provisioned
    assert [persona.persona_id for persona in selected.signup] == [
        alice.persona_id, bob.persona_id,
    ]
    actions = []
    indicated = False

    async def signup(persona, **_kwargs):
        actions.append(("signup", persona.persona_id))

    async def capture(*, target_url, persona_id):
        actions.append(("capture", persona_id))
        return _capture(persona_id, _record(persona_id, owner=indicated))

    async def witness(request, _):
        actions.append(("witness", request.source_persona_id, request.peer_persona_id))
        return {
            "kind": "cross_principal_witness_only", "status": "constructed",
            "witness_run_id": stable_hash("behavioral_shadow_run", {"signup": True}),
            "proposal_count": 1,
            "proposal_refs": [stable_hash("authorization_proposal", {"signup": True})],
            "finding": None,
            **{flag: False for flag in FLAGS},
            "orchestration_receipt": {
                "receipt_id": "behavioral-" + "a" * 64,
                "state": "completed",
            },
        }

    monkeypatch.setattr(scan, "_ensure_signup_window", signup)
    monkeypatch.setattr(scan, "capture_persona_once", capture)
    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", witness)
    request = ScanRequest(
        target=f"{ORIGIN}/rest/basket/1", mode="bug_bounty",
        authorization_envelope_id=envelope.envelope_id,
    )
    session = _session()
    declined = await scan.run_cross_principal_election(request, session=session)
    assert declined["reason"] == "ownership_indication_unavailable"
    assert actions == [("signup", alice.persona_id), ("capture", alice.persona_id)]
    assert "cross_principal_election" not in session.knowledge

    actions.clear()
    indicated = True
    result = await scan.run_cross_principal_election(request, session=_session())
    assert result["status"] == "witness_constructed"
    assert result["account_source"] == "signup"
    assert actions == [
        ("signup", alice.persona_id),
        ("capture", alice.persona_id),
        ("signup", bob.persona_id),
        ("witness", alice.persona_id, bob.persona_id),
    ]
    assert all(result[flag] is False for flag in FLAGS)


@pytest.mark.asyncio
async def test_legacy_h1_scope_cannot_start_unreviewed_signup(
    sources, monkeypatch,
):
    from core.server import cross_principal_scan as scan

    _, alice, bob, _ = sources
    envelope = _envelope(
        signup=(alice.persona_id, bob.persona_id), recipe_id="d" * 32,
    )

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("legacy H1 input must not reach account or target traffic")

    monkeypatch.setattr(scan, "_ensure_signup_window", forbidden)
    monkeypatch.setattr(scan, "capture_persona_once", forbidden)
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=ORIGIN + "/rest/basket/1", mode="bug_bounty",
            authorization_envelope_id=envelope.envelope_id,
            bounty_json={
                "handle": "pilot", "in_scope": [{
                    "asset_identifier": ORIGIN, "asset_type": "URL",
                    "eligible_for_bounty": True,
                }], "out_of_scope": [],
            },
        ),
        session=_session(),
    )
    assert result["status"] == "declined"
    assert result["reason"] == "h1_signup_scan_review_unavailable"
    assert result["trace"] == ["account_sources_authorized"]


def test_scan_request_keeps_election_separate_from_manual_personas():
    with pytest.raises(ValidationError, match="signup execution envelope requires"):
        ScanRequest(
            target=ORIGIN, mode="bug_bounty",
            signup_execution_envelope_id="1" * 32,
        )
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
@pytest.mark.parametrize("account_source", ("provisioned", "signup"))
@pytest.mark.parametrize(
    "scope_shape", ("exact_url", "excluded_peer_url", "excluded_path")
)
async def test_narrow_scan_scope_declines_before_signup_or_capture(
    sources, monkeypatch, account_source, scope_shape
):
    from core.server import cross_principal_scan as scan

    _, alice, bob, _ = sources
    source_url = f"{ORIGIN}/api/documents/doc-alice-0001"
    peer_url = f"{ORIGIN}/api/documents/doc-bob-0001"
    envelope = _envelope(
        provisioned=(alice.persona_id, bob.persona_id)
        if account_source == "provisioned" else (),
        signup=(alice.persona_id, bob.persona_id)
        if account_source == "signup" else (),
        recipe_id="d" * 32 if account_source == "signup" else None,
    )
    registry = ScopeRegistry(bounty_mode=True)
    if scope_shape == "exact_url":
        registry.add_rule(ScopeRule(
            asset_type=AssetType.URL, target=source_url,
            decision=ScopeDecision.ALLOW,
        ))
    else:
        registry.add_rule(ScopeRule(
            asset_type=AssetType.ORIGIN, target=ORIGIN,
            decision=ScopeDecision.ALLOW,
        ))
        registry.add_rule(ScopeRule(
            asset_type=(
                AssetType.URL if scope_shape == "excluded_peer_url" else AssetType.PATH
            ),
            target=peer_url if scope_shape == "excluded_peer_url" else "/admin",
            decision=ScopeDecision.DENY,
        ))
    assert registry.resolve(source_url).verdict == ScopeDecision.ALLOW
    assert not registry.permits_unrestricted_origin(ORIGIN)

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("narrow scope must not start signup or capture")

    monkeypatch.setattr(scan, "_ensure_signup_window", forbidden)
    monkeypatch.setattr(scan, "capture_persona_once", forbidden)
    session = _session(registry)
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=source_url, mode="bug_bounty",
            authorization_envelope_id=envelope.envelope_id,
        ),
        session=session,
    )
    assert result["status"] == "declined"
    assert result["reason"] == "scan_scope_not_origin_wide"
    assert result["trace"] == []
    assert "cross_principal_election" not in session.knowledge
    assert all(result[flag] is False for flag in FLAGS)


@pytest.mark.asyncio
async def test_scan_election_declines_without_scope_context(sources, monkeypatch):
    from core.server import cross_principal_scan as scan

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("missing scope must not start capture")

    monkeypatch.setattr(scan, "capture_persona_once", forbidden)
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=f"{ORIGIN}/rest/basket/1", mode="bug_bounty",
            authorization_envelope_id=envelope.envelope_id,
        ),
        session=SimpleNamespace(knowledge={}),
    )
    assert result["status"] == "declined"
    assert result["reason"] == "scan_scope_unavailable"
    assert all(result[flag] is False for flag in FLAGS)


@pytest.mark.asyncio
async def test_scan_election_declines_without_scan_identity(sources, monkeypatch):
    from core.server import cross_principal_scan as scan

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("missing scan identity must not start capture")

    monkeypatch.setattr(scan, "capture_persona_once", forbidden)
    session = _session()
    del session.id
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=f"{ORIGIN}/rest/basket/1", mode="bug_bounty",
            authorization_envelope_id=envelope.envelope_id,
        ),
        session=session,
    )
    assert result["status"] == "declined"
    assert result["reason"] == "scan_identity_unavailable"
    assert all(result[flag] is False for flag in FLAGS)


@pytest.mark.asyncio
async def test_provisioned_draw_feeds_existing_one_click_inputs(sources, monkeypatch):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry

    _, alice, bob, carol = sources
    val_origin = "https://app.sentinel-lab.test:8443"
    envelope = _envelope(
        provisioned=(alice.persona_id, bob.persona_id, carol.persona_id),
        origin=val_origin,
    )
    captured = []
    routed = []

    async def capture(*, target_url, persona_id, lab_correlation_id):
        captured.append((persona_id, lab_correlation_id))
        return _capture(persona_id, _record(persona_id, origin=val_origin))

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
                "reused": False,
            },
        }

    monkeypatch.setattr(scan, "capture_persona_once", capture)
    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", witness)
    session = _session()
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=f"{val_origin}/rest/basket/1", mode="bug_bounty",
            authorization_envelope_id=envelope.envelope_id,
        ),
        session=session,
    )
    assert result["status"] == "witness_constructed"
    assert result["account_source"] == "provisioned"
    assert result["trace"] == [
        "account_sources_authorized", "source_world_ready",
        "source_capture_complete", "ownership_indication_observed",
        "paired_worlds_ready", "planner_elected", "witness_constructed",
    ]
    assert len(captured) == 1
    assert captured[0][0] == alice.persona_id
    assert captured[0][1].startswith("lab:")
    assert len(captured[0][1]) == 36
    assert result["lab_correlation_id"] == captured[0][1]
    assert len(routed) == 1
    assert routed[0].witness_only is True
    assert routed[0]._use_retained_peer_url is True
    assert routed[0]._lab_correlation_id == captured[0][1]
    assert routed[0]._scan_attempt_id == uuid.UUID(session.id).hex
    assert routed[0]._scan_scope_filter(f"{val_origin}/rest/basket/1")
    assert not routed[0]._scan_scope_filter("https://outside.test/rest/basket/1")
    assert routed[0].source_persona_id == alice.persona_id
    assert routed[0].peer_persona_id == bob.persona_id
    assert carol.persona_id not in (routed[0].source_persona_id, routed[0].peer_persona_id)
    assert all(result[flag] is False for flag in FLAGS)


@pytest.mark.asyncio
async def test_reused_retained_witness_cannot_elect(sources, monkeypatch):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry

    _, alice, bob, _ = sources
    origin = "https://app.sentinel-lab.test:8443"
    envelope = _envelope(
        provisioned=(alice.persona_id, bob.persona_id), origin=origin
    )

    async def capture(*, target_url, persona_id, lab_correlation_id):
        return _capture(persona_id, _record(persona_id, origin=origin))

    async def witness(request, _):
        assert request._use_retained_peer_url is True
        return {
            "kind": "cross_principal_witness_only",
            "status": "constructed",
            "witness_run_id": stable_hash("behavioral_shadow_run", {"reused": True}),
            "proposal_count": 1,
            "proposal_refs": [stable_hash("authorization_proposal", {"reused": True})],
            "finding": None,
            **{flag: False for flag in FLAGS},
            "orchestration_receipt": {
                "receipt_id": "behavioral-" + "a" * 64,
                "state": "completed",
                "reused": True,
            },
        }

    monkeypatch.setattr(scan, "capture_persona_once", capture)
    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", witness)
    session = _session()
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=f"{origin}/rest/basket/1", mode="bug_bounty",
            authorization_envelope_id=envelope.envelope_id,
        ),
        session=session,
    )
    assert result["status"] == "blocked"
    assert result["reason"] == "witness_receipt_reused"
    assert "cross_principal_election" not in session.knowledge
    assert all(result[flag] is False for flag in FLAGS)


@pytest.mark.asyncio
async def test_reused_val_witness_cannot_elect_with_signup_peer(
    sources, monkeypatch
):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry
    from core.server.routers.driver import PersonaSessionBinding

    _, alice, bob, _ = sources
    origin = "https://app.sentinel-lab.test:8443"
    envelope = _envelope(
        provisioned=(alice.persona_id,),
        signup=(bob.persona_id,),
        recipe_id="d" * 32,
        origin=origin,
    )

    async def signup_window(*_args, **_kwargs):
        return None

    async def provisioned_binding(persona_id):
        assert persona_id == alice.persona_id
        return PersonaSessionBinding(persona_id, "provisioned-session", origin)

    async def capture(*, target_url, persona_id, lab_correlation_id):
        assert lab_correlation_id.startswith("lab:")
        return _capture(persona_id, _record(persona_id, origin=origin))

    async def witness(request, _):
        assert request._use_retained_peer_url is False
        assert request._lab_correlation_id.startswith("lab:")
        return {
            "kind": "cross_principal_witness_only",
            "status": "constructed",
            "witness_run_id": stable_hash("behavioral_shadow_run", {"reused": True}),
            "proposal_count": 1,
            "proposal_refs": [stable_hash("authorization_proposal", {"reused": True})],
            "finding": None,
            **{flag: False for flag in FLAGS},
            "orchestration_receipt": {
                "receipt_id": "behavioral-" + "a" * 64,
                "state": "completed",
                "reused": True,
            },
        }

    monkeypatch.setattr(scan, "_ensure_signup_window", signup_window)
    monkeypatch.setattr(scan, "persona_session_binding", provisioned_binding)
    monkeypatch.setattr(scan, "capture_persona_once", capture)
    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", witness)
    session = _session()
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=f"{origin}/rest/basket/1", mode="bug_bounty",
            authorization_envelope_id=envelope.envelope_id,
        ),
        session=session,
    )
    assert result["status"] == "blocked"
    assert result["reason"] == "witness_receipt_reused"
    assert "cross_principal_election" not in session.knowledge
    assert all(result[flag] is False for flag in FLAGS)


@pytest.mark.asyncio
async def test_retained_provisioned_document_pair_constructs_passive_witness(
    sources, monkeypatch
):
    from core.server.routers import driver, foundry

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))
    source_url = f"{ORIGIN}/api/documents/doc-alice-0001"
    peer_url = f"{ORIGIN}/api/documents/doc-bob-0001"
    routed = []

    async def peer_window(_persona_id):
        return peer_url

    async def pair(**kwargs):
        routed.append(kwargs)
        return (
            _capture(alice.persona_id, {
                "persona_id": alice.persona_id, "method": "GET",
                "url": source_url, "response_status": 200,
                "response_body": json.dumps({"owner": {"id": "usr-alice-0001"}}),
            }),
            _capture(bob.persona_id, {
                "persona_id": bob.persona_id, "method": "GET",
                "url": peer_url, "response_status": 200,
                "response_body": json.dumps({"owner": {"id": "usr-bob-0001"}}),
            }),
            (),
        )

    monkeypatch.setattr(driver, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(driver, "validate_persona_windows", lambda _ids: asyncio.sleep(0))
    monkeypatch.setattr(driver, "retained_persona_url", peer_window)
    monkeypatch.setattr(driver, "capture_persona_pair", pair)
    request = foundry.RunBehavioralAuthorizationFromURLRequest(
        target_url=source_url, envelope_id=envelope.envelope_id,
        source_persona_id=alice.persona_id, peer_persona_id=bob.persona_id,
        witness_only=True,
    )
    request._use_retained_peer_url = True
    request._lab_correlation_id = "lab:" + "a" * 32
    result = await foundry.run_behavioral_authorization_from_url_endpoint(
        request, _=True
    )
    assert result["status"] == "constructed"
    assert result["proposal_count"] > 0
    assert routed[0]["retained_peer_url"] == peer_url
    assert result["finding"] is None
    assert all(result[flag] is False for flag in FLAGS)


@pytest.mark.asyncio
async def test_non_lab_scan_attempt_refreshes_witness_without_replaying_peer(
    sources, monkeypatch
):
    from core.server.routers import driver, foundry

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))
    capture_count = 0

    async def pair(**_kwargs):
        nonlocal capture_count
        capture_count += 1
        peer = _record(bob.persona_id, resource_id=2, owner_value=8)
        peer_capture = _capture(bob.persona_id, peer)
        if capture_count == 2:
            peer_capture = PersonaCaptureArtifact(
                persona_id=bob.persona_id,
                path="/unused/test-capture",
                records=(),
                captured_bytes=0,
                limit_reached=False,
                page_url=f"{ORIGIN}/rest/basket/1",
            )
        return (
            _capture(alice.persona_id, _record(alice.persona_id)),
            peer_capture,
            (),
        )

    def request(scan_attempt_id):
        value = foundry.RunBehavioralAuthorizationFromURLRequest(
            target_url=f"{ORIGIN}/rest/basket/1",
            envelope_id=envelope.envelope_id,
            source_persona_id=alice.persona_id,
            peer_persona_id=bob.persona_id,
            witness_only=True,
        )
        value._scan_attempt_id = scan_attempt_id
        return value

    monkeypatch.setattr(driver, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(driver, "validate_persona_windows", lambda _ids: asyncio.sleep(0))
    monkeypatch.setattr(driver, "capture_persona_pair", pair)
    first = await foundry.run_behavioral_authorization_from_url_endpoint(
        request("a" * 32), _=True
    )
    retry = await foundry.run_behavioral_authorization_from_url_endpoint(
        request("a" * 32), _=True
    )
    second = await foundry.run_behavioral_authorization_from_url_endpoint(
        request("b" * 32), _=True
    )

    assert first["status"] == retry["status"] == "constructed"
    assert second["status"] == "captured_no_proposal"
    assert first["orchestration_receipt"]["reused"] is False
    assert retry["orchestration_receipt"]["reused"] is True
    assert second["orchestration_receipt"]["reused"] is False
    assert first["orchestration_receipt"]["receipt_id"] == retry["orchestration_receipt"]["receipt_id"]
    assert first["orchestration_receipt"]["receipt_id"] != second["orchestration_receipt"]["receipt_id"]
    assert capture_count == 2
    assert all(result[flag] is False for result in (first, retry, second) for flag in FLAGS)


@pytest.mark.asyncio
async def test_invalid_scan_attempt_id_refuses_witness_before_capture(
    sources, monkeypatch
):
    from core.server.routers import driver, foundry

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))

    async def forbidden_capture(**_kwargs):
        raise AssertionError("invalid scan identity must not start capture")

    monkeypatch.setattr(driver, "capture_persona_pair", forbidden_capture)
    request = foundry.RunBehavioralAuthorizationFromURLRequest(
        target_url=f"{ORIGIN}/rest/basket/1",
        envelope_id=envelope.envelope_id,
        source_persona_id=alice.persona_id,
        peer_persona_id=bob.persona_id,
        witness_only=True,
    )
    request._scan_attempt_id = "invalid"
    with pytest.raises(HTTPException, match="invalid scan attempt identifier") as denied:
        await foundry.run_behavioral_authorization_from_url_endpoint(
            request, _=True
        )
    assert denied.value.status_code == 409


@pytest.mark.asyncio
async def test_retained_witness_receipt_is_fresh_for_each_scan(sources, monkeypatch):
    from core.server.routers import driver, foundry

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))
    source_url = f"{ORIGIN}/api/documents/doc-alice-0001"
    peer_url = f"{ORIGIN}/api/documents/doc-bob-0001"
    captures = []

    async def peer_window(_persona_id):
        return peer_url

    async def pair(**kwargs):
        captures.append(kwargs)
        return (
            _capture(alice.persona_id, {
                "persona_id": alice.persona_id, "method": "GET",
                "url": source_url, "response_status": 200,
                "response_body": json.dumps({"owner": {"id": "usr-alice-0001"}}),
            }),
            _capture(bob.persona_id, {
                "persona_id": bob.persona_id, "method": "GET",
                "url": peer_url, "response_status": 200,
                "response_body": json.dumps({"owner": {"id": "usr-bob-0001"}}),
            }),
            (),
        )

    def request(correlation_id):
        value = foundry.RunBehavioralAuthorizationFromURLRequest(
            target_url=source_url, envelope_id=envelope.envelope_id,
            source_persona_id=alice.persona_id, peer_persona_id=bob.persona_id,
            witness_only=True,
        )
        value._use_retained_peer_url = True
        value._lab_correlation_id = correlation_id
        return value

    monkeypatch.setattr(driver, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(driver, "validate_persona_windows", lambda _ids: asyncio.sleep(0))
    monkeypatch.setattr(driver, "retained_persona_url", peer_window)
    monkeypatch.setattr(driver, "capture_persona_pair", pair)
    first = await foundry.run_behavioral_authorization_from_url_endpoint(
        request("lab:" + "a" * 32), _=True
    )
    retry = await foundry.run_behavioral_authorization_from_url_endpoint(
        request("lab:" + "a" * 32), _=True
    )
    second = await foundry.run_behavioral_authorization_from_url_endpoint(
        request("lab:" + "b" * 32), _=True
    )

    assert first["status"] == retry["status"] == second["status"] == "constructed"
    assert first["orchestration_receipt"]["reused"] is False
    assert retry["orchestration_receipt"]["reused"] is True
    assert second["orchestration_receipt"]["reused"] is False
    assert first["orchestration_receipt"]["receipt_id"] == retry["orchestration_receipt"]["receipt_id"]
    assert first["orchestration_receipt"]["receipt_id"] != second["orchestration_receipt"]["receipt_id"]
    assert [item["lab_correlation_id"] for item in captures] == [
        "lab:" + "a" * 32, "lab:" + "b" * 32,
    ]
    assert all(result["finding"] is None for result in (first, retry, second))
    assert all(result[flag] is False for result in (first, retry, second) for flag in FLAGS)


@pytest.mark.asyncio
async def test_new_retained_scan_cannot_replay_witness_after_peer_loses_login(
    sources, monkeypatch
):
    from core.server.routers import driver, foundry

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))
    source_url = f"{ORIGIN}/api/documents/doc-alice-0001"
    peer_url = f"{ORIGIN}/api/documents/doc-bob-0001"
    peer_status = [200]
    captures = []

    async def peer_window(_persona_id):
        return peer_url

    async def pair(**kwargs):
        captures.append(kwargs)
        return (
            _capture(alice.persona_id, {
                "persona_id": alice.persona_id, "method": "GET",
                "url": source_url, "response_status": 200,
                "response_body": json.dumps({"owner": {"id": "usr-alice-0001"}}),
            }),
            _capture(bob.persona_id, {
                "persona_id": bob.persona_id, "method": "GET",
                "url": peer_url, "response_status": peer_status[0],
                "response_body": json.dumps(
                    {"owner": {"id": "usr-bob-0001"}}
                    if peer_status[0] == 200 else {"detail": "login required"}
                ),
            }),
            (),
        )

    def request(correlation_id):
        value = foundry.RunBehavioralAuthorizationFromURLRequest(
            target_url=source_url, envelope_id=envelope.envelope_id,
            source_persona_id=alice.persona_id, peer_persona_id=bob.persona_id,
            witness_only=True,
        )
        value._use_retained_peer_url = True
        value._lab_correlation_id = correlation_id
        return value

    monkeypatch.setattr(driver, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(driver, "validate_persona_windows", lambda _ids: asyncio.sleep(0))
    monkeypatch.setattr(driver, "retained_persona_url", peer_window)
    monkeypatch.setattr(driver, "capture_persona_pair", pair)
    first = await foundry.run_behavioral_authorization_from_url_endpoint(
        request("lab:" + "a" * 32), _=True
    )
    peer_status[0] = 401
    second = await foundry.run_behavioral_authorization_from_url_endpoint(
        request("lab:" + "b" * 32), _=True
    )

    assert first["status"] == "constructed"
    assert second["status"] == "captured_no_proposal"
    assert second["proposal_count"] == 0
    assert second["orchestration_receipt"]["reused"] is False
    assert first["orchestration_receipt"]["receipt_id"] != second["orchestration_receipt"]["receipt_id"]
    assert [item["lab_correlation_id"] for item in captures] == [
        "lab:" + "a" * 32, "lab:" + "b" * 32,
    ]
    assert second["finding"] is None
    assert all(second[flag] is False for flag in FLAGS)


@pytest.mark.asyncio
@pytest.mark.parametrize("correlation_id", (None, "invalid"))
async def test_retained_witness_requires_scan_correlation_before_receipt(
    sources, tmp_path, correlation_id
):
    from core.server.routers import foundry

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))
    request = foundry.RunBehavioralAuthorizationFromURLRequest(
        target_url=f"{ORIGIN}/api/documents/doc-alice-0001",
        envelope_id=envelope.envelope_id,
        source_persona_id=alice.persona_id,
        peer_persona_id=bob.persona_id,
        witness_only=True,
    )
    request._use_retained_peer_url = True
    request._lab_correlation_id = correlation_id
    with pytest.raises(HTTPException, match="retained witness requires") as denied:
        await foundry.run_behavioral_authorization_from_url_endpoint(
            request, _=True
        )
    assert denied.value.status_code == 409
    assert not list((tmp_path / "receipts").rglob("*"))


@pytest.mark.asyncio
@pytest.mark.parametrize("peer_status, peer_body", (
    (401, {"detail": "login required"}),
    (200, {"owner": {"id": "usr-alice-0001"}}),
))
async def test_retained_peer_without_distinct_owner_cannot_construct_witness(
    sources, monkeypatch, peer_status, peer_body
):
    from core.server.routers import driver, foundry

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))
    source_url = f"{ORIGIN}/api/documents/doc-alice-0001"
    peer_url = f"{ORIGIN}/api/documents/doc-bob-0001"

    async def peer_window(_persona_id):
        return peer_url

    async def pair(**_kwargs):
        return (
            _capture(alice.persona_id, {
                "persona_id": alice.persona_id, "method": "GET",
                "url": source_url, "response_status": 200,
                "response_body": json.dumps({"owner": {"id": "usr-alice-0001"}}),
            }),
            _capture(bob.persona_id, {
                "persona_id": bob.persona_id, "method": "GET",
                "url": peer_url, "response_status": peer_status,
                "response_body": json.dumps(peer_body),
            }),
            (),
        )

    monkeypatch.setattr(driver, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(driver, "validate_persona_windows", lambda _ids: asyncio.sleep(0))
    monkeypatch.setattr(driver, "retained_persona_url", peer_window)
    monkeypatch.setattr(driver, "capture_persona_pair", pair)
    request = foundry.RunBehavioralAuthorizationFromURLRequest(
        target_url=source_url, envelope_id=envelope.envelope_id,
        source_persona_id=alice.persona_id, peer_persona_id=bob.persona_id,
        witness_only=True,
    )
    request._use_retained_peer_url = True
    request._lab_correlation_id = "lab:" + "a" * 32
    result = await foundry.run_behavioral_authorization_from_url_endpoint(
        request, _=True
    )
    assert result["status"] == "captured_no_proposal"
    assert result["proposal_count"] == 0
    assert all(result[flag] is False for flag in FLAGS)


@pytest.mark.asyncio
@pytest.mark.parametrize("peer_path", (
    "https://outside.test/api/documents/doc-bob-0001",
    f"{ORIGIN}/api/projects/doc-bob-0001",
    f"{ORIGIN}/api/documents/doc-alice-0001",
    f"{ORIGIN}/api/documents/doc-bob-0001?token=secret",
))
async def test_retained_peer_url_is_denied_before_receipt_or_capture(
    sources, monkeypatch, tmp_path, peer_path
):
    from core.server.routers import driver, foundry

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))

    async def peer_window(_persona_id):
        return peer_path

    async def forbidden_capture(**_kwargs):
        raise AssertionError("invalid peer URL must not start capture")

    monkeypatch.setattr(driver, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(driver, "validate_persona_windows", lambda _ids: asyncio.sleep(0))
    monkeypatch.setattr(driver, "retained_persona_url", peer_window)
    monkeypatch.setattr(driver, "capture_persona_pair", forbidden_capture)
    request = foundry.RunBehavioralAuthorizationFromURLRequest(
        target_url=f"{ORIGIN}/api/documents/doc-alice-0001",
        envelope_id=envelope.envelope_id,
        source_persona_id=alice.persona_id, peer_persona_id=bob.persona_id,
        witness_only=True,
    )
    request._use_retained_peer_url = True
    request._lab_correlation_id = "lab:" + "a" * 32
    with pytest.raises(HTTPException) as denied:
        await foundry.run_behavioral_authorization_from_url_endpoint(request, _=True)
    assert denied.value.status_code == 409
    assert not list((tmp_path / "receipts").rglob("*"))


@pytest.mark.asyncio
async def test_scan_scope_rejects_retained_peer_before_receipt_or_navigation(
    sources, monkeypatch, tmp_path
):
    from core.server.routers import driver, foundry

    _, alice, bob, _ = sources
    envelope = _envelope(provisioned=(alice.persona_id, bob.persona_id))
    source_url = f"{ORIGIN}/api/documents/doc-alice-0001"
    peer_url = f"{ORIGIN}/api/documents/doc-bob-0001"
    registry = ScopeRegistry(bounty_mode=True)
    registry.add_rule(ScopeRule(
        asset_type=AssetType.ORIGIN, target=ORIGIN,
        decision=ScopeDecision.ALLOW,
    ))
    registry.add_rule(ScopeRule(
        asset_type=AssetType.URL, target=peer_url,
        decision=ScopeDecision.DENY,
    ))

    async def peer_window(_persona_id):
        return peer_url

    async def forbidden_capture(**_kwargs):
        raise AssertionError("out-of-scope peer must not start capture")

    monkeypatch.setattr(driver, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(driver, "validate_persona_windows", lambda _ids: asyncio.sleep(0))
    monkeypatch.setattr(driver, "retained_persona_url", peer_window)
    monkeypatch.setattr(driver, "capture_persona_pair", forbidden_capture)
    request = foundry.RunBehavioralAuthorizationFromURLRequest(
        target_url=source_url, envelope_id=envelope.envelope_id,
        source_persona_id=alice.persona_id, peer_persona_id=bob.persona_id,
        witness_only=True,
    )
    request._use_retained_peer_url = True
    request._lab_correlation_id = "lab:" + "a" * 32
    request._scan_scope_filter = scope_context_authorizer(
        _session(registry).scope_context
    )
    with pytest.raises(HTTPException) as denied:
        await foundry.run_behavioral_authorization_from_url_endpoint(
            request, _=True
        )
    assert denied.value.status_code == 409
    assert not list((tmp_path / "receipts").rglob("*"))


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
async def test_signup_peer_only_after_provisioned_indication(sources, monkeypatch):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry
    from core.server.routers.driver import PersonaSessionBinding

    _, alice, bob, _ = sources
    envelope = _envelope(
        provisioned=(alice.persona_id,),
        signup=(bob.persona_id,), recipe_id="d" * 32,
        authorized_origins=[ORIGIN, "https://other.test"],
    )
    actions = []
    indicated = False

    async def signup(persona, **kwargs):
        actions.append(("signup", persona.persona_id))

    async def provisioned_binding(persona_id):
        assert persona_id == alice.persona_id
        return PersonaSessionBinding(persona_id, "provisioned-session", ORIGIN)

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
    monkeypatch.setattr(scan, "persona_session_binding", provisioned_binding)
    monkeypatch.setattr(scan, "capture_persona_once", capture)
    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", witness)
    req = ScanRequest(
        target=f"{ORIGIN}/rest/basket/1", mode="bug_bounty",
        authorization_envelope_id=envelope.envelope_id,
    )
    declined = await scan.run_cross_principal_election(req, session=_session())
    assert declined["status"] == "declined"
    assert actions == [("capture", alice.persona_id)]
    actions.clear()
    indicated = True
    selected = await scan.run_cross_principal_election(req, session=_session())
    assert selected["status"] == "witness_constructed"
    assert selected["account_source"] == "mixed"
    assert selected["trace"].index("ownership_indication_observed") < selected["trace"].index("paired_worlds_ready")
    assert actions == [
        ("capture", alice.persona_id),
        ("signup", bob.persona_id),
        ("witness", alice.persona_id, bob.persona_id),
    ]


@pytest.mark.asyncio
async def test_missing_provisioned_window_falls_back_to_two_signed_signups(
    sources, monkeypatch,
):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry
    from core.server.routers.driver import PersonaWindowUnavailable

    _, alice, bob, carol = sources
    envelope = _envelope(
        provisioned=(alice.persona_id,),
        signup=(bob.persona_id, carol.persona_id),
        recipe_id="d" * 32, max_accounts_per_service=3,
        authorization_basis="h1_active_review_sha256:" + "a" * 64,
    )
    admission = H1ActiveAdmission(
        handle="election-target", target_origin=ORIGIN,
        review_digest="a" * 64, scope_digest="b" * 64,
        program_digest="c" * 64, exclusions_digest="d" * 64,
        authorization_envelope_id=envelope.envelope_id,
        authorization_signature=envelope.attestation_signature,
        _authorization=envelope,
        _allows=lambda url: url == ORIGIN or url.startswith(ORIGIN + "/"),
    )
    registry = ScopeRegistry(bounty_mode=True)
    registry.add_rule(ScopeRule(
        asset_type=AssetType.ORIGIN, target=ORIGIN,
        decision=ScopeDecision.ALLOW,
    ))
    session = _session(registry)
    session.scope_context.h1_active_admission = admission
    actions = []

    async def unavailable(_persona_id):
        raise PersonaWindowUnavailable("window closed")

    async def signup(persona, **_kwargs):
        actions.append(("signup", persona.persona_id))
        return "signup-session"

    async def capture(**kwargs):
        actions.append(("capture", kwargs["persona_id"]))
        return PersonaCaptureArtifact(
            persona_id=kwargs["persona_id"], path="/unused/capture",
            records=(_record(kwargs["persona_id"]),),
            captured_bytes=120, limit_reached=False,
            page_url=f"{ORIGIN}/rest/basket/1",
            session_id="signup-session",
        )

    async def witness(request, _):
        actions.append(("witness", request.source_persona_id,
                        request.peer_persona_id))
        return {
            "kind": "cross_principal_witness_only", "status": "constructed",
            "witness_run_id": "witness-run", "proposal_count": 1,
            "proposal_refs": ["proposal-1"], "finding": None,
            **{flag: False for flag in FLAGS},
            "orchestration_receipt": {
                "receipt_id": "behavioral-" + "e" * 64,
                "state": "completed", "reused": False,
            },
        }

    monkeypatch.setattr(scan, "persona_session_binding", unavailable)
    monkeypatch.setattr(scan, "_ensure_signup_window", signup)
    monkeypatch.setattr(scan, "capture_persona_once", capture)
    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", witness)
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=f"{ORIGIN}/rest/basket/1", mode="bug_bounty",
            bounty_handle="election-target",
            authorization_envelope_id=envelope.envelope_id,
        ),
        session=session,
    )
    assert result["status"] == "witness_constructed", result.get("reason")
    assert result["account_source"] == "signup"
    assert actions == [
        ("signup", bob.persona_id),
        ("capture", bob.persona_id),
        ("signup", carol.persona_id),
        ("witness", bob.persona_id, carol.persona_id),
    ]


@pytest.mark.asyncio
async def test_missing_provisioned_window_cannot_consume_lone_signup(
    sources, monkeypatch,
):
    from core.server import cross_principal_scan as scan
    from core.server.routers.driver import PersonaWindowUnavailable

    _, alice, bob, _ = sources
    envelope = _envelope(
        provisioned=(alice.persona_id,), signup=(bob.persona_id,),
        recipe_id="d" * 32,
    )
    session = _session()
    calls = []

    async def unavailable(_persona_id):
        raise PersonaWindowUnavailable("window closed")

    async def no_target(*_args, **_kwargs):
        calls.append("target")
        raise AssertionError("unusable pair sent target traffic")

    monkeypatch.setattr(scan, "persona_session_binding", unavailable)
    monkeypatch.setattr(scan, "_ensure_signup_window", no_target)
    monkeypatch.setattr(scan, "capture_persona_once", no_target)
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=f"{ORIGIN}/rest/basket/1", mode="bug_bounty",
            authorization_envelope_id=envelope.envelope_id,
        ),
        session=session,
    )
    assert result["status"] == "declined"
    assert result["reason"] == "insufficient_available_owned_worlds"
    assert calls == []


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
        async def start(
            self, recipe_id, persona_id, *, envelope_id, native_egress_origin,
        ):
            started.append((recipe_id, persona_id, envelope_id, native_egress_origin))
            return SimpleNamespace(job_id="job")

        async def wait_for_job(self, job_id):
            return SimpleNamespace(state=SignupJobState.COMPLETED)

    async def no_window_check(_ids):
        return None

    monkeypatch.setattr(scan, "get_orchestrator", lambda: Orchestrator())
    monkeypatch.setattr(scan, "validate_persona_windows", no_window_check)
    monkeypatch.setattr(scan, "requires_h1_signup_review", lambda *_args: False)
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
    assert started == [(
        "d" * 32, alice.persona_id, envelope.envelope_id, ORIGIN,
    )]
    alice_success = vault.record_account_creation(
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
    vault.correct_account_creation(
        record_id=alice_success.record_id,
        persona_id=alice.persona_id,
        service_handle="signup-service",
        evidence_ref="sha256:" + "a" * 64,
    )
    await scan._ensure_signup_window(
        alice, envelope=envelope, target_origin=ORIGIN,
        recipe_id="d" * 32, vault=vault,
    )
    assert len(started) == 2
    await scan._ensure_signup_window(
        bob, envelope=envelope, target_origin=ORIGIN,
        recipe_id="d" * 32, vault=vault,
    )
    assert len(started) == 3


@pytest.mark.asyncio
async def test_h1_signup_first_uses_separate_reviewed_execution_envelope(
    sources, monkeypatch, tmp_path,
):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry
    from core.foundry.signup import SignupJobState

    vault, alice, bob, _ = sources
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    recipe = SignupRecipe(
        service_handle="signup-service", name="reviewed H1 signup",
        origin=ORIGIN, recipe_id="d" * 32,
        steps=[RecipeStep(kind=StepKind.NAVIGATE, url=ORIGIN + "/signup")],
    )
    save_recipe(recipe)
    marker = "h1_active_review_sha256:" + "a" * 64
    election = _envelope(
        signup=(alice.persona_id, bob.persona_id), recipe_id=recipe.recipe_id,
        target_handle="pilot", authorization_basis=marker,
    )
    admission = H1ActiveAdmission(
        handle="pilot", target_origin=ORIGIN, review_digest="a" * 64,
        scope_digest="b" * 64, program_digest="c" * 64,
        exclusions_digest="d" * 64,
        authorization_envelope_id=election.envelope_id,
        authorization_signature=election.attestation_signature,
        _authorization=election, _allows=lambda url: url == ORIGIN,
    )
    calls = []

    async def start(req, _):
        calls.append((req.recipe_id, req.persona_id, req.envelope_id))
        return {"job_id": "new-h1-job"}

    class Orchestrator:
        def list_jobs(self):
            return []

        async def wait_for_job(self, job_id):
            assert job_id == "new-h1-job"
            return SimpleNamespace(state=SignupJobState.UNVERIFIED, job_id=job_id)

    monkeypatch.setattr(foundry, "start_signup_endpoint", start)
    monkeypatch.setattr(scan, "get_orchestrator", lambda: Orchestrator())
    with pytest.raises(ElectionDenied, match="h1_signup_execution_authorization_unavailable"):
        await scan._ensure_signup_window(
            alice, envelope=election, target_origin=ORIGIN,
            recipe_id=recipe.recipe_id, vault=vault, h1_admission=admission,
        )
    assert calls == []

    wrong = _envelope(
        signup=(alice.persona_id, bob.persona_id), recipe_id=recipe.recipe_id,
        target_handle="other", authorization_basis=marker,
        allowed_workflows=[recipe.service_handle],
    )
    with pytest.raises(ElectionDenied, match="signup_execution_authorization_mismatch"):
        await scan._ensure_signup_window(
            alice, envelope=election, target_origin=ORIGIN,
            recipe_id=recipe.recipe_id, vault=vault, h1_admission=admission,
            signup_execution_envelope_id=wrong.envelope_id,
        )
    assert calls == []

    execution = _envelope(
        signup=(alice.persona_id, bob.persona_id), recipe_id=recipe.recipe_id,
        target_handle="pilot", authorization_basis=marker,
        allowed_workflows=[recipe.service_handle],
    )
    with pytest.raises(ElectionDenied, match="signup_account_verification_pending") as pending:
        await scan._ensure_signup_window(
            alice, envelope=election, target_origin=ORIGIN,
            recipe_id=recipe.recipe_id, vault=vault, h1_admission=admission,
            signup_execution_envelope_id=execution.envelope_id,
        )
    assert pending.value.job_id == "new-h1-job"
    assert calls == [(recipe.recipe_id, alice.persona_id, execution.envelope_id)]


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
async def test_signup_first_witness_requires_account_success_before_receipt(
    sources, monkeypatch, tmp_path,
):
    from core.server.routers import driver, foundry

    vault, alice, bob, _ = sources
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    recipe = SignupRecipe(
        service_handle="signup-service", name="owned signup",
        origin=ORIGIN, recipe_id="d" * 32,
        steps=[RecipeStep(kind=StepKind.NAVIGATE, url=ORIGIN + "/signup")],
    )
    save_recipe(recipe)
    vault.record_account_creation(
        persona_id=alice.persona_id,
        service_handle=recipe.service_handle,
        recipe_id=recipe.recipe_id,
    )

    async def no_window_check(_ids):
        return None

    async def captures(**_kwargs):
        return (
            _capture(alice.persona_id, _record(alice.persona_id)),
            _capture(bob.persona_id, _record(bob.persona_id, resource_id=2, owner_value=8)),
            (),
        )

    monkeypatch.setattr(driver, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(driver, "validate_persona_windows", no_window_check)
    monkeypatch.setattr(driver, "capture_persona_pair", captures)

    async def witness(envelope):
        result = await foundry.run_behavioral_authorization_from_url_endpoint(
            foundry.RunBehavioralAuthorizationFromURLRequest(
                target_url=ORIGIN + "/rest/basket/1",
                envelope_id=envelope.envelope_id,
                source_persona_id=alice.persona_id,
                peer_persona_id=bob.persona_id,
                witness_only=True,
            ),
            _=True,
        )
        return {"cross_principal_election": {
            "envelope_id": envelope.envelope_id,
            "persona_ids": [alice.persona_id, bob.persona_id],
            "receipt_id": result["orchestration_receipt"]["receipt_id"],
            "witness_run_id": result["witness_run_id"],
        }}

    first = _envelope(
        signup=(alice.persona_id, bob.persona_id), recipe_id=recipe.recipe_id,
    )
    old_marker = await witness(first)
    assert not authorized_witness_election(old_marker, target_url=ORIGIN)

    vault.record_account_creation(
        persona_id=bob.persona_id,
        service_handle=recipe.service_handle,
        recipe_id=recipe.recipe_id,
    )
    assert not authorized_witness_election(old_marker, target_url=ORIGIN)

    fresh = _envelope(
        signup=(alice.persona_id, bob.persona_id), recipe_id=recipe.recipe_id,
    )
    current_marker = await witness(fresh)
    assert authorized_witness_election(current_marker, target_url=ORIGIN)


@pytest.mark.parametrize("source_binding", ("signup_only", "signup_first"))
def test_signup_first_marker_without_receipt_cannot_authorize_witness(
    sources, source_binding
):
    _, alice, bob, _ = sources
    envelope = _envelope(
        provisioned=(bob.persona_id,) if source_binding == "signup_first" else (),
        signup=(alice.persona_id,) if source_binding == "signup_first" else (
            alice.persona_id, bob.persona_id
        ),
        recipe_id="d" * 32,
    )

    marker = {
        "cross_principal_election": {
            "envelope_id": envelope.envelope_id,
            "persona_ids": [alice.persona_id, bob.persona_id],
            "receipt_id": "behavioral-" + "a" * 64,
        },
    }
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
