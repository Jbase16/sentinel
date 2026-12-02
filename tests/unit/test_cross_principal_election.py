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
async def test_zero_provisioned_signed_signup_declines_before_election_traffic(
    sources, monkeypatch
):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry

    vault, alice, bob, _ = sources
    envelope = _envelope(
        signup=(alice.persona_id, bob.persona_id), recipe_id="d" * 32,
    )
    with pytest.raises(ElectionDenied, match="insufficient_provisioned_accounts"):
        resolve_account_sources(envelope, target_origin=ORIGIN, vault=vault)

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("zero provisioned accounts must not start election traffic")

    monkeypatch.setattr(scan, "_ensure_signup_window", forbidden)
    monkeypatch.setattr(scan, "capture_persona_once", forbidden)
    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", forbidden)
    session = _session()
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=f"{ORIGIN}/rest/basket/1", mode="bug_bounty",
            authorization_envelope_id=envelope.envelope_id,
        ),
        session=session,
    )
    assert result["status"] == "declined"
    assert result["reason"] == "insufficient_provisioned_accounts"
    assert result["trace"] == []
    assert "receipt_id" not in result
    assert "cross_principal_election" not in session.knowledge
    assert all(result[flag] is False for flag in FLAGS)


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


@pytest.mark.parametrize("source_binding", ("signup_only", "signup_first"))
def test_old_signup_first_marker_cannot_authorize_witness(
    sources, monkeypatch, source_binding
):
    _, alice, bob, _ = sources
    envelope = _envelope(
        provisioned=(bob.persona_id,) if source_binding == "signup_first" else (),
        signup=(alice.persona_id,) if source_binding == "signup_first" else (
            alice.persona_id, bob.persona_id
        ),
        recipe_id="d" * 32,
    )

    def forbidden_receipt(*_args):
        raise AssertionError("signup-first marker must be refused before receipt load")

    monkeypatch.setattr(BehavioralReceiptStore, "load", forbidden_receipt)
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
