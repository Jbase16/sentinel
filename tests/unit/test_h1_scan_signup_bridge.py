"""H1 scan election handoff from reviewed signup to native witness capture."""

from __future__ import annotations

import json
import hashlib
import time
import uuid
from types import SimpleNamespace

import pytest

from core.base.context import ScopeContext
from core.base.scope import AssetType, ScopeDecision, ScopeRegistry, ScopeRule
from core.bounty.h1_active_admission import H1ActiveAdmission
from core.behavior.cross_principal_election import (
    ElectionDenied, SignupAttemptRecoveryRequired, SignupVerificationPending,
    authorized_witness_election,
)
from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    BehavioralReceiptStore, redacted_outcome, redacted_receipt_context,
)
from core.foundry.authorization import create_envelope
from core.foundry.h1_staged_signup import h1_signup_recipe_review_token
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.recipe_store import save_recipe
from core.foundry.signup import SignupJob, SignupJobState
from core.foundry.vault import PersonaVault
from core.server.routers.driver import PersonaCaptureArtifact, PersonaSessionBinding
from core.server.routers.scans import ScanRequest


ORIGIN = "https://election.example.test"
TARGET = ORIGIN + "/rest/basket/1"
SERVICE = "signup-service"
RECIPE_ID = "d" * 32
REVIEW_MARKER = "h1_active_review_sha256:" + "a" * 64
NO_AUTHORITY = {
    "finding_confirmed": False,
    "finding_authority": False,
    "promotion_authority": False,
    "owned_target_origin_bound": False,
    "live_observed": False,
    "real_concurrency_effect_observed": False,
}


@pytest.fixture
def reviewed_signup(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "vault"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    vault = PersonaVault()
    alice = vault.add_persona(label="Alice", email="researcher+alice@wearehackerone.com")
    bob = vault.add_persona(label="Bob", email="researcher+bob@wearehackerone.com")
    recipe = SignupRecipe(
        service_handle=SERVICE, name="reviewed signup", origin=ORIGIN,
        recipe_id=RECIPE_ID,
        steps=[
            RecipeStep(kind=StepKind.NAVIGATE, url=ORIGIN + "/signup"),
            RecipeStep(
                kind=StepKind.CLICK,
                selector={"by": "css", "value": "button[type=submit]"},
                metadata={"account_creation_submit": True},
            ),
        ],
        provenance={
            "h1_review_marker": REVIEW_MARKER,
            "h1_researcher_username": "researcher",
            "reviewed_url": ORIGIN + "/signup",
        },
    )
    save_recipe(recipe)
    election = create_envelope(
        researcher_identity="researcher", target_handle="pilot",
        authorized_origins=[ORIGIN], authorization_basis=REVIEW_MARKER,
        allowed_workflows=["behavioral_object_authorization", SERVICE],
        disclosure_attestation=True, max_accounts_per_service=2,
        signup_persona_ids_by_origin={ORIGIN: [alice.persona_id, bob.persona_id]},
        signup_recipe_ids_by_origin={ORIGIN: RECIPE_ID},
    )
    execution = create_envelope(
        researcher_identity="researcher", target_handle="pilot",
        authorized_origins=[ORIGIN], authorization_basis=(
            REVIEW_MARKER + " " + h1_signup_recipe_review_token(recipe)
        ),
        allowed_workflows=[SERVICE], disclosure_attestation=True,
        max_accounts_per_service=2,
        signup_persona_ids_by_origin={ORIGIN: [alice.persona_id, bob.persona_id]},
        signup_recipe_ids_by_origin={ORIGIN: RECIPE_ID},
    )
    admission = H1ActiveAdmission(
        handle="pilot", target_origin=ORIGIN, review_digest="a" * 64,
        scope_digest="b" * 64, program_digest="c" * 64,
        exclusions_digest="d" * 64,
        authorization_envelope_id=election.envelope_id,
        authorization_signature=election.attestation_signature,
        _authorization=election,
        _allows=lambda url: url == ORIGIN or url.startswith(ORIGIN + "/"),
    )
    return SimpleNamespace(
        vault=vault, alice=alice, bob=bob, recipe=recipe,
        election=election, execution=execution, admission=admission,
    )


def _audited_recovery(case) -> SignupJob:
    attempt = case.vault.reserve_h1_signup_attempt(
        persona_id=case.alice.persona_id, service_handle=SERVICE,
        recipe_id=RECIPE_ID, max_attempts=2, window_seconds=30 * 86400,
    )
    case.vault.transition_h1_signup_attempt(
        attempt_id=attempt.record_id, service_handle=SERVICE,
        persona_id=case.alice.persona_id, recipe_id=RECIPE_ID,
        outcome="submitted_unverified", evidence_ref="sha256:" + "1" * 64,
    )
    recovery = case.vault.record_h1_recovery_session(
        attempt_id=attempt.record_id, service_handle=SERVICE,
        persona_id=case.alice.persona_id, recipe_id=RECIPE_ID,
        evidence_ref="sha256:" + "2" * 64,
    )
    assert not case.vault.active_account_successes(
        persona_id=case.alice.persona_id, service_handle=SERVICE,
    )
    assert recovery.outcome == "recovery_session_verified"
    return SignupJob(
        job_id="4" * 32, recipe_id=RECIPE_ID,
        persona_id=case.alice.persona_id, service_handle=SERVICE,
        state=SignupJobState.VERIFIED, envelope_id=case.execution.envelope_id,
        native_session_id="recovered-native-session",
        h1_attempt_id=attempt.record_id,
        h1_recovery=True, recovery_session_record_id=recovery.record_id,
        h1_review_marker=REVIEW_MARKER,
        h1_recipe_token=h1_signup_recipe_review_token(case.recipe),
        h1_envelope_signature=case.execution.attestation_signature,
        h1_persona_email_hash=hashlib.sha256(
            case.alice.email.casefold().encode("utf-8")
        ).hexdigest(),
        h1_target_handle="pilot", h1_target_origin=ORIGIN,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("state", [SignupJobState.PENDING, SignupJobState.RUNNING])
async def test_h1_scan_rerun_returns_existing_pending_job_without_second_signup(
    reviewed_signup, monkeypatch, state,
):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry

    case = reviewed_signup
    pending = SignupJob(
        job_id="1" * 32, recipe_id=RECIPE_ID,
        persona_id=case.alice.persona_id, service_handle=SERVICE,
        state=state, envelope_id=case.execution.envelope_id,
        h1_target_handle="pilot", h1_target_origin=ORIGIN,
    )

    class Orchestrator:
        def list_jobs(self):
            return [pending]

        async def wait_for_job(self, job_id):
            assert job_id == pending.job_id
            return pending

    async def forbidden_start(*_args, **_kwargs):
        raise AssertionError("rerun started a duplicate H1 account attempt")

    monkeypatch.setattr(scan, "get_orchestrator", Orchestrator)
    monkeypatch.setattr(foundry, "start_signup_endpoint", forbidden_start)
    with pytest.raises(SignupVerificationPending) as blocked:
        await scan._ensure_signup_window(
            case.alice, envelope=case.election, target_origin=ORIGIN,
            recipe_id=RECIPE_ID, vault=case.vault,
            signup_execution_envelope_id=case.execution.envelope_id,
            h1_admission=case.admission,
        )
    assert blocked.value.job_id == pending.job_id


@pytest.mark.asyncio
async def test_h1_scan_rerun_preserves_durable_attempt_after_job_loss(
    reviewed_signup, monkeypatch,
):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry

    case = reviewed_signup
    attempt = case.vault.reserve_h1_signup_attempt(
        persona_id=case.alice.persona_id, service_handle=SERVICE,
        recipe_id=RECIPE_ID, max_attempts=2, window_seconds=30 * 86400,
    )
    case.vault.transition_h1_signup_attempt(
        attempt_id=attempt.record_id, service_handle=SERVICE,
        persona_id=case.alice.persona_id, recipe_id=RECIPE_ID,
        outcome="submitted_unverified", evidence_ref="sha256:" + "1" * 64,
    )

    class RestartedOrchestrator:
        def list_jobs(self):
            return []

    async def forbidden_start(*_args, **_kwargs):
        raise AssertionError("lost H1 job was retried as a new account attempt")

    monkeypatch.setattr(scan, "get_orchestrator", RestartedOrchestrator)
    monkeypatch.setattr(foundry, "start_signup_endpoint", forbidden_start)
    with pytest.raises(SignupAttemptRecoveryRequired) as blocked:
        await scan._ensure_signup_window(
            case.alice, envelope=case.election, target_origin=ORIGIN,
            recipe_id=RECIPE_ID, vault=case.vault,
            signup_execution_envelope_id=case.execution.envelope_id,
            h1_admission=case.admission,
        )
    assert blocked.value.attempt_id == attempt.record_id


@pytest.mark.asyncio
async def test_expired_unsubmitted_h1_lease_allows_one_fresh_approved_attempt(
    reviewed_signup, monkeypatch,
):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry

    case = reviewed_signup
    old = case.vault.reserve_h1_signup_attempt(
        persona_id=case.alice.persona_id, service_handle=SERVICE,
        recipe_id=RECIPE_ID, max_attempts=1, window_seconds=30 * 86400,
        now=time.time() - 24 * 3600 - 2,
    )
    started = []

    class Orchestrator:
        def list_jobs(self):
            return []

        async def wait_for_job(self, job_id):
            assert job_id == "fresh-h1-job"
            return SimpleNamespace(state=SignupJobState.UNVERIFIED, job_id=job_id)

    async def start(req, _):
        started.append(req)
        fresh = case.vault.reserve_h1_signup_attempt(
            persona_id=req.persona_id, service_handle=SERVICE,
            recipe_id=req.recipe_id, max_attempts=1,
            window_seconds=30 * 86400,
        )
        assert fresh.record_id != old.record_id
        return {"job_id": "fresh-h1-job"}

    monkeypatch.setattr(scan, "get_orchestrator", Orchestrator)
    monkeypatch.setattr(foundry, "start_signup_endpoint", start)
    with pytest.raises(SignupVerificationPending) as blocked:
        await scan._ensure_signup_window(
            case.alice, envelope=case.election, target_origin=ORIGIN,
            recipe_id=RECIPE_ID, vault=case.vault,
            signup_execution_envelope_id=case.execution.envelope_id,
            h1_admission=case.admission,
        )
    assert blocked.value.job_id == "fresh-h1-job"
    assert len(started) == 1
    assert [record.outcome for record in case.vault.audit_records()] == [
        "reserved", "released", "reserved",
    ]


@pytest.mark.asyncio
async def test_h1_verified_audit_does_not_admit_replaced_native_session(
    reviewed_signup, monkeypatch,
):
    from core.server import cross_principal_scan as scan
    from core.server.routers import driver

    case = reviewed_signup
    attempt = case.vault.reserve_h1_signup_attempt(
        persona_id=case.alice.persona_id, service_handle=SERVICE,
        recipe_id=RECIPE_ID, max_attempts=2, window_seconds=30 * 86400,
    )
    case.vault.transition_h1_signup_attempt(
        attempt_id=attempt.record_id, service_handle=SERVICE,
        persona_id=case.alice.persona_id, recipe_id=RECIPE_ID,
        outcome="submitted_unverified", evidence_ref="sha256:" + "1" * 64,
    )
    success = case.vault.record_verified_h1_account(
        attempt_id=attempt.record_id, service_handle=SERVICE,
        persona_id=case.alice.persona_id, recipe_id=RECIPE_ID,
        evidence_ref="sha256:" + "2" * 64,
    )
    verified = SignupJob(
        job_id="2" * 32, recipe_id=RECIPE_ID,
        persona_id=case.alice.persona_id, service_handle=SERVICE,
        state=SignupJobState.VERIFIED, envelope_id=case.execution.envelope_id,
        native_session_id="original-verified-session",
        verified_account_record_id=success.record_id,
        h1_target_handle="pilot", h1_target_origin=ORIGIN,
    )

    class Orchestrator:
        def list_jobs(self):
            return [verified]

    async def window_present(_ids):
        return None

    async def replaced_binding(persona_id):
        assert persona_id == case.alice.persona_id
        return PersonaSessionBinding(persona_id, "replacement-session", TARGET)

    monkeypatch.setattr(scan, "get_orchestrator", Orchestrator)
    monkeypatch.setattr(scan, "validate_persona_windows", window_present)
    monkeypatch.setattr(driver, "persona_session_binding", replaced_binding)
    monkeypatch.setattr(scan, "persona_session_binding", replaced_binding, raising=False)
    with pytest.raises(ElectionDenied, match="h1_signup_native_session_unavailable"):
        await scan._ensure_signup_window(
            case.alice, envelope=case.election, target_origin=ORIGIN,
            recipe_id=RECIPE_ID, vault=case.vault,
            h1_admission=case.admission,
        )


@pytest.mark.asyncio
async def test_h1_recovery_session_is_an_owned_source_only_in_its_verified_window(
    reviewed_signup, monkeypatch,
):
    from core.server import cross_principal_scan as scan
    from core.server.routers import driver, foundry

    case = reviewed_signup
    recovered = _audited_recovery(case)

    class Orchestrator:
        def list_jobs(self):
            return [recovered]

    current_session = [recovered.native_session_id]

    async def window_present(_ids):
        return None

    async def native_binding(persona_id):
        assert persona_id == case.alice.persona_id
        return PersonaSessionBinding(persona_id, current_session[0], TARGET)

    async def forbidden_start(*_args, **_kwargs):
        raise AssertionError("recovered account triggered another signup")

    monkeypatch.setattr(scan, "get_orchestrator", Orchestrator)
    monkeypatch.setattr(scan, "validate_persona_windows", window_present)
    monkeypatch.setattr(driver, "persona_session_binding", native_binding)
    monkeypatch.setattr(scan, "persona_session_binding", native_binding)
    monkeypatch.setattr(foundry, "start_signup_endpoint", forbidden_start)
    assert await scan._ensure_signup_window(
        case.alice, envelope=case.election, target_origin=ORIGIN,
        recipe_id=RECIPE_ID, vault=case.vault,
        h1_admission=case.admission,
    ) == recovered.native_session_id
    assert not case.vault.active_account_successes(
        persona_id=case.alice.persona_id, service_handle=SERVICE,
    )

    current_session[0] = "replacement-native-session"
    with pytest.raises(ElectionDenied, match="h1_signup_native_session_unavailable"):
        await scan._ensure_signup_window(
            case.alice, envelope=case.election, target_origin=ORIGIN,
            recipe_id=RECIPE_ID, vault=case.vault,
            h1_admission=case.admission,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("required_header", [None, "X-Bug-Bounty"])
async def test_h1_scan_election_requests_native_bound_https_only_capture(
    reviewed_signup, monkeypatch, required_header,
):
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry

    case = reviewed_signup
    election = create_envelope(
        researcher_identity="researcher", target_handle="pilot",
        authorized_origins=[ORIGIN], authorization_basis=REVIEW_MARKER,
        allowed_workflows=["behavioral_object_authorization"],
        disclosure_attestation=True, max_accounts_per_service=2,
        provisioned_persona_ids_by_origin={
            ORIGIN: [case.alice.persona_id, case.bob.persona_id],
        },
    )
    admission = H1ActiveAdmission(
        handle="pilot", target_origin=ORIGIN, review_digest="a" * 64,
        scope_digest="b" * 64, program_digest="c" * 64,
        exclusions_digest="d" * 64,
        authorization_envelope_id=election.envelope_id,
        authorization_signature=election.attestation_signature,
        _authorization=election,
        _allows=lambda url: url == ORIGIN or url.startswith(ORIGIN + "/"),
    )
    registry = ScopeRegistry(bounty_mode=True)
    registry.add_rule(ScopeRule(
        asset_type=AssetType.ORIGIN, target=ORIGIN,
        decision=ScopeDecision.ALLOW,
    ))
    session = SimpleNamespace(
        id=str(uuid.uuid4()), knowledge={},
        scope_context=ScopeContext(
            registry=registry, mode="BOUNTY", strict_scope=True,
            h1_active_admission=admission,
            h1_required_per_request_header=required_header,
        ),
    )
    captures = []

    async def first_capture(**kwargs):
        captures.append(kwargs)
        return PersonaCaptureArtifact(
            persona_id=case.alice.persona_id, path="/unused/capture",
            records=({
                "id": "owned-basket-read", "persona_id": case.alice.persona_id,
                "method": "GET", "url": TARGET, "response_status": 200,
                "response_body": json.dumps({"data": {"id": 1, "UserId": 7}}),
            },), captured_bytes=120, limit_reached=False,
            page_url=TARGET, session_id="verified-session",
        )

    async def witness(req, _):
        assert req.h1_program_handle == "pilot"
        assert req._scan_scope_filter(TARGET)
        return {
            "kind": "cross_principal_witness_only", "status": "constructed",
            "witness_run_id": "witness-run", "proposal_count": 1,
            "proposal_refs": ["proposal-1"], "finding": None,
            **NO_AUTHORITY,
            "orchestration_receipt": {
                "receipt_id": "behavioral-" + "e" * 64,
                "state": "completed", "reused": False,
            },
        }

    monkeypatch.setattr(scan, "capture_persona_once", first_capture)
    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", witness)
    result = await scan.run_cross_principal_election(
        ScanRequest(
            target=TARGET, mode="bug_bounty", bounty_handle="pilot",
            authorization_envelope_id=election.envelope_id,
        ),
        session=session,
    )
    if required_header is not None:
        assert result["status"] == "declined"
        assert result["reason"] == "h1_native_request_header_unavailable"
        assert captures == []
        return
    assert result["status"] == "witness_constructed"
    assert captures == [{
        "target_url": TARGET,
        "persona_id": case.alice.persona_id,
        "bind_native_sessions": True,
        "allow_websockets": False,
    }]


@pytest.mark.asyncio
async def test_begin_scan_logic_hands_off_existing_h1_signup_without_target_traffic(
    reviewed_signup, monkeypatch,
):
    from unittest.mock import AsyncMock, MagicMock

    from core.bounty.h1_active_admission import fetch_h1_active_snapshot
    from core.bounty.h1_client import (
        H1ProgramSnapshot, H1ScopeDTO, H1ScopeElement,
        H1ScopeExclusionsSnapshot, HackerOneClient,
    )
    from core.errors import ErrorCode, SentinelError
    from core.server import cross_principal_scan as scan
    from core.server.routers import foundry
    from core.server.routers.scans import begin_scan_logic
    from core.server.state import ApplicationState
    from tests.unit.test_scan_behavioral_one_click import (
        _RunnerEventBus, _RunnerSession,
    )

    case = reviewed_signup
    monkeypatch.setattr(
        HackerOneClient, "fetch_program_via_api",
        lambda _self, _handle: H1ProgramSnapshot(
            "pilot", "Owned test accounts", "open", "a" * 64,
        ),
    )
    monkeypatch.setattr(
        HackerOneClient, "fetch_via_api",
        lambda _self, _handle: H1ScopeDTO(
            handle="pilot", in_scope=[
                H1ScopeElement("election.example.test", "Domain", True, ""),
            ],
        ),
    )
    monkeypatch.setattr(
        HackerOneClient, "fetch_scope_exclusions_via_api",
        lambda _self, _handle: H1ScopeExclusionsSnapshot("pilot", (), "b" * 64),
    )
    preview = fetch_h1_active_snapshot(
        HackerOneClient(), handle="pilot", target_url=TARGET,
    )
    election = create_envelope(
        researcher_identity="researcher", target_handle="pilot",
        authorized_origins=[ORIGIN],
        authorization_basis=preview.required_basis_marker,
        allowed_workflows=["behavioral_object_authorization", SERVICE],
        disclosure_attestation=True, max_accounts_per_service=2,
        signup_persona_ids_by_origin={
            ORIGIN: [case.alice.persona_id, case.bob.persona_id],
        },
        signup_recipe_ids_by_origin={ORIGIN: RECIPE_ID},
    )
    pending = SignupJob(
        job_id="3" * 32, recipe_id=RECIPE_ID,
        persona_id=case.alice.persona_id, service_handle=SERVICE,
        state=SignupJobState.RUNNING, envelope_id=case.execution.envelope_id,
        h1_target_handle="pilot", h1_target_origin=ORIGIN,
    )

    class Orchestrator:
        def list_jobs(self):
            return [pending]

    async def forbidden_target(*_args, **_kwargs):
        raise AssertionError("pending signup rerun sent target traffic")

    monkeypatch.setattr(scan, "get_orchestrator", Orchestrator)
    monkeypatch.setattr(foundry, "start_signup_endpoint", forbidden_target)
    monkeypatch.setattr(scan, "capture_persona_once", forbidden_target)

    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)
    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr(
        "core.server.routers.scans.Database.instance", lambda: database,
    )
    monkeypatch.setattr("core.base.session.ScanSession", _RunnerSession)
    monkeypatch.setattr("core.toolkit.tools.get_installed_tools", lambda: {})
    monkeypatch.setattr(
        "core.cortex.events.get_event_bus", lambda: _RunnerEventBus(),
    )

    async def after_election(**_kwargs):
        assert state.scan_state["cross_principal_election"] == {
            "status": "blocked",
            "reason": "signup_account_verification_pending",
            **NO_AUTHORITY,
            "trace": ["account_sources_authorized"],
            "signup_job_id": pending.job_id,
        }
        raise SentinelError(ErrorCode.SCAN_TARGET_INVALID, "stop after handoff")

    monkeypatch.setattr(
        "core.cortex.reasoning.reasoning_engine.start_scan", after_election,
    )
    session_id = await begin_scan_logic(ScanRequest(
        target=TARGET, mode="bug_bounty", bounty_handle="pilot",
        authorization_envelope_id=election.envelope_id,
    ))
    await state.active_scan_task
    assert (await state.get_session(session_id)).status == "error"


@pytest.mark.asyncio
async def test_h1_witness_route_accepts_a_verified_signup_persona(
    monkeypatch, tmp_path,
):
    from core.server import h1_account_sources
    from core.server.routers import foundry
    from tests.unit.test_h1_derived_artifact_path import _h1_capture_context

    _client, envelope, request, calls, _token = _h1_capture_context(
        monkeypatch, tmp_path,
    )
    source_id = request.source_persona_id
    peer_id = request.peer_persona_id
    recipe = SignupRecipe(
        service_handle=SERVICE, name="reviewed signup", origin="https://app.example.test",
        recipe_id=RECIPE_ID,
        steps=[RecipeStep(
            kind=StepKind.NAVIGATE, url="https://app.example.test/signup",
        )],
    )
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    save_recipe(recipe)
    envelope.provisioned_persona_ids_by_origin = {
        "https://app.example.test": [source_id],
    }
    envelope.signup_persona_ids_by_origin = {
        "https://app.example.test": [peer_id],
    }
    envelope.signup_recipe_ids_by_origin = {
        "https://app.example.test": RECIPE_ID,
    }
    envelope.sign()
    checked = []

    async def verified_accounts(_envelope, *, target_origin, target_handle,
                                personas, vault):
        checked.append((target_origin, target_handle, tuple(
            persona.persona_id for persona in personas
        )))
        return {source_id: None, peer_id: "peer-native-session"}

    monkeypatch.setattr(
        h1_account_sources, "checked_h1_account_sessions", verified_accounts,
    )
    result = await foundry.run_behavioral_authorization_from_url_endpoint(
        request, _=True,
    )
    assert result["kind"] == "cross_principal_witness_only"
    assert checked == [(
        "https://app.example.test", request.h1_program_handle,
        (source_id, peer_id),
    )]
    assert len(calls) == 1
    assert calls[0]["bind_native_sessions"] is True
    assert calls[0]["allow_websockets"] is False


@pytest.mark.asyncio
async def test_h1_witness_route_keeps_distinct_signed_signup_recipe_bindings(
    monkeypatch, tmp_path,
):
    from core.server import h1_account_sources
    from core.server.routers import foundry
    from tests.unit.test_h1_derived_artifact_path import _h1_capture_context

    _client, envelope, request, calls, _token = _h1_capture_context(
        monkeypatch, tmp_path,
    )
    origin = "https://app.example.test"
    source_id = request.source_persona_id
    peer_id = request.peer_persona_id
    signed_recipes = {source_id: "d" * 32, peer_id: "e" * 32}
    envelope.provisioned_persona_ids_by_origin = {}
    envelope.signup_persona_ids_by_origin = {
        origin: [source_id, peer_id],
    }
    envelope.signup_recipe_ids_by_origin_and_persona = {
        origin: signed_recipes,
    }
    envelope.sign()
    checked = []

    async def verified_accounts(account_envelope, *, target_origin,
                                target_handle, personas, vault):
        assert account_envelope.is_approved()
        assert account_envelope.signup_recipe_ids_by_origin == {}
        assert account_envelope.signup_recipe_ids_by_origin_and_persona == {
            origin: signed_recipes,
        }
        checked.append(tuple(persona.persona_id for persona in personas))
        return {source_id: "source-native-session", peer_id: "peer-native-session"}

    monkeypatch.setattr(
        h1_account_sources, "checked_h1_account_sessions", verified_accounts,
    )
    result = await foundry.run_behavioral_authorization_from_url_endpoint(
        request, _=True,
    )
    assert result["kind"] == "cross_principal_witness_only"
    assert checked == [(source_id, peer_id)]
    assert len(calls) == 1
    assert calls[0]["bind_native_sessions"] is True
    assert calls[0]["allow_websockets"] is False


@pytest.mark.asyncio
async def test_h1_witness_route_accepts_recovery_session_without_signup_credit(
    reviewed_signup, monkeypatch, tmp_path,
):
    from fastapi import HTTPException

    from core.server import cross_principal_scan as scan
    from core.server import h1_account_sources
    from core.server.routers import driver, foundry

    case = reviewed_signup
    recovered = _audited_recovery(case)
    election = create_envelope(
        researcher_identity="researcher", target_handle="pilot",
        authorized_origins=[ORIGIN], authorization_basis=REVIEW_MARKER,
        allowed_workflows=["behavioral_object_authorization", SERVICE],
        disclosure_attestation=True, max_accounts_per_service=2,
        provisioned_persona_ids_by_origin={ORIGIN: [case.bob.persona_id]},
        signup_persona_ids_by_origin={ORIGIN: [case.alice.persona_id]},
        signup_recipe_ids_by_origin={ORIGIN: RECIPE_ID},
    )
    admission = H1ActiveAdmission(
        handle="pilot", target_origin=ORIGIN, review_digest="a" * 64,
        scope_digest="b" * 64, program_digest="c" * 64,
        exclusions_digest="d" * 64,
        authorization_envelope_id=election.envelope_id,
        authorization_signature=election.attestation_signature,
        _authorization=election,
        _allows=lambda url: url == ORIGIN or url.startswith(ORIGIN + "/"),
    )
    snapshot = SimpleNamespace(
        handle="pilot", review_digest="a" * 64,
        program=SimpleNamespace(policy=""),
        admit=lambda _envelope: admission,
    )

    class Orchestrator:
        def list_jobs(self):
            return [recovered]

    current_session = [recovered.native_session_id]

    async def native_binding(persona_id):
        if persona_id == case.alice.persona_id:
            return PersonaSessionBinding(persona_id, current_session[0], TARGET)
        assert persona_id == case.bob.persona_id
        return PersonaSessionBinding(persona_id, "provisioned-native-session", TARGET)

    async def windows(_ids):
        return None

    captures = []

    async def capture_pair(**kwargs):
        captures.append(kwargs)

        def artifact(persona_id, session_id, owner):
            return PersonaCaptureArtifact(
                persona_id=persona_id, path="/unused/capture",
                records=({
                    "persona_id": persona_id, "method": "GET", "url": TARGET,
                    "response_status": 200,
                    "response_body": json.dumps({"data": {"id": 1, "UserId": owner}}),
                },), captured_bytes=120, limit_reached=False,
                page_url=TARGET, session_id=session_id,
            )

        return (
            artifact(case.alice.persona_id, recovered.native_session_id, 7),
            artifact(case.bob.persona_id, "provisioned-native-session", 8),
            (),
        )

    monkeypatch.setenv("SENTINELFORGE_BEHAVIOR_RECEIPTS", str(tmp_path / "receipts"))
    monkeypatch.setattr(scan, "get_orchestrator", Orchestrator)
    monkeypatch.setattr(h1_account_sources, "get_orchestrator", Orchestrator)
    monkeypatch.setattr(scan, "persona_session_binding", native_binding)
    monkeypatch.setattr(driver, "persona_session_binding", native_binding)
    monkeypatch.setattr(
        "core.bounty.h1_active_admission.fetch_h1_active_snapshot",
        lambda *_args, **_kw: snapshot,
    )
    monkeypatch.setattr(driver, "ensure_capture_available", lambda: None)
    monkeypatch.setattr(driver, "validate_persona_windows", windows)
    monkeypatch.setattr(driver, "capture_persona_pair", capture_pair)
    request = foundry.RunBehavioralAuthorizationFromURLRequest(
        target_url=TARGET, envelope_id=election.envelope_id,
        source_persona_id=case.alice.persona_id,
        peer_persona_id=case.bob.persona_id,
        witness_only=True, h1_program_handle="pilot",
    )
    first = await foundry.run_behavioral_authorization_from_url_endpoint(
        request, _=True,
    )
    assert first["kind"] == "cross_principal_witness_only"
    assert first["finding"] is None
    assert len(captures) == 1
    assert captures[0]["bind_native_sessions"] is True
    assert captures[0]["allow_websockets"] is False
    assert not case.vault.active_account_successes(
        persona_id=case.alice.persona_id, service_handle=SERVICE,
    )

    current_session[0] = "replacement-native-session"
    with pytest.raises(HTTPException) as replaced:
        await foundry.run_behavioral_authorization_from_url_endpoint(
            request, _=True,
        )
    assert replaced.value.status_code == 409
    assert replaced.value.detail == "h1_signup_account_truth_unverified"
    assert len(captures) == 1


@pytest.mark.parametrize("proof_before_receipt", [True, False])
def test_h1_recovery_proof_authorizes_witness_only_when_it_predates_receipt(
    reviewed_signup, monkeypatch, tmp_path, proof_before_receipt,
):
    case = reviewed_signup
    monkeypatch.setenv("SENTINELFORGE_BEHAVIOR_RECEIPTS", str(tmp_path / "receipts"))
    envelope = create_envelope(
        researcher_identity="researcher", target_handle="pilot",
        authorized_origins=[ORIGIN], authorization_basis=REVIEW_MARKER,
        allowed_workflows=["behavioral_object_authorization", SERVICE],
        disclosure_attestation=True, max_accounts_per_service=2,
        provisioned_persona_ids_by_origin={ORIGIN: [case.bob.persona_id]},
        signup_persona_ids_by_origin={ORIGIN: [case.alice.persona_id]},
        signup_recipe_ids_by_origin={ORIGIN: RECIPE_ID},
    )
    attempt = case.vault.reserve_h1_signup_attempt(
        persona_id=case.alice.persona_id, service_handle=SERVICE,
        recipe_id=RECIPE_ID, max_attempts=2, window_seconds=30 * 86400,
    )
    case.vault.transition_h1_signup_attempt(
        attempt_id=attempt.record_id, service_handle=SERVICE,
        persona_id=case.alice.persona_id, recipe_id=RECIPE_ID,
        outcome="submitted_unverified", evidence_ref="sha256:" + "1" * 64,
    )

    def recover():
        return case.vault.record_h1_recovery_session(
            attempt_id=attempt.record_id, service_handle=SERVICE,
            persona_id=case.alice.persona_id, recipe_id=RECIPE_ID,
            evidence_ref="sha256:" + "2" * 64,
        )

    if proof_before_receipt:
        proof = recover()
        time.sleep(0.002)

    witness_id = stable_hash("behavioral_shadow_run", {"recovery": True})
    fingerprint = "f" * 64
    store = BehavioralReceiptStore()
    reservation = store.reserve(
        fingerprint,
        context=redacted_receipt_context(
            target_origin=ORIGIN, envelope_id=envelope.envelope_id,
            source_persona_id=case.alice.persona_id,
            peer_persona_id=case.bob.persona_id,
        ),
    )
    assert reservation.created and reservation.reservation_token
    receipt = store.complete(
        fingerprint, reservation_token=reservation.reservation_token,
        outcome=redacted_outcome({
            "kind": "cross_principal_witness_only", "schema_version": 1,
            "status": "constructed", "witness_run_id": witness_id,
            "proposal_count": 1,
            "proposal_refs": [stable_hash("authorization_proposal", {"recovery": True})],
            "capture_pair": {
                "source": {"records": 1, "bytes": 120, "limit_reached": False},
                "peer": {"records": 1, "bytes": 120, "limit_reached": False},
            },
            "finding": None, **NO_AUTHORITY,
        }),
    )
    if not proof_before_receipt:
        time.sleep(0.002)
        proof = recover()

    assert (proof.created_at <= receipt.created_at) is proof_before_receipt
    assert not case.vault.active_account_successes(
        persona_id=case.alice.persona_id, service_handle=SERVICE,
    )
    marker = {"cross_principal_election": {
        "envelope_id": envelope.envelope_id,
        "persona_ids": [case.alice.persona_id, case.bob.persona_id],
        "receipt_id": receipt.receipt_id,
        "witness_run_id": witness_id,
    }}
    assert authorized_witness_election(marker, target_url=TARGET) is proof_before_receipt
