"""Verified signup and provisioned H1 accounts share the native capture path."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace

import pytest

from core.behavior.active import CONTROLLED_WORKFLOW
from core.behavior.derived_artifact_experiment import DERIVED_ARTIFACT_WORKFLOW
from core.foundry.authorization import create_envelope, save_envelope
from core.foundry.h1_staged_signup import h1_signup_recipe_review_token
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.recipe_store import save_recipe
from core.foundry.signup import SignupJob, SignupJobState
from core.foundry.vault import PersonaVault
from core.server import cross_principal_scan, h1_account_sources
from core.server.h1_account_sources import (
    H1AccountSourceDenied, checked_h1_account_sessions,
)
from core.server.routers import driver, h1_derived_exemplar, h1_derived_guided_capture
from core.server.routers.driver import PersonaSessionBinding


ORIGIN = "https://accounts.example.test"
HANDLE = "owned_program"
USERNAME = "researcher"
SERVICE = "owned_signup"
MARKER = "h1_active_review_sha256:" + "a" * 64


@pytest.fixture
def account_sources(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    vault = PersonaVault()
    owner = vault.add_persona(
        label="owner", email=USERNAME + "+owner@wearehackerone.com",
    )
    member = vault.add_persona(
        label="member", email=USERNAME + "+member@wearehackerone.com",
    )
    recipe = SignupRecipe(
        service_handle=SERVICE, name="reviewed signup", origin=ORIGIN,
        steps=[RecipeStep(kind=StepKind.NAVIGATE, url=ORIGIN + "/register")],
        provenance={
            "h1_review_marker": MARKER,
            "h1_researcher_username": USERNAME,
            "reviewed_url": ORIGIN + "/register",
        },
    )
    save_recipe(recipe)
    execution = create_envelope(
        researcher_identity=USERNAME, target_handle=HANDLE,
        authorized_origins=[ORIGIN],
        authorization_basis=MARKER + " " + h1_signup_recipe_review_token(recipe),
        allowed_workflows=[SERVICE], disclosure_attestation=True,
        max_accounts_per_service=2,
        signup_persona_ids_by_origin={ORIGIN: [owner.persona_id, member.persona_id]},
        signup_recipe_ids_by_origin={ORIGIN: recipe.recipe_id},
    )

    def capture_envelope(workflows):
        return create_envelope(
            researcher_identity=USERNAME, target_handle=HANDLE,
            authorized_origins=[ORIGIN], authorization_basis=MARKER,
            allowed_workflows=workflows, disclosure_attestation=True,
            max_accounts_per_service=2,
            signup_persona_ids_by_origin={
                ORIGIN: [owner.persona_id, member.persona_id],
            },
            signup_recipe_ids_by_origin={ORIGIN: recipe.recipe_id},
        )

    jobs = []
    sessions = {}
    for index, persona in enumerate((owner, member)):
        attempt = vault.reserve_h1_signup_attempt(
            persona_id=persona.persona_id, service_handle=SERVICE,
            recipe_id=recipe.recipe_id, max_attempts=2,
            window_seconds=30 * 86400,
        )
        vault.transition_h1_signup_attempt(
            attempt_id=attempt.record_id, service_handle=SERVICE,
            persona_id=persona.persona_id, recipe_id=recipe.recipe_id,
            outcome="submitted_unverified", evidence_ref="sha256:" + "1" * 64,
        )
        success = vault.record_verified_h1_account(
            attempt_id=attempt.record_id, service_handle=SERVICE,
            persona_id=persona.persona_id, recipe_id=recipe.recipe_id,
            evidence_ref="sha256:" + "2" * 64,
        )
        session_id = "native-session-" + str(index)
        sessions[persona.persona_id] = session_id
        jobs.append(SignupJob(
            job_id=str(index + 1) * 32,
            recipe_id=recipe.recipe_id, persona_id=persona.persona_id,
            service_handle=SERVICE, state=SignupJobState.VERIFIED,
            envelope_id=execution.envelope_id, native_session_id=session_id,
            h1_attempt_id=attempt.record_id,
            verified_account_record_id=success.record_id,
            h1_review_marker=MARKER,
            h1_recipe_token=h1_signup_recipe_review_token(recipe),
            h1_envelope_signature=execution.attestation_signature,
            h1_persona_email_hash=hashlib.sha256(
                persona.email.casefold().encode("utf-8")
            ).hexdigest(),
            h1_target_origin=ORIGIN, h1_target_handle=HANDLE,
        ))

    class Orchestrator:
        def list_jobs(self):
            return jobs

    async def binding(persona_id):
        return PersonaSessionBinding(
            persona_id, sessions[persona_id], ORIGIN + "/dashboard",
        )

    monkeypatch.setattr(cross_principal_scan, "get_orchestrator", Orchestrator)
    monkeypatch.setattr(h1_account_sources, "get_orchestrator", Orchestrator)
    monkeypatch.setattr(cross_principal_scan, "persona_session_binding", binding)
    monkeypatch.setattr(driver, "persona_session_binding", binding)
    return SimpleNamespace(
        vault=vault, owner=owner, member=member, recipe=recipe,
        execution=execution, capture_envelope=capture_envelope,
        sessions=sessions, jobs=jobs,
    )


def _verify_member_with_distinct_recipe(case):
    """Give the second verified account its own reviewed execution history."""
    recipe = SignupRecipe(
        service_handle=SERVICE, name="second reviewed signup", origin=ORIGIN,
        steps=[
            RecipeStep(kind=StepKind.NAVIGATE, url=ORIGIN + "/register"),
            RecipeStep(kind=StepKind.CLICK, selector={
                "by": "css", "value": "button[type=submit]",
            }),
        ],
        provenance={
            "h1_review_marker": MARKER,
            "h1_researcher_username": USERNAME,
            "reviewed_url": ORIGIN + "/register",
        },
    )
    save_recipe(recipe)
    execution = create_envelope(
        researcher_identity=USERNAME, target_handle=HANDLE,
        authorized_origins=[ORIGIN],
        authorization_basis=MARKER + " " + h1_signup_recipe_review_token(recipe),
        allowed_workflows=[SERVICE], disclosure_attestation=True,
        max_accounts_per_service=2,
        signup_persona_ids_by_origin={ORIGIN: [case.member.persona_id]},
        signup_recipe_ids_by_origin={ORIGIN: recipe.recipe_id},
    )
    attempt = case.vault.reserve_h1_signup_attempt(
        persona_id=case.member.persona_id, service_handle=SERVICE,
        recipe_id=recipe.recipe_id, max_attempts=3,
        window_seconds=30 * 86400,
    )
    case.vault.transition_h1_signup_attempt(
        attempt_id=attempt.record_id, service_handle=SERVICE,
        persona_id=case.member.persona_id, recipe_id=recipe.recipe_id,
        outcome="submitted_unverified", evidence_ref="sha256:" + "3" * 64,
    )
    success = case.vault.record_verified_h1_account(
        attempt_id=attempt.record_id, service_handle=SERVICE,
        persona_id=case.member.persona_id, recipe_id=recipe.recipe_id,
        evidence_ref="sha256:" + "4" * 64,
    )
    job = case.jobs[1]
    job.recipe_id = recipe.recipe_id
    job.envelope_id = execution.envelope_id
    job.h1_attempt_id = attempt.record_id
    job.verified_account_record_id = success.record_id
    job.h1_recipe_token = h1_signup_recipe_review_token(recipe)
    job.h1_envelope_signature = execution.attestation_signature
    return recipe


@pytest.mark.asyncio
async def test_distinct_verified_recipes_bind_each_signed_signup_persona(
    account_sources,
):
    case = account_sources
    second = _verify_member_with_distinct_recipe(case)
    envelope = case.capture_envelope([CONTROLLED_WORKFLOW])
    envelope.signup_recipe_ids_by_origin = {}
    envelope.signup_recipe_ids_by_origin_and_persona = {ORIGIN: {
        case.owner.persona_id: case.recipe.recipe_id,
        case.member.persona_id: second.recipe_id,
    }}
    envelope.sign()
    assert await checked_h1_account_sessions(
        envelope, target_origin=ORIGIN, target_handle=HANDLE,
        personas=(case.owner, case.member), vault=case.vault,
    ) == case.sessions

    envelope.signup_recipe_ids_by_origin_and_persona[ORIGIN] = {
        case.owner.persona_id: second.recipe_id,
        case.member.persona_id: case.recipe.recipe_id,
    }
    envelope.sign()
    with pytest.raises(H1AccountSourceDenied, match="account_truth_unverified"):
        await checked_h1_account_sessions(
            envelope, target_origin=ORIGIN, target_handle=HANDLE,
            personas=(case.owner, case.member), vault=case.vault,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("invalid", ["missing", "extra", "legacy", "origin", "id"])
async def test_distinct_recipe_capture_rejects_ambiguous_or_unbound_sources(
    account_sources, invalid,
):
    case = account_sources
    second = _verify_member_with_distinct_recipe(case)
    envelope = case.capture_envelope([CONTROLLED_WORKFLOW])
    envelope.signup_recipe_ids_by_origin = {}
    bindings = {
        case.owner.persona_id: case.recipe.recipe_id,
        case.member.persona_id: second.recipe_id,
    }
    envelope.signup_recipe_ids_by_origin_and_persona = {ORIGIN: bindings}
    if invalid == "missing":
        del bindings[case.member.persona_id]
    elif invalid == "extra":
        bindings["f" * 32] = second.recipe_id
    elif invalid == "legacy":
        envelope.signup_recipe_ids_by_origin = {ORIGIN: case.recipe.recipe_id}
    elif invalid == "origin":
        envelope.signup_recipe_ids_by_origin_and_persona = {
            "https://other.example.test": bindings,
        }
    else:
        bindings[case.member.persona_id] = "not-a-recipe-id"
    envelope.sign()
    with pytest.raises(H1AccountSourceDenied, match="recipe_binding_invalid"):
        await checked_h1_account_sessions(
            envelope, target_origin=ORIGIN, target_handle=HANDLE,
            personas=(case.owner, case.member), vault=case.vault,
        )


@pytest.mark.asyncio
async def test_distinct_recipe_capture_rejects_unsigned_binding_change(
    account_sources,
):
    case = account_sources
    second = _verify_member_with_distinct_recipe(case)
    envelope = case.capture_envelope([CONTROLLED_WORKFLOW])
    envelope.signup_recipe_ids_by_origin = {}
    envelope.signup_recipe_ids_by_origin_and_persona = {ORIGIN: {
        case.owner.persona_id: case.recipe.recipe_id,
        case.member.persona_id: second.recipe_id,
    }}
    with pytest.raises(H1AccountSourceDenied, match="binding_invalid"):
        await checked_h1_account_sessions(
            envelope, target_origin=ORIGIN, target_handle=HANDLE,
            personas=(case.owner, case.member), vault=case.vault,
        )


@pytest.mark.asyncio
async def test_verified_signup_pair_is_usable_only_in_exact_native_sessions(
    account_sources,
):
    case = account_sources
    envelope = case.capture_envelope([CONTROLLED_WORKFLOW])
    assert await checked_h1_account_sessions(
        envelope, target_origin=ORIGIN, target_handle=HANDLE,
        personas=(case.owner, case.member), vault=case.vault,
    ) == case.sessions
    case.sessions[case.member.persona_id] = "replaced-native-session"
    with pytest.raises(H1AccountSourceDenied, match="account_truth_unverified"):
        await checked_h1_account_sessions(
            envelope, target_origin=ORIGIN, target_handle=HANDLE,
            personas=(case.owner, case.member), vault=case.vault,
        )


@pytest.mark.asyncio
async def test_doppler_recovered_pair_is_checked_after_restart_without_jobs(
    account_sources, monkeypatch,
):
    case = account_sources
    envelope = case.capture_envelope([CONTROLLED_WORKFLOW])
    envelope.target_handle = "doppler"
    envelope.sign()
    case.jobs.clear()  # The process-wide signup orchestrator starts empty.
    calls = []

    async def recovered(persona, *, recipe_id, target_origin, envelope, vault):
        calls.append((persona.persona_id, recipe_id, target_origin))
        return case.sessions[persona.persona_id]

    monkeypatch.setattr(
        h1_account_sources, "_checked_doppler_recovery_session", recovered,
    )
    assert await checked_h1_account_sessions(
        envelope, target_origin=ORIGIN, target_handle="doppler",
        personas=(case.owner, case.member), vault=case.vault,
    ) == case.sessions
    assert {persona_id for persona_id, _, _ in calls} == {
        case.owner.persona_id, case.member.persona_id,
    }

    envelope.target_handle = HANDLE
    envelope.sign()
    with pytest.raises(H1AccountSourceDenied, match="account_truth_unverified"):
        await checked_h1_account_sessions(
            envelope, target_origin=ORIGIN, target_handle=HANDLE,
            personas=(case.owner, case.member), vault=case.vault,
        )


@pytest.mark.asyncio
async def test_mixed_provisioned_and_verified_signup_sources(account_sources):
    case = account_sources
    envelope = case.capture_envelope([CONTROLLED_WORKFLOW])
    envelope.provisioned_persona_ids_by_origin = {ORIGIN: [case.owner.persona_id]}
    envelope.signup_persona_ids_by_origin = {ORIGIN: [case.member.persona_id]}
    envelope.sign()
    assert await checked_h1_account_sessions(
        envelope, target_origin=ORIGIN, target_handle=HANDLE,
        personas=(case.owner, case.member), vault=case.vault,
    ) == {case.owner.persona_id: None,
          case.member.persona_id: case.sessions[case.member.persona_id]}
    envelope.signup_persona_ids_by_origin[ORIGIN].append(case.owner.persona_id)
    envelope.sign()
    with pytest.raises(H1AccountSourceDenied, match="binding_invalid"):
        await checked_h1_account_sessions(
            envelope, target_origin=ORIGIN, target_handle=HANDLE,
            personas=(case.owner, case.member), vault=case.vault,
        )


@pytest.mark.asyncio
async def test_unverified_or_unreviewed_signup_cannot_enter_capture(account_sources):
    case = account_sources
    envelope = case.capture_envelope([CONTROLLED_WORKFLOW])
    case.jobs[1].verified_account_record_id = None
    with pytest.raises(H1AccountSourceDenied, match="account_truth_unverified"):
        await checked_h1_account_sessions(
            envelope, target_origin=ORIGIN, target_handle=HANDLE,
            personas=(case.owner, case.member), vault=case.vault,
        )
    case.jobs[1].verified_account_record_id = case.vault.verified_h1_account_successes(
        persona_id=case.member.persona_id, service_handle=SERVICE,
        recipe_id=case.recipe.recipe_id,
    )[0].record_id
    case.jobs[1].h1_recipe_token = "signup_recipe_sha256:" + "f" * 64
    with pytest.raises(H1AccountSourceDenied, match="review_provenance_unavailable"):
        await checked_h1_account_sessions(
            envelope, target_origin=ORIGIN, target_handle=HANDLE,
            personas=(case.owner, case.member), vault=case.vault,
        )


@pytest.mark.asyncio
async def test_h1_guided_and_exemplar_accept_verified_signup_pair(
    account_sources, monkeypatch,
):
    case = account_sources
    guided = case.capture_envelope([CONTROLLED_WORKFLOW])
    exemplar = case.capture_envelope([
        CONTROLLED_WORKFLOW, DERIVED_ARTIFACT_WORKFLOW,
    ])
    admission = SimpleNamespace(allows=lambda url: url.startswith(ORIGIN + "/"))
    snapshot = SimpleNamespace(
        target_origin=ORIGIN, handle=HANDLE, review_digest="a" * 64,
        program=SimpleNamespace(policy=""),
        admit=lambda _envelope, **_kwargs: admission,
    )
    for route in (h1_derived_guided_capture, h1_derived_exemplar):
        monkeypatch.setattr(route, "HackerOneClient", lambda: SimpleNamespace(
            credential_username=lambda: USERNAME,
        ))
        monkeypatch.setattr(route, "fetch_h1_active_snapshot", lambda *_args, **_kwargs: snapshot)
        monkeypatch.setattr(route, "_unrestricted_observation_origin", lambda _snapshot: None)

    guided_result = await h1_derived_guided_capture._context(
        envelope_id=guided.envelope_id, capture_role="secure_exemplar",
        h1_program_handle=HANDLE, identity_url=ORIGIN + "/identity",
        owner_persona_id=case.owner.persona_id,
        member_persona_id=case.member.persona_id,
    )
    assert guided_result[-1] == case.sessions
    exemplar_result = await h1_derived_exemplar._context(
        envelope_id=exemplar.envelope_id,
        exemplar_capture_envelope_id=guided.envelope_id,
        h1_program_handle=HANDLE, identity_url=ORIGIN + "/identity",
        owner_persona_id=case.owner.persona_id,
        member_persona_id=case.member.persona_id,
    )
    assert exemplar_result[-1] == case.sessions

    recipe_map = {ORIGIN: {
        case.owner.persona_id: case.recipe.recipe_id,
        case.member.persona_id: case.recipe.recipe_id,
    }}
    for bound in (guided, exemplar):
        bound.signup_recipe_ids_by_origin = {}
        bound.signup_recipe_ids_by_origin_and_persona = {
            origin: dict(bindings) for origin, bindings in recipe_map.items()
        }
        save_envelope(bound)
    assert (await h1_derived_exemplar._context(
        envelope_id=exemplar.envelope_id,
        exemplar_capture_envelope_id=guided.envelope_id,
        h1_program_handle=HANDLE, identity_url=ORIGIN + "/identity",
        owner_persona_id=case.owner.persona_id,
        member_persona_id=case.member.persona_id,
    ))[-1] == case.sessions
    guided.signup_recipe_ids_by_origin_and_persona[ORIGIN][
        case.member.persona_id
    ] = "f" * 32
    save_envelope(guided)
    with pytest.raises(h1_derived_exemplar.H1DerivedExemplarDenied,
                       match="h1_derived_exact_origin_or_identity_scope_invalid"):
        await h1_derived_exemplar._context(
            envelope_id=exemplar.envelope_id,
            exemplar_capture_envelope_id=guided.envelope_id,
            h1_program_handle=HANDLE, identity_url=ORIGIN + "/identity",
            owner_persona_id=case.owner.persona_id,
            member_persona_id=case.member.persona_id,
        )
    guided.signup_recipe_ids_by_origin_and_persona[ORIGIN][
        case.member.persona_id
    ] = case.recipe.recipe_id
    save_envelope(guided)

    snapshot.program.policy = "Every request must include X-Bug-Bounty."
    with pytest.raises(h1_derived_guided_capture.H1GuidedCaptureDenied,
                       match="h1_native_per_request_attribution_unavailable"):
        await h1_derived_guided_capture._context(
            envelope_id=guided.envelope_id, capture_role="secure_exemplar",
            h1_program_handle=HANDLE, identity_url=ORIGIN + "/identity",
            owner_persona_id=case.owner.persona_id,
            member_persona_id=case.member.persona_id,
        )
    with pytest.raises(h1_derived_exemplar.H1DerivedExemplarDenied,
                       match="h1_native_per_request_attribution_unavailable"):
        await h1_derived_exemplar._context(
            envelope_id=exemplar.envelope_id,
            exemplar_capture_envelope_id=guided.envelope_id,
            h1_program_handle=HANDLE, identity_url=ORIGIN + "/identity",
            owner_persona_id=case.owner.persona_id,
            member_persona_id=case.member.persona_id,
        )
    snapshot.program.policy = ""

    case.jobs[1].state = SignupJobState.UNVERIFIED
    with pytest.raises(h1_derived_guided_capture.H1GuidedCaptureDenied,
                       match="h1_signup_account_truth_unverified"):
        await h1_derived_guided_capture._context(
            envelope_id=guided.envelope_id, capture_role="secure_exemplar",
            h1_program_handle=HANDLE, identity_url=ORIGIN + "/identity",
            owner_persona_id=case.owner.persona_id,
            member_persona_id=case.member.persona_id,
        )
    case.jobs[1].state = SignupJobState.VERIFIED

    guided.signup_persona_ids_by_origin = {ORIGIN: [case.owner.persona_id]}
    guided.sign()
    save_envelope(guided)
    with pytest.raises(h1_derived_exemplar.H1DerivedExemplarDenied,
                       match="h1_derived_exact_origin_or_identity_scope_invalid"):
        await h1_derived_exemplar._context(
            envelope_id=exemplar.envelope_id,
            exemplar_capture_envelope_id=guided.envelope_id,
            h1_program_handle=HANDLE, identity_url=ORIGIN + "/identity",
            owner_persona_id=case.owner.persona_id,
            member_persona_id=case.member.persona_id,
        )
