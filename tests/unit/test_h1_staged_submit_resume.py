"""A counted pre-click bridge failure may continue in its original H1 window once."""

from __future__ import annotations

import hashlib
import json
import os
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import create_envelope
from core.foundry.h1_pending_signup_receipt import save_pending_h1_receipt
from core.foundry.h1_staged_signup import h1_signup_recipe_review_token
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.recipe_store import save_recipe
from core.foundry.replay import ChallengeResolution
from core.foundry.signup import SignupJob, SignupJobState, SignupOrchestrator
from core.foundry.vault import PersonaVault
from core.server.routers import h1_staged_submit_resume as resume_router


ORIGIN = "https://stage.example.test"
SIGNUP_URL = ORIGIN + "/register"
MARKER = "h1_active_review_sha256:" + "a" * 64
USERNAME = "owned_researcher"
PRECLICK_ERROR = (
    "DriverCommandError: Node execution failed: No active browser session"
)


@pytest.fixture(autouse=True)
def _private_foundry(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    monkeypatch.setenv("SENTINELFORGE_H1_PENDING_STORE", str(tmp_path / "pending"))


def _setup(tmp_path):
    vault = PersonaVault()
    persona = vault.add_persona(
        label="Owned H1 account",
        email=f"{USERNAME}+account@wearehackerone.com",
        password="synthetic-test-password",
    )
    recipe = SignupRecipe(
        service_handle="example_staged_signup", name="Reviewed staged signup",
        origin=ORIGIN,
        steps=[
            RecipeStep(kind=StepKind.NAVIGATE, url=SIGNUP_URL),
            RecipeStep(
                kind=StepKind.FILL,
                selector={"by": "css", "value": "input[name=email]"},
                value_binding="persona:email",
            ),
            RecipeStep(
                kind=StepKind.CLICK,
                selector={"by": "css", "value": "button[type=submit]"},
                metadata={"account_creation_submit": True},
            ),
            RecipeStep(
                kind=StepKind.WAIT_FOR,
                selector={"by": "css", "value": "h2 strong"},
            ),
            RecipeStep(
                kind=StepKind.EXTRACT,
                selector={"by": "css", "value": "h2 strong"},
                extract_as="confirmation_email", extract_mode="text",
                metadata={"assert_persona_email": True},
            ),
            RecipeStep(
                kind=StepKind.WAIT_FOR,
                selector={"by": "css", "value": "input[name=key]"},
            ),
            RecipeStep(
                kind=StepKind.FILL,
                selector={"by": "css", "value": "input[name=key]"},
                value_binding="verification:email_code",
                metadata={"email_code_confirmation_fill": True},
            ),
            RecipeStep(
                kind=StepKind.CLICK,
                selector={"by": "css", "value": "form button[type=submit]"},
                metadata={"email_code_confirmation_submit": True},
            ),
        ],
        provenance={
            "h1_review_marker": MARKER,
            "reviewed_url": SIGNUP_URL,
            "h1_researcher_username": USERNAME,
        },
    )
    save_recipe(recipe)
    envelope = create_envelope(
        researcher_identity=USERNAME, target_handle="example",
        authorized_origins=[ORIGIN],
        authorization_basis=f"{MARKER} {h1_signup_recipe_review_token(recipe)}",
        allowed_workflows=[recipe.service_handle],
        signup_persona_ids_by_origin={ORIGIN: [persona.persona_id]},
        signup_recipe_ids_by_origin={ORIGIN: recipe.recipe_id},
        disclosure_attestation=True, max_accounts_per_service=1,
    )
    attempt = vault.reserve_h1_signup_attempt(
        persona_id=persona.persona_id,
        service_handle=recipe.service_handle,
        recipe_id=recipe.recipe_id,
        max_attempts=1, window_seconds=30 * 86400,
    )
    submitted = vault.transition_h1_signup_attempt(
        attempt_id=attempt.record_id,
        service_handle=recipe.service_handle,
        persona_id=persona.persona_id,
        recipe_id=recipe.recipe_id,
        outcome="submitted_unverified",
        evidence_ref=vault._h1_attempt_evidence(attempt.record_id, "submit", 1),
    )
    job = SignupJob(
        job_id="a" * 32, recipe_id=recipe.recipe_id,
        persona_id=persona.persona_id, service_handle=recipe.service_handle,
        state=SignupJobState.UNVERIFIED, envelope_id=envelope.envelope_id,
        native_session_id="native-session", h1_attempt_id=attempt.record_id,
        pending_window_id="b" * 32, h1_review_marker=MARKER,
        h1_recipe_token=h1_signup_recipe_review_token(recipe),
        h1_envelope_signature=envelope.attestation_signature,
        h1_persona_email_hash=hashlib.sha256(
            persona.email.strip().casefold().encode(),
        ).hexdigest(),
        h1_target_origin=ORIGIN, h1_target_handle="example",
        h1_submit_at=submitted.created_at, h1_resumed_from_receipt=True,
    )
    save_pending_h1_receipt(job)
    status = {
        "job_id": job.job_id, "h1_attempt_id": job.h1_attempt_id,
        "recipe_id": job.recipe_id, "persona_id": job.persona_id,
        "service_handle": job.service_handle, "envelope_id": job.envelope_id,
        "native_session_id": job.native_session_id,
        "pending_window_id": job.pending_window_id,
        "state": "unverified", "replay_state": "failed",
        "steps_executed": 2, "error": PRECLICK_ERROR,
        "audit_outcomes": ["reserved", "submitted_unverified"],
        "created_at": submitted.created_at - 1,
        "finished_at": submitted.created_at + 1,
    }
    path = tmp_path / "preclick-private.json"
    path.write_text(json.dumps(status))
    os.chmod(path, 0o600)
    return vault, persona, recipe, job, path


def _stub_runtime(monkeypatch, vault, persona, job):
    orch = SignupOrchestrator(vault=vault)
    monkeypatch.setattr(resume_router, "get_orchestrator", lambda: orch)
    monkeypatch.setattr(
        resume_router, "HackerOneClient",
        lambda: SimpleNamespace(credential_username=lambda: USERNAME),
    )

    class Snapshot:
        target_origin = ORIGIN
        target_url = SIGNUP_URL
        required_basis_marker = MARKER
        program = SimpleNamespace(policy="")

        def admit(self, _envelope):
            return SimpleNamespace(allows=lambda url: url == SIGNUP_URL)

    monkeypatch.setattr(
        resume_router, "fetch_h1_active_snapshot",
        lambda *_args, **_kwargs: Snapshot(),
    )

    async def pending_resume(_req, _token):
        orch.register_h1_resumed_job(job)
        return job.to_dict()

    monkeypatch.setattr(
        resume_router, "resume_h1_pending_signup_endpoint", pending_resume,
    )

    async def binding(_pending_id):
        return SimpleNamespace(
            session_id=job.native_session_id, current_url=SIGNUP_URL,
        )

    monkeypatch.setattr(resume_router, "persona_session_binding", binding)

    async def command(payload, *, timeout):
        assert payload["command"] == "h1_signup_page_diagnostic"
        return {
            "form_count": 1, "email_input_count": 1,
            "password_input_count": 1,
            "visible_error_category": "none",
            "verification_prompt_visible": False,
        }

    monkeypatch.setattr(resume_router.node_manager, "send_command", command)
    calls = []

    class Driver:
        async def click(self, selector):
            calls.append(("click", selector["value"]))

        async def wait_for(self, selector, timeout_s):
            calls.append(("wait", selector["value"]))

        async def extract(self, selector, mode):
            calls.append(("extract", selector["value"]))
            return persona.email

        async def fill(self, selector, value):
            calls.append(("fill", selector["value"]))

        async def current_url(self):
            return ORIGIN + "/confirm"

        async def screenshot(self):
            return b""

    async def adopt(session_id, pending_id):
        calls.append(("adopt", session_id, pending_id))
        return Driver()

    monkeypatch.setattr(
        resume_router.GhostNativeDriver, "from_pending_window", adopt,
    )

    async def resolve(challenge):
        calls.append(("challenge", challenge.needs_value_for))
        return ChallengeResolution(
            challenge_id=challenge.challenge_id, resolved=True,
            extracted_value="123456",
        )

    monkeypatch.setattr(
        orch, "_get_bus",
        lambda: SimpleNamespace(as_handler=lambda: resolve),
    )
    return orch, calls


@pytest.mark.asyncio
async def test_private_preclick_failure_continues_original_attempt_once(
    monkeypatch, tmp_path,
):
    vault, persona, recipe, job, path = _setup(tmp_path)
    orch, calls = _stub_runtime(monkeypatch, vault, persona, job)
    request = resume_router.H1StagedSubmitResumeRequest(
        job_id=job.job_id, status_filename=path.name,
    )
    started = await resume_router.resume_h1_staged_submit_endpoint(request, True)
    assert started["state"] == "running"
    await orch._tasks[job.job_id]
    assert job.state is SignupJobState.UNVERIFIED
    assert job.error is None
    assert job._outcome.steps_executed == len(recipe.steps)
    assert [item[0] for item in calls] == [
        "adopt", "click", "wait", "extract", "wait", "challenge",
        "fill", "click",
    ]
    assert [r.outcome for r in vault.audit_records(persona_id=persona.persona_id)] == [
        "reserved", "submitted_unverified",
    ]
    assert (tmp_path / "h1_staged_submit_claims" / f"job-{job.job_id}.claim").exists()
    with pytest.raises(HTTPException) as duplicate:
        await resume_router.resume_h1_staged_submit_endpoint(request, True)
    assert duplicate.value.status_code == 409


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [
    lambda status: status.update(error="some other failure"),
    lambda status: status.update(steps_executed=3),
    lambda status: status.update(native_session_id="different-session"),
])
async def test_preclick_status_mismatch_refuses_before_native_action(
    monkeypatch, tmp_path, change,
):
    vault, persona, _, job, path = _setup(tmp_path)
    status = json.loads(path.read_text())
    change(status)
    path.write_text(json.dumps(status))
    orch, calls = _stub_runtime(monkeypatch, vault, persona, job)
    request = resume_router.H1StagedSubmitResumeRequest(
        job_id=job.job_id, status_filename=path.name,
    )
    with pytest.raises(HTTPException) as refused:
        await resume_router.resume_h1_staged_submit_endpoint(request, True)
    assert refused.value.status_code == 409
    assert orch.get_job(job.job_id) is None
    assert calls == []
    assert not (tmp_path / "h1_staged_submit_claims").exists()


@pytest.mark.asyncio
async def test_current_h1_review_change_refuses_before_claim_or_click(
    monkeypatch, tmp_path,
):
    vault, persona, _, job, path = _setup(tmp_path)
    _, calls = _stub_runtime(monkeypatch, vault, persona, job)

    class ChangedSnapshot:
        target_origin = ORIGIN
        target_url = SIGNUP_URL
        required_basis_marker = "h1_active_review_sha256:" + "c" * 64
        program = SimpleNamespace(policy="")

        def admit(self, _envelope):
            return SimpleNamespace(allows=lambda _url: True)

    monkeypatch.setattr(
        resume_router, "fetch_h1_active_snapshot",
        lambda *_args, **_kwargs: ChangedSnapshot(),
    )
    with pytest.raises(HTTPException) as refused:
        await resume_router.resume_h1_staged_submit_endpoint(
            resume_router.H1StagedSubmitResumeRequest(
                job_id=job.job_id, status_filename=path.name,
            ), True,
        )
    assert refused.value.status_code == 409
    assert calls == []
    assert not (tmp_path / "h1_staged_submit_claims").exists()


@pytest.mark.asyncio
async def test_changed_pending_native_session_refuses_before_claim_or_click(
    monkeypatch, tmp_path,
):
    vault, persona, _, job, path = _setup(tmp_path)
    _, calls = _stub_runtime(monkeypatch, vault, persona, job)

    async def changed_binding(_pending_id):
        return SimpleNamespace(
            session_id="another-native-session", current_url=SIGNUP_URL,
        )

    monkeypatch.setattr(
        resume_router, "persona_session_binding", changed_binding,
    )
    with pytest.raises(HTTPException) as refused:
        await resume_router.resume_h1_staged_submit_endpoint(
            resume_router.H1StagedSubmitResumeRequest(
                job_id=job.job_id, status_filename=path.name,
            ), True,
        )
    assert refused.value.status_code == 409
    assert calls == []
    assert not (tmp_path / "h1_staged_submit_claims").exists()
