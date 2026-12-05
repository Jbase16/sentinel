"""Hermetic production-caller proof for a reviewed, staged email-code signup.

The first click in this fixture only requests a code. The account-creation
dispatch is the final click; a target whose first click may create an account
needs a different reviewed H1 accounting contract.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import create_envelope
from core.foundry.challenges import _reset_bus_for_tests, get_challenge_bus
from core.foundry.h1_staged_signup import h1_signup_recipe_review_token
from core.foundry.h1_pending_signup_receipt import load_pending_h1_receipt
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.recipe_store import save_recipe
from core.foundry.recipe_store import load_recipe
from core.foundry.signup import SignupJobState, _reset_orchestrator_for_tests
from core.foundry.vault import PersonaVault
from core.server.routers.foundry import (
    ResolveChallengeRequest,
    StartSignupRequest,
    list_challenges_endpoint,
    resolve_challenge_endpoint,
    start_signup_endpoint,
)
from core.server.routers import h1_signup_verification as verify_router


ORIGIN = "https://stage.example.test"
SIGNUP_URL = ORIGIN + "/signup"
CODE_URL = ORIGIN + "/confirm-email"
MARKER = "h1_active_review_sha256:" + "a" * 64
USERNAME = "researcher"
WORKFLOW = "staged_email_signup"


class _Driver:
    def __init__(self):
        self.session_id = "synthetic-native-session"
        self.url = ""
        self.observed_email = f"{USERNAME}+alice@wearehackerone.com"
        self.calls: list[tuple] = []

    async def restrict_to_origins(self, origins, *, lockdown_mode=False):
        self.calls.append(("restrict", tuple(origins), lockdown_mode))

    def set_h1_research_username(self, username):
        self.calls.append(("header_username", username))

    async def navigate(self, url):
        self.url = url
        self.calls.append(("navigate", url))

    async def wait_for(self, selector, timeout_s):
        self.calls.append(("wait_for", selector["value"]))

    async def fill(self, selector, value):
        self.calls.append(("fill", selector["value"], value))

    async def click(self, selector):
        self.calls.append(("click", selector["value"]))
        if selector["value"] == "#send-code":
            self.url = CODE_URL

    async def screenshot(self):
        return b"synthetic-image"

    async def current_url(self):
        return self.url

    async def extract(self, selector, mode):
        self.calls.append(("extract", selector["value"], mode))
        return self.observed_email

    async def retain_for_persona(self, persona_id, *, pending_verification=False):
        self.calls.append(("retain", persona_id, pending_verification))

    async def close(self):
        self.calls.append(("close",))


@pytest.fixture(autouse=True)
def _isolated_foundry(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    _reset_bus_for_tests()
    yield
    _reset_bus_for_tests()


def _recipe(*, first_click_marked=False, reviewed_staged=False):
    if reviewed_staged and not first_click_marked:
        raise ValueError("reviewed staging requires first submit accounting")
    post_submit = [
        RecipeStep(
            kind=StepKind.NAVIGATE, url=CODE_URL,
            metadata={"navigation_role": "observe"},
        ),
    ]
    if reviewed_staged:
        post_submit.extend([
            RecipeStep(
                kind=StepKind.WAIT_FOR,
                selector={"by": "css", "value": "#confirmation-email"},
            ),
            RecipeStep(
                kind=StepKind.EXTRACT,
                selector={"by": "css", "value": "#confirmation-email"},
                extract_as="confirmation_email", extract_mode="text",
                metadata={"assert_persona_email": True},
            ),
        ])
    post_submit.extend([
        RecipeStep(
            kind=StepKind.WAIT_FOR,
            selector={"by": "css", "value": "#email-code"},
        ),
        RecipeStep(
            kind=StepKind.FILL,
            selector={"by": "css", "value": "#email-code"},
            value_binding="verification:email_code",
            metadata=(
                {"email_code_confirmation_fill": True}
                if reviewed_staged else {}
            ),
        ),
        RecipeStep(
            kind=StepKind.CLICK,
            selector={"by": "css", "value": "#confirm-code"},
            metadata=(
                {"email_code_confirmation_submit": True}
                if reviewed_staged else {}
                if first_click_marked else {"account_creation_submit": True}
            ),
        ),
    ])
    recipe = SignupRecipe(
        service_handle=WORKFLOW,
        name="Reviewed staged email code fixture",
        origin=ORIGIN,
        source="hand-written",
        provenance={
            "h1_review_marker": MARKER,
            "reviewed_url": SIGNUP_URL,
            "h1_researcher_username": USERNAME,
        },
        steps=[
            RecipeStep(kind=StepKind.NAVIGATE, url=SIGNUP_URL),
            RecipeStep(
                kind=StepKind.FILL,
                selector={"by": "css", "value": "#email"},
                value_binding="persona:email",
            ),
            RecipeStep(
                kind=StepKind.CLICK,
                selector={"by": "css", "value": "#send-code"},
                metadata={"account_creation_submit": True} if first_click_marked else {},
            ),
            *post_submit,
        ],
    )
    save_recipe(recipe)
    return recipe


def _setup(monkeypatch, *, first_click_marked=False, reviewed_staged=False):
    vault = PersonaVault()
    persona = vault.add_persona(
        label="Synthetic Alice", email=f"{USERNAME}+alice@wearehackerone.com",
    )
    recipe = _recipe(
        first_click_marked=first_click_marked,
        reviewed_staged=reviewed_staged,
    )
    envelope = create_envelope(
        researcher_identity=USERNAME,
        target_handle="synthetic_program",
        authorized_origins=[ORIGIN],
        authorization_basis=(
            f"Owned hermetic H1 fixture {MARKER} "
            f"{h1_signup_recipe_review_token(recipe)}"
        ),
        allowed_workflows=[WORKFLOW],
        signup_persona_ids_by_origin={ORIGIN: [persona.persona_id]},
        signup_recipe_ids_by_origin={ORIGIN: recipe.recipe_id},
        disclosure_attestation=True,
        max_accounts_per_service=1,
    )

    class _Admission:
        def allows(self, url):
            return url in {SIGNUP_URL, CODE_URL}

    class _Snapshot:
        program = SimpleNamespace(policy="")
        target_origin = ORIGIN
        target_url = SIGNUP_URL
        required_basis_marker = MARKER

        def admit(self, reviewed_envelope):
            assert reviewed_envelope.envelope_id == envelope.envelope_id
            return _Admission()

    monkeypatch.setattr(
        "core.bounty.h1_client.HackerOneClient.credential_username",
        lambda self: USERNAME,
    )
    monkeypatch.setattr(
        "core.bounty.h1_active_admission.fetch_h1_active_snapshot",
        lambda _client, *, handle, target_url: (
            _Snapshot() if (handle, target_url) == ("synthetic_program", SIGNUP_URL)
            else pytest.fail("unexpected H1 target")
        ),
    )
    driver = _Driver()

    async def driver_factory():
        return driver

    bus = get_challenge_bus(default_timeout_s=5.0)
    orchestrator = _reset_orchestrator_for_tests(
        driver_factory=driver_factory, bus=bus, vault=vault,
    )
    request = StartSignupRequest(
        recipe_id=recipe.recipe_id,
        persona_id=persona.persona_id,
        envelope_id=envelope.envelope_id,
    )
    return request, vault, driver, orchestrator


async def _pending_code_challenge():
    for _ in range(200):
        pending = await list_challenges_endpoint(_=True)
        if pending:
            return pending[0]
        await asyncio.sleep(0.001)
    pytest.fail("email code challenge did not appear")


def test_reviewed_staged_email_code_signup_uses_real_route_and_waits_for_code(monkeypatch):
    request, vault, driver, orchestrator = _setup(monkeypatch)

    async def scenario():
        started = await start_signup_endpoint(request, _=True)
        pending = await _pending_code_challenge()
        assert pending["kind"] == "email_code"
        assert pending["needs_value_for"] == "verification:email_code"
        assert ("click", "#send-code") in driver.calls
        assert ("click", "#confirm-code") not in driver.calls
        assert [r.outcome for r in vault.audit_records(service_handle=WORKFLOW)] == [
            "reserved"
        ]
        with pytest.raises(HTTPException) as empty:
            await resolve_challenge_endpoint(
                pending["challenge_id"],
                ResolveChallengeRequest(resolved=True, extracted_value=""),
                _=True,
            )
        assert empty.value.status_code == 422
        assert len(await list_challenges_endpoint(_=True)) == 1
        assert ("click", "#confirm-code") not in driver.calls
        await resolve_challenge_endpoint(
            pending["challenge_id"],
            ResolveChallengeRequest(resolved=True, extracted_value="123456"),
            _=True,
        )
        job = await orchestrator.wait_for_job(started["job_id"], timeout_seconds=2.0)
        return job

    job = asyncio.run(scenario())
    assert job.state is SignupJobState.UNVERIFIED
    assert ("fill", "#email-code", "123456") in driver.calls
    assert ("click", "#confirm-code") in driver.calls
    assert any(call[0] == "retain" and call[2] is True for call in driver.calls)
    assert [r.outcome for r in vault.audit_records(service_handle=WORKFLOW)] == [
        "reserved", "submitted_unverified"
    ]
    assert vault.active_account_successes(service_handle=WORKFLOW) == []


def test_counted_first_submit_retains_window_during_email_code_handoff(monkeypatch):
    request, vault, driver, orchestrator = _setup(
        monkeypatch, first_click_marked=True, reviewed_staged=True,
    )

    async def scenario():
        started = await start_signup_endpoint(request, _=True)
        pending = await _pending_code_challenge()
        job = orchestrator.get_job(started["job_id"])
        receipt = load_pending_h1_receipt(job.job_id)
        assert job.state is SignupJobState.RUNNING
        assert job.pending_window_id
        assert receipt["pending_window_id"] == job.pending_window_id
        assert receipt["attempt_id"] == job.h1_attempt_id
        assert [r.outcome for r in vault.audit_records(service_handle=WORKFLOW)] == [
            "reserved", "submitted_unverified",
        ]
        assert ("click", "#send-code") in driver.calls
        assert ("click", "#confirm-code") not in driver.calls
        await resolve_challenge_endpoint(
            pending["challenge_id"],
            ResolveChallengeRequest(resolved=True, extracted_value="123456"),
            _=True,
        )
        return await orchestrator.wait_for_job(started["job_id"], timeout_seconds=2.0)

    job = asyncio.run(scenario())
    assert job.state is SignupJobState.UNVERIFIED
    assert ("fill", "#email-code", "123456") in driver.calls
    assert ("click", "#confirm-code") in driver.calls
    assert sum(call[0] == "retain" for call in driver.calls) == 1
    assert [r.outcome for r in vault.audit_records(service_handle=WORKFLOW)] == [
        "reserved", "submitted_unverified",
    ]
    assert vault.active_account_successes(service_handle=WORKFLOW) == []
    assert "123456" not in str(job.to_dict())


def test_staged_email_code_recipe_review_returns_exact_signed_token(monkeypatch):
    request, _, _, _ = _setup(
        monkeypatch, first_click_marked=True, reviewed_staged=True,
    )
    recipe = load_recipe(request.recipe_id)

    class Snapshot:
        target_origin = ORIGIN
        target_url = SIGNUP_URL
        required_basis_marker = MARKER

    monkeypatch.setattr(
        verify_router, "HackerOneClient",
        lambda: SimpleNamespace(credential_username=lambda: USERNAME),
    )
    monkeypatch.setattr(
        verify_router, "fetch_h1_active_snapshot",
        lambda _client, *, handle, target_url: Snapshot(),
    )
    reviewed = asyncio.run(verify_router.review_h1_signup_recipe_endpoint(
        recipe.recipe_id,
        verify_router.H1SignupRecipeReviewRequest(
            target_handle="synthetic_program",
        ),
        _=True,
    ))
    assert reviewed["recipe_token"] == h1_signup_recipe_review_token(recipe)
    assert reviewed["review_marker"] == MARKER


def test_counted_first_submit_refuses_wrong_confirmation_email_before_code(monkeypatch):
    request, vault, driver, orchestrator = _setup(
        monkeypatch, first_click_marked=True, reviewed_staged=True,
    )
    driver.observed_email = "another+alias@wearehackerone.com"

    async def scenario():
        started = await start_signup_endpoint(request, _=True)
        return await orchestrator.wait_for_job(started["job_id"], timeout_seconds=2.0)

    job = asyncio.run(scenario())
    assert job.state is SignupJobState.UNVERIFIED
    assert job.error and "confirmation email differs from persona" in job.error
    assert ("click", "#send-code") in driver.calls
    assert ("fill", "#email-code", "123456") not in driver.calls
    assert ("click", "#confirm-code") not in driver.calls
    assert [r.outcome for r in vault.audit_records(service_handle=WORKFLOW)] == [
        "reserved", "submitted_unverified",
    ]
    assert vault.active_account_successes(service_handle=WORKFLOW) == []


def test_review_rejects_code_entry_after_marked_account_submit(monkeypatch):
    request, vault, driver, _orchestrator = _setup(
        monkeypatch, first_click_marked=True,
    )

    with pytest.raises(HTTPException) as rejected:
        asyncio.run(start_signup_endpoint(request, _=True))

    assert rejected.value.status_code == 409
    assert driver.calls == []
    assert vault.audit_records(service_handle=WORKFLOW) == []
