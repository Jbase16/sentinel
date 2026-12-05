"""Zero-account native readiness does not submit or reserve an H1 account."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import create_envelope
from core.foundry.h1_recaptcha_profile import RECAPTCHA_V3_SIGNUP_PROFILE
from core.foundry.h1_staged_signup import h1_signup_recipe_review_token
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.recipe_store import save_recipe
from core.server.routers import h1_signup_readiness as readiness


ORIGIN = "https://dashboard.example.test"
URL = ORIGIN + "/register"
MARKER = "h1_active_review_sha256:" + "a" * 64
USERNAME = "owned_researcher"


@pytest.fixture(autouse=True)
def _stores(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))


def _setup(monkeypatch, *, account_budget=0, policy=""):
    recipe = SignupRecipe(
        service_handle="example_signup", name="Owned signup",
        origin=ORIGIN, source="hand-written",
        provenance={
            "h1_review_marker": MARKER,
            "reviewed_url": URL,
            "h1_researcher_username": USERNAME,
            "challenge_resource_profile": RECAPTCHA_V3_SIGNUP_PROFILE,
        },
        steps=[
            RecipeStep(kind=StepKind.NAVIGATE, url=URL),
            RecipeStep(
                kind=StepKind.WAIT_FOR,
                selector={"by": "css", "value": "button[type=button]"},
            ),
            RecipeStep(
                kind=StepKind.CLICK,
                selector={"by": "css", "value": "button[type=button]"},
                metadata={"readiness_click": True},
            ),
            RecipeStep(
                kind=StepKind.WAIT_FOR,
                selector={"by": "css", "value": "input[name=email]"},
            ),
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
        ],
    )
    save_recipe(recipe)
    envelope = create_envelope(
        researcher_identity=USERNAME, target_handle="example_program",
        authorized_origins=[ORIGIN],
        authorization_basis=(
            MARKER + " " + h1_signup_recipe_review_token(recipe)
        ),
        allowed_workflows=[readiness.WORKFLOW],
        disclosure_attestation=True,
        max_accounts_per_service=account_budget,
    )
    monkeypatch.setattr(
        "core.bounty.h1_client.HackerOneClient.credential_username",
        lambda _self: USERNAME,
    )

    class Snapshot:
        target_url = URL
        target_origin = ORIGIN
        required_basis_marker = MARKER
        program = SimpleNamespace(policy=policy)

        def admit(self, _envelope):
            return SimpleNamespace(allows=lambda candidate: candidate == URL)

    def fetch(_client, *, handle, target_url):
        assert handle == "example_program" and target_url == URL
        return Snapshot()

    monkeypatch.setattr(readiness, "fetch_h1_active_snapshot", fetch)
    monkeypatch.setattr(
        "core.server.routers.h1_signup_verification.fetch_h1_active_snapshot",
        fetch,
    )
    req = readiness.H1SignupReadinessRequest(
        recipe_id=recipe.recipe_id, target_handle="example_program",
        target_url=URL, envelope_id=envelope.envelope_id,
    )
    return recipe, envelope, req


@pytest.mark.asyncio
async def test_no_submit_readiness_replays_only_credential_free_prefix(monkeypatch):
    _, _, req = _setup(monkeypatch)
    calls = []

    class Driver:
        @classmethod
        async def launch(cls, *, headless):
            calls.append(("launch", headless))
            return cls()

        async def restrict_to_origins(self, origins, **kwargs):
            calls.append(("restrict", origins, kwargs))

        def set_h1_research_username(self, username):
            calls.append(("researcher", username))

        async def navigate(self, url):
            calls.append(("navigate", url))

        async def wait_for(self, selector, timeout_s):
            calls.append(("wait", selector["value"]))

        async def click(self, selector):
            calls.append(("click", selector["value"]))

        async def current_url(self):
            return URL

        async def h1_signup_readiness_snapshot(self, expected_page_url):
            assert expected_page_url == URL
            return {
                "form_count": 1, "input_count": 3,
                "recaptcha_script_present": True,
                "recaptcha_execute_present": True,
            }

        async def close(self):
            calls.append(("close",))

    monkeypatch.setattr(readiness, "GhostNativeDriver", Driver)
    result = await readiness.observe_h1_signup_readiness_endpoint(req, _=True)
    assert result == {
        "status": "script_available", "form_present": True,
        "input_count": 3, "readiness_prefix_steps_executed": 3,
        "recaptcha_script_present": True,
        "recaptcha_execute_present": True,
        "signup_submit_clicked": False, "account_attempt_reserved": False,
    }
    assert calls == [
        ("launch", False),
        ("restrict", [ORIGIN], {
            "lockdown_mode": True,
            "challenge_resource_profile": RECAPTCHA_V3_SIGNUP_PROFILE,
            "challenge_page_url": URL,
        }),
        ("researcher", USERNAME), ("navigate", URL),
        ("wait", "button[type=button]"),
        ("click", "button[type=button]"),
        ("wait", "input[name=email]"),
        ("close",),
    ]


@pytest.mark.asyncio
@pytest.mark.parametrize("budget,policy", [
    (1, ""),
    (0, "All requests must include X-Bug-Bounty: HackerOne-username."),
])
async def test_readiness_refuses_invalid_authority_before_native_launch(
    monkeypatch, budget, policy,
):
    _, _, req = _setup(monkeypatch, account_budget=budget, policy=policy)

    class Driver:
        @classmethod
        async def launch(cls, **_kwargs):
            raise AssertionError("native launch must be refused")

    monkeypatch.setattr(readiness, "GhostNativeDriver", Driver)
    with pytest.raises(HTTPException) as refused:
        await readiness.observe_h1_signup_readiness_endpoint(req, _=True)
    assert refused.value.status_code == 409


@pytest.mark.asyncio
async def test_readiness_refuses_unmarked_or_submit_click_before_click(monkeypatch):
    recipe, _, _ = _setup(monkeypatch)
    recipe.steps[2].metadata = {}

    class Driver:
        async def wait_for(self, _selector, _timeout):
            pass

        async def click(self, _selector):
            raise AssertionError("unmarked click must not execute")

    with pytest.raises(ValueError, match="click_unreviewed"):
        await readiness._run_readiness_prefix(Driver(), recipe)
    recipe.steps[2].metadata = {"readiness_click": True, "account_creation_submit": True}
    with pytest.raises(ValueError, match="click_unreviewed"):
        await readiness._run_readiness_prefix(Driver(), recipe)


def test_readiness_route_is_mounted():
    from core.server.api import app

    assert "/v1/foundry/h1-signup-readiness/observe" in app.openapi()["paths"]
