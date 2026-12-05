"""Review and replay proof for a counted, staged H1 email-code signup."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from core.foundry.h1_staged_email_code import reviewed_h1_email_code_suffix
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.replay import (
    ChallengeResolution,
    RecipeReplayer,
    ReplayState,
)
from core.foundry.signup import SignupJob, SignupJobState


ORIGIN = "https://stage.example.test"
EMAIL = "researcher+owned@wearehackerone.com"


def _recipe() -> SignupRecipe:
    return SignupRecipe(
        service_handle="staged-h1-account", name="email code account",
        origin=ORIGIN,
        steps=[
            RecipeStep(kind=StepKind.NAVIGATE, url=ORIGIN + "/register"),
            RecipeStep(
                kind=StepKind.FILL,
                selector={"by": "css", "value": "#email"},
                value_binding="persona:email",
            ),
            RecipeStep(
                kind=StepKind.CLICK,
                selector={"by": "css", "value": "#send-code"},
                metadata={"account_creation_submit": True},
            ),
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
            RecipeStep(
                kind=StepKind.WAIT_FOR,
                selector={"by": "css", "value": "#email-code"},
            ),
            RecipeStep(
                kind=StepKind.FILL,
                selector={"by": "css", "value": "#email-code"},
                value_binding="verification:email_code",
                metadata={"email_code_confirmation_fill": True},
            ),
            RecipeStep(
                kind=StepKind.CLICK,
                selector={"by": "css", "value": "#confirm-code"},
                metadata={"email_code_confirmation_submit": True},
            ),
        ],
    )


def test_review_accepts_exact_counted_email_code_suffix():
    recipe = _recipe()
    assert reviewed_h1_email_code_suffix(recipe, 2)
    recipe.steps.insert(
        3, RecipeStep(
            kind=StepKind.NAVIGATE, url=ORIGIN + "/confirm",
            metadata={"navigation_role": "observe"},
        ),
    )
    assert reviewed_h1_email_code_suffix(recipe, 2)


@pytest.mark.parametrize("change", [
    lambda r: r.steps.insert(4, RecipeStep(
        kind=StepKind.CLICK,
        selector={"by": "css", "value": "#extra"},
    )),
    lambda r: r.steps[4].metadata.clear(),
    lambda r: setattr(r.steps[4], "selector", {"by": "css", "value": "body"}),
    lambda r: setattr(r.steps[4], "extract_mode", "value"),
    lambda r: setattr(r.steps[6], "value_binding", "literal:123456"),
    lambda r: r.steps[6].metadata.clear(),
    lambda r: r.steps[7].metadata.clear(),
    lambda r: r.steps[7].metadata.update({"email_code_confirmation_submit": False}),
    lambda r: r.steps.insert(3, RecipeStep(
        kind=StepKind.NAVIGATE, url=ORIGIN + "/confirm",
    )),
    lambda r: r.steps.insert(5, RecipeStep(
        kind=StepKind.FILL,
        selector={"by": "css", "value": "#other"},
        value_binding="literal:mutation",
    )),
])
def test_review_rejects_unmarked_or_ambiguous_post_submit_step(change):
    recipe = _recipe()
    change(recipe)
    assert not reviewed_h1_email_code_suffix(recipe, 2)


class _Driver:
    def __init__(self, observed_email: str):
        self.observed_email = observed_email
        self.calls: list[tuple[str, str]] = []
        self.url = ORIGIN + "/register"

    async def navigate(self, url):
        self.url = url
        self.calls.append(("navigate", url))

    async def fill(self, selector, value):
        self.calls.append(("fill", selector["value"]))

    async def click(self, selector):
        self.calls.append(("click", selector["value"]))
        if selector["value"] == "#send-code":
            self.url = ORIGIN + "/confirm"

    async def wait_for(self, selector, timeout_s):
        self.calls.append(("wait", selector["value"]))

    async def extract(self, selector, mode):
        self.calls.append(("extract", selector["value"]))
        return self.observed_email

    async def screenshot(self):
        return b""

    async def current_url(self):
        return self.url


async def _replay(observed_email: str):
    driver = _Driver(observed_email)
    submit_indices = []
    challenges = []

    async def submit(index):
        submit_indices.append(index)

    async def code(challenge):
        challenges.append(challenge.kind.value)
        return ChallengeResolution(
            challenge_id=challenge.challenge_id,
            resolved=True, extracted_value="synthetic-code",
        )

    persona = SimpleNamespace(
        persona_id="a" * 32,
        as_binding_dict=lambda: {"email": EMAIL},
    )
    outcome = await RecipeReplayer(driver).run(
        _recipe(), persona, challenge_handler=code,
        audit_account_creation=False, on_account_creation_submit=submit,
    )
    return outcome, driver.calls, submit_indices, challenges


def test_replay_asserts_email_before_code_or_confirmation_click():
    outcome, calls, submitted, challenges = asyncio.run(_replay(EMAIL))
    assert outcome.state is ReplayState.COMPLETED
    assert submitted == [2]
    assert challenges == ["email_code"]
    assert calls.index(("extract", "#confirmation-email")) < calls.index(
        ("fill", "#email-code")
    ) < calls.index(("click", "#confirm-code"))
    assert "confirmation_email" not in outcome.extracted
    job = SignupJob(
        job_id="b" * 32, recipe_id=outcome.recipe_id,
        persona_id=outcome.persona_id, service_handle=outcome.service_handle,
        state=SignupJobState.UNVERIFIED, _outcome=outcome,
    )
    assert "synthetic-code" not in str(job.to_dict())


def test_replay_email_mismatch_stops_before_code_or_confirmation_click():
    outcome, calls, submitted, challenges = asyncio.run(
        _replay("other+owned@wearehackerone.com")
    )
    assert outcome.state is ReplayState.FAILED
    assert outcome.error == "RecipeReplayError: step 4 confirmation email differs from persona"
    assert submitted == [2]
    assert challenges == []
    assert ("fill", "#email-code") not in calls
    assert ("click", "#confirm-code") not in calls
