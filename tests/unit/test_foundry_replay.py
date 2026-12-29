"""
Phase 7-PF3 tests for core/foundry/replay.py.

The replay engine drives a recipe with a persona, handing anti-bot
walls to a challenge_handler. Tests use a MockDriver (records calls,
returns scripted values) and scripted challenge handlers — no real
browser, no network.

Coverage:
  * Happy path: a recipe with FILL/CLICK/EXTRACT runs to COMPLETED,
    persona values + generated values land in the right fills.
  * CHALLENGE steps emit a Challenge and await the handler; resolved
    → continue, unresolved → ABORTED.
  * verification: FILL bindings emit a challenge and use the human's
    extracted_value as the fill.
  * Scope gate: NAVIGATE off-origin is refused (FAILED).
  * Persona missing a required field → fail-fast before any driver call.
  * Rate-limit gate: a vault at-cap refuses before any driver call.
  * Audit: success/aborted/failed recorded when a vault is present.
"""
from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

import pytest

from core.foundry.recipe import (
    ChallengeKind,
    RecipeStep,
    SignupRecipe,
    StepKind,
)
from core.foundry.replay import (
    Challenge,
    ChallengeResolution,
    RecipeReplayer,
    ReplayState,
)
from core.foundry.vault import PersonaVault, ResearchPersona


def _run(coro):
    return asyncio.run(coro)


# ───────────────────────── mock driver ─────────────────────────


class MockDriver:
    """Records every driver call; returns scripted extract values."""

    def __init__(self, extract_values: Optional[Dict[str, str]] = None,
                 current_url: str = "https://staging.airtable.com/signup"):
        self.calls: List[Dict[str, Any]] = []
        self._extracts = extract_values or {}
        self._url = current_url

    async def navigate(self, url):
        self.calls.append({"op": "navigate", "url": url})
        self._url = url

    async def fill(self, selector, value):
        self.calls.append({"op": "fill", "selector": selector, "value": value})

    async def click(self, selector):
        self.calls.append({"op": "click", "selector": selector})

    async def wait_for(self, selector, timeout_s):
        self.calls.append({"op": "wait_for", "selector": selector})

    async def extract(self, selector, mode):
        self.calls.append({"op": "extract", "selector": selector, "mode": mode})
        # Key extracts by the selector's value for scripting.
        key = selector.get("value", "")
        return self._extracts.get(key, "extracted-default")

    async def screenshot(self):
        return b"fake-png-bytes"

    async def current_url(self):
        return self._url

    def fills(self):
        return [c for c in self.calls if c["op"] == "fill"]


def _persona():
    return ResearchPersona(
        persona_id="p1", label="alice", email="alice@research.example",
        password="explicit-pw", first_name="Alice", last_name="R",
    )


def _recipe_simple():
    return SignupRecipe(
        service_handle="airtable", name="signup",
        origin="https://staging.airtable.com",
        steps=[
            RecipeStep(kind=StepKind.NAVIGATE, url="https://staging.airtable.com/signup"),
            RecipeStep(
                kind=StepKind.FILL, label="email",
                selector={"by": "name", "value": "email"},
                value_binding="persona:email",
            ),
            RecipeStep(
                kind=StepKind.FILL, label="password",
                selector={"by": "name", "value": "password"},
                value_binding="generated:password",
            ),
            RecipeStep(
                kind=StepKind.CLICK, label="submit",
                selector={"by": "css", "value": "button[type=submit]"},
            ),
            RecipeStep(
                kind=StepKind.EXTRACT, label="token",
                selector={"by": "css", "value": ".api-token"},
                extract_as="api_token",
            ),
        ],
    )


async def _never_called_handler(challenge):
    raise AssertionError("challenge_handler should NOT be called for this recipe")


# ───────────────────────── happy path ─────────────────────────


class TestHappyPath:
    def test_simple_recipe_completes(self):
        driver = MockDriver(extract_values={".api-token": "tok-XYZ"})
        replayer = RecipeReplayer(driver)
        outcome = _run(replayer.run(
            _recipe_simple(), _persona(),
            challenge_handler=_never_called_handler,
        ))
        assert outcome.state is ReplayState.COMPLETED
        assert outcome.succeeded
        assert outcome.steps_executed == 5
        assert outcome.challenges_encountered == 0
        # The extracted token came through.
        assert outcome.extracted["api_token"] == "tok-XYZ"

    def test_persona_value_lands_in_fill(self):
        driver = MockDriver()
        replayer = RecipeReplayer(driver)
        _run(replayer.run(_recipe_simple(), _persona(),
                          challenge_handler=_never_called_handler))
        fills = driver.fills()
        # First fill is email → persona's email.
        assert fills[0]["value"] == "alice@research.example"
        # Second is generated password → 20 chars, not the persona's.
        assert len(fills[1]["value"]) == 20
        assert fills[1]["value"] != "explicit-pw"


# ───────────────────────── challenges ─────────────────────────


class TestChallenges:
    def test_challenge_emitted_and_resolved(self):
        recipe = _recipe_simple()
        # Insert a CAPTCHA challenge before submit.
        recipe.steps.insert(3, RecipeStep(
            kind=StepKind.CHALLENGE, label="captcha",
            challenge_kind=ChallengeKind.CAPTCHA,
        ))
        seen: List[Challenge] = []

        async def handler(ch):
            seen.append(ch)
            return ChallengeResolution(challenge_id=ch.challenge_id, resolved=True)

        driver = MockDriver()
        outcome = _run(RecipeReplayer(driver).run(
            recipe, _persona(), challenge_handler=handler,
        ))
        assert outcome.state is ReplayState.COMPLETED
        assert outcome.challenges_encountered == 1
        # The challenge carried context.
        assert len(seen) == 1
        assert seen[0].kind is ChallengeKind.CAPTCHA
        assert seen[0].screenshot_b64 is not None  # screenshot captured
        assert seen[0].service_handle == "airtable"

    def test_unresolved_challenge_aborts(self):
        recipe = _recipe_simple()
        recipe.steps.insert(3, RecipeStep(
            kind=StepKind.CHALLENGE, challenge_kind=ChallengeKind.CAPTCHA,
        ))

        async def handler(ch):
            return ChallengeResolution(challenge_id=ch.challenge_id, resolved=False)

        outcome = _run(RecipeReplayer(MockDriver()).run(
            recipe, _persona(), challenge_handler=handler,
        ))
        assert outcome.state is ReplayState.ABORTED
        assert not outcome.succeeded

    def test_verification_fill_uses_human_value(self):
        # A FILL bound to verification:email_code emits a challenge; the
        # human supplies the code, which becomes the fill value.
        recipe = SignupRecipe(
            service_handle="airtable", name="verify",
            origin="https://staging.airtable.com",
            steps=[
                RecipeStep(kind=StepKind.NAVIGATE, url="https://staging.airtable.com/v"),
                RecipeStep(
                    kind=StepKind.FILL, label="enter code",
                    selector={"by": "name", "value": "code"},
                    value_binding="verification:email_code",
                ),
            ],
        )

        async def handler(ch):
            assert ch.kind is ChallengeKind.EMAIL_CODE
            assert ch.needs_value_for == "verification:email_code"
            return ChallengeResolution(
                challenge_id=ch.challenge_id, resolved=True,
                extracted_value="123456",
            )

        driver = MockDriver()
        outcome = _run(RecipeReplayer(driver).run(
            recipe, _persona(), challenge_handler=handler,
        ))
        assert outcome.state is ReplayState.COMPLETED
        # The code the human supplied landed in the fill.
        assert driver.fills()[0]["value"] == "123456"

    def test_verification_fill_unresolved_aborts(self):
        recipe = SignupRecipe(
            service_handle="airtable", name="verify",
            origin="https://staging.airtable.com",
            steps=[
                RecipeStep(
                    kind=StepKind.FILL,
                    selector={"by": "name", "value": "code"},
                    value_binding="verification:email_code",
                ),
            ],
        )

        async def handler(ch):
            return ChallengeResolution(challenge_id=ch.challenge_id, resolved=False)

        outcome = _run(RecipeReplayer(MockDriver()).run(
            recipe, _persona(), challenge_handler=handler,
        ))
        assert outcome.state is ReplayState.ABORTED

    def test_standalone_email_code_handoff_fills_legacy_redacted_field(self):
        recipe = SignupRecipe(
            service_handle="sentinel-lab", name="legacy verify",
            origin="https://app.sentinel-lab.test",
            steps=[
                RecipeStep(
                    kind=StepKind.NAVIGATE,
                    url="https://app.sentinel-lab.test/verify",
                ),
                RecipeStep(
                    kind=StepKind.CHALLENGE,
                    challenge_kind=ChallengeKind.EMAIL_CODE,
                    metadata={"boundary_url": "https://app.sentinel-lab.test/verify"},
                ),
                RecipeStep(
                    kind=StepKind.FILL,
                    selector={"by": "css", "value": "input#fld-code"},
                    value_binding="literal:REVIEW_THIS_FIELD",
                    semantic_key="unknown",
                    metadata={"inferred_from": "code one-time-code"},
                ),
            ],
        )

        async def handler(ch):
            assert ch.needs_value_for == "verification:email_code"
            return ChallengeResolution(
                challenge_id=ch.challenge_id,
                resolved=True,
                extracted_value="654321",
            )

        driver = MockDriver(current_url="https://app.sentinel-lab.test/verify")
        outcome = _run(RecipeReplayer(driver).run(
            recipe, _persona(), challenge_handler=handler,
        ))
        assert outcome.state is ReplayState.COMPLETED
        assert driver.fills()[0]["value"] == "654321"

    def test_challenge_redirected_to_login_fails_before_handoff(self):
        recipe = SignupRecipe(
            service_handle="sentinel-lab", name="lost signup session",
            origin="https://app.sentinel-lab.test",
            steps=[
                RecipeStep(
                    kind=StepKind.CHALLENGE,
                    challenge_kind=ChallengeKind.EMAIL_CODE,
                    metadata={"boundary_url": "https://app.sentinel-lab.test/verify"},
                ),
            ],
        )
        driver = MockDriver(current_url="https://app.sentinel-lab.test/login")
        outcome = _run(RecipeReplayer(driver).run(
            recipe, _persona(), challenge_handler=_never_called_handler,
        ))
        assert outcome.state is ReplayState.FAILED
        assert "expected browser" in (outcome.error or "")
        assert "login" in (outcome.error or "")

    def test_value_handoff_cannot_resolve_without_a_code(self):
        recipe = SignupRecipe(
            service_handle="sentinel-lab", name="missing code",
            origin="https://app.sentinel-lab.test",
            steps=[
                RecipeStep(
                    kind=StepKind.CHALLENGE,
                    challenge_kind=ChallengeKind.EMAIL_CODE,
                ),
            ],
        )

        async def handler(ch):
            return ChallengeResolution(challenge_id=ch.challenge_id, resolved=True)

        outcome = _run(RecipeReplayer(MockDriver()).run(
            recipe, _persona(), challenge_handler=handler,
        ))
        assert outcome.state is ReplayState.FAILED
        assert "without its required operator value" in (outcome.error or "")


# ───────────────────────── recorded navigation ─────────────────────────


class TestRecordedNavigationTransitions:
    @pytest.mark.parametrize("page_contexts, transition, expected_state", [
        (True, "exact", ReplayState.COMPLETED),
        (True, "delayed", ReplayState.COMPLETED),
        (True, "query", ReplayState.FAILED),
        (True, "fragment", ReplayState.FAILED),
        (True, "initial", ReplayState.FAILED),
        (False, "query", ReplayState.COMPLETED),
    ])
    def test_selected_resource_context_waits_for_exact_navigation(
        self, page_contexts, transition, expected_state,
    ):
        from core.bounty.h1_native_resources import native_resource_manifest_digest

        origin = "https://app.example.test"
        source = origin + "/signup"
        destination = source + "?email=alice%2Bresearch@example.test#name_and_password"
        actual = {
            "exact": destination, "delayed": destination,
            "query": destination.replace("%2Bresearch", "%2Bother"),
            "fragment": destination.replace("#name_and_password", "#other"),
            "initial": source,
        }[transition]

        class TransitionDriver(MockDriver):
            reads = 0

            async def click(self, selector):
                await super().click(selector)
                self._url = actual

            async def current_url(self):
                self.reads += 1
                if transition == "delayed" and self.reads == 1:
                    return source
                return self._url

        recipe = SignupRecipe(
            service_handle="resource_signup", name="exact signup transition", origin=origin,
            steps=[
                RecipeStep(kind=StepKind.NAVIGATE, url=source),
                RecipeStep(kind=StepKind.CLICK, selector={"by": "css", "value": "button"}),
                RecipeStep(kind=StepKind.NAVIGATE, url=destination,
                           metadata={"navigation_role": "observe"}, timeout_s=0.2 if transition == "delayed" else 0.01),
            ],
        )
        if page_contexts:
            marker = "h1_active_review_sha256:" + "a" * 64
            manifest = {
                "schema_version": 3, "target_origin": origin,
                "h1_program_handle": "resource_pilot", "h1_review_marker": marker,
                "source_url": source, "document_sha256": "b" * 64,
                "resources": [{"url": "https://static.example.test/signup.js", "resource_type": "script",
                               "top_page_url": source, "permission_basis": "h1_scope"}],
                "page_contexts": [
                    {"source_url": source, "document_sha256": "b" * 64},
                    {"source_url": destination, "document_sha256": "c" * 64},
                ],
            }
            recipe.provenance = {
                "h1_review_marker": marker,
                "native_resource_manifest": manifest,
                "native_resource_manifest_digest": native_resource_manifest_digest(manifest),
            }
        native = TransitionDriver()
        outcome = _run(RecipeReplayer(native).run(
            recipe, _persona(), challenge_handler=_never_called_handler,
        ))
        assert outcome.state is expected_state
        assert [call for call in native.calls if call["op"] == "navigate"] == [
            {"op": "navigate", "url": source},
        ]
        if transition == "delayed":
            assert native.reads == 2
        if expected_state is ReplayState.FAILED:
            assert "preceding click" in outcome.error

    def test_click_caused_navigation_is_observed_without_duplicate_traffic(self):
        class TransitionDriver(MockDriver):
            async def click(self, selector):
                await super().click(selector)
                self._url = "https://app.sentinel-lab.test/verify"

        recipe = SignupRecipe(
            service_handle="sentinel-lab", name="signup transition",
            origin="https://app.sentinel-lab.test",
            steps=[
                RecipeStep(
                    kind=StepKind.NAVIGATE,
                    url="https://app.sentinel-lab.test/signup/classic",
                ),
                RecipeStep(
                    kind=StepKind.CLICK,
                    selector={"by": "text", "value": "Create account"},
                ),
                RecipeStep(
                    kind=StepKind.NAVIGATE,
                    url="https://app.sentinel-lab.test/verify",
                ),
            ],
        )
        driver = TransitionDriver()
        outcome = _run(RecipeReplayer(driver).run(
            recipe, _persona(), challenge_handler=_never_called_handler,
        ))
        assert outcome.state is ReplayState.COMPLETED
        navigations = [call for call in driver.calls if call["op"] == "navigate"]
        assert navigations == [{
            "op": "navigate",
            "url": "https://app.sentinel-lab.test/signup/classic",
        }]

    def test_missing_click_navigation_fails_instead_of_forcing_destination(self):
        recipe = SignupRecipe(
            service_handle="sentinel-lab", name="stalled transition",
            origin="https://app.sentinel-lab.test",
            steps=[
                RecipeStep(
                    kind=StepKind.CLICK,
                    selector={"by": "text", "value": "Create account"},
                ),
                RecipeStep(
                    kind=StepKind.NAVIGATE,
                    url="https://app.sentinel-lab.test/verify",
                    timeout_s=0.01,
                ),
            ],
        )
        outcome = _run(RecipeReplayer(MockDriver()).run(
            recipe, _persona(), challenge_handler=_never_called_handler,
        ))
        assert outcome.state is ReplayState.FAILED
        assert "preceding click" in (outcome.error or "")


# ───────────────────────── scope gate ─────────────────────────


class TestScopeGate:
    def test_off_origin_navigate_fails(self):
        recipe = SignupRecipe(
            service_handle="airtable", name="evil",
            origin="https://staging.airtable.com",
            steps=[
                RecipeStep(kind=StepKind.NAVIGATE, url="https://evil.example/x"),
            ],
        )
        outcome = _run(RecipeReplayer(MockDriver()).run(
            recipe, _persona(), challenge_handler=_never_called_handler,
        ))
        assert outcome.state is ReplayState.FAILED
        assert "off-origin" in (outcome.error or "")

    def test_extra_allowed_origin_permitted(self):
        recipe = SignupRecipe(
            service_handle="airtable", name="multi",
            origin="https://staging.airtable.com",
            steps=[
                RecipeStep(kind=StepKind.NAVIGATE, url="https://staging.airtable.com/a"),
                RecipeStep(kind=StepKind.NAVIGATE, url="https://accounts.staging.airtable.com/b"),
            ],
        )
        replayer = RecipeReplayer(
            MockDriver(),
            extra_allowed_origins=["https://accounts.staging.airtable.com"],
        )
        outcome = _run(replayer.run(
            recipe, _persona(), challenge_handler=_never_called_handler,
        ))
        assert outcome.state is ReplayState.COMPLETED


# ───────────────────────── fail-fast guards ─────────────────────────


class TestFailFast:
    def test_persona_missing_field_fails_before_driver(self):
        # Recipe needs persona:phone, persona has none.
        recipe = SignupRecipe(
            service_handle="airtable", name="needs-phone",
            origin="https://staging.airtable.com",
            steps=[
                RecipeStep(
                    kind=StepKind.FILL,
                    selector={"by": "name", "value": "phone"},
                    value_binding="persona:phone",
                ),
            ],
        )
        driver = MockDriver()
        outcome = _run(RecipeReplayer(driver).run(
            recipe, _persona(),  # no phone
            challenge_handler=_never_called_handler,
        ))
        assert outcome.state is ReplayState.FAILED
        assert "missing required fields" in (outcome.error or "")
        assert "phone" in (outcome.error or "")
        # Driver never touched.
        assert driver.calls == []

    def test_rate_limit_refuses_before_driver(self, monkeypatch, tmp_path):
        monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "v"))
        vault = PersonaVault(max_accounts_per_service=1)
        persona = vault.add_persona(
            label="alice", email="a@x", password="pw", first_name="A", last_name="B",
        )
        # Already at cap.
        vault.record_account_creation(
            persona_id=persona.persona_id, service_handle="airtable",
        )
        driver = MockDriver()
        outcome = _run(RecipeReplayer(driver, vault=vault).run(
            _recipe_simple(), persona,
            challenge_handler=_never_called_handler,
        ))
        assert outcome.state is ReplayState.FAILED
        assert "rate limit" in (outcome.error or "")
        # Refused before any driver action.
        assert driver.calls == []


# ───────────────────────── audit integration ─────────────────────────


class TestAuditIntegration:
    def test_success_records_audit(self, monkeypatch, tmp_path):
        monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "v"))
        vault = PersonaVault()
        persona = vault.add_persona(
            label="alice", email="a@x", password="pw", first_name="A", last_name="B",
        )
        outcome = _run(RecipeReplayer(MockDriver(), vault=vault).run(
            _recipe_simple(), persona,
            challenge_handler=_never_called_handler,
        ))
        assert outcome.succeeded
        records = vault.audit_records(persona_id=persona.persona_id)
        assert len(records) == 1
        assert records[0].outcome == "success"
        assert records[0].service_handle == "airtable"

    def test_abort_records_abandoned(self, monkeypatch, tmp_path):
        monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "v"))
        vault = PersonaVault()
        persona = vault.add_persona(
            label="alice", email="a@x", password="pw", first_name="A", last_name="B",
        )
        recipe = _recipe_simple()
        recipe.steps.insert(3, RecipeStep(
            kind=StepKind.CHALLENGE, challenge_kind=ChallengeKind.CAPTCHA,
        ))

        async def handler(ch):
            return ChallengeResolution(challenge_id=ch.challenge_id, resolved=False)

        outcome = _run(RecipeReplayer(MockDriver(), vault=vault).run(
            recipe, persona, challenge_handler=handler,
        ))
        assert outcome.state is ReplayState.ABORTED
        records = vault.audit_records(persona_id=persona.persona_id)
        assert records[0].outcome == "abandoned"
