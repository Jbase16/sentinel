"""Reviewed H1 staging signup is admitted before Foundry opens a window."""

from __future__ import annotations

import asyncio
from copy import deepcopy
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import AuthorizationDenied, create_envelope, save_envelope
from core.foundry.h1_staged_signup import h1_signup_recipe_review_token
from core.foundry.krisp_stage_recipe import (
    API_ORIGIN, API_SIGNUP_URLS, AUTHORIZED_ORIGINS,
    CHALLENGE_RESOURCE_PROFILE, ORIGIN, SERVICE_HANDLE, SIGNUP_URL, VERIFY_URL,
    build_krisp_stage_signup_recipe, is_reviewed_krisp_stage_signup_recipe,
    normalize_krisp_stage_wire_snapshot,
)
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.recipe_store import save_recipe
from core.foundry.signup import SignupJobState, SignupOrchestrator
from core.foundry.vault import PersonaVault
from core.server.routers.foundry import (
    StartSignupRequest, krisp_stage_signup_preflight_endpoint,
    list_recipes_endpoint, start_signup_endpoint,
)
from core.server.routers.h1_signup_verification import (
    H1SignupRecipeReviewRequest, review_h1_signup_recipe_endpoint,
)


MARKER = "h1_active_review_sha256:" + "a" * 64
API_MARKER = "h1_active_review_sha256:" + "b" * 64
RESEARCHER = "research"


@pytest.fixture(autouse=True)
def _isolated_foundry(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))


def _setup(
    *, email="research+alice@wearehackerone.com",
    marker=MARKER, api_marker=API_MARKER,
):
    persona = PersonaVault().add_persona(label="Krisp Alice", email=email)
    recipe = build_krisp_stage_signup_recipe(
        MARKER, api_review_marker=API_MARKER, researcher_username=RESEARCHER,
    )
    save_recipe(recipe)
    envelope = create_envelope(
        researcher_identity=RESEARCHER,
        target_handle="krisp",
        authorized_origins=list(AUTHORIZED_ORIGINS),
        authorization_basis=(
            f"Reviewed Krisp staging policy {marker} {api_marker} "
            f"{h1_signup_recipe_review_token(recipe)}"
        ),
        allowed_workflows=[SERVICE_HANDLE],
        signup_persona_ids_by_origin={ORIGIN: [persona.persona_id]},
        signup_recipe_ids_by_origin={ORIGIN: recipe.recipe_id},
        disclosure_attestation=True,
        max_accounts_per_service=2,
    )
    request = StartSignupRequest(
        recipe_id=recipe.recipe_id,
        persona_id=persona.persona_id,
        envelope_id=envelope.envelope_id,
    )
    return request, recipe, persona, envelope


def _admitted(
    monkeypatch, *, allows=True, api_allows=True,
    api_marker=API_MARKER, stub_orchestrator=True,
):
    calls = []
    monkeypatch.setattr(
        "core.bounty.h1_client.HackerOneClient.credential_username",
        lambda _self: RESEARCHER,
    )

    class Admission:
        def __init__(self, origin):
            self.origin = origin

        def allows(self, url):
            calls.append(("allows", url))
            permission = api_allows if self.origin == API_ORIGIN else allows
            permitted = permission(url) if callable(permission) else permission
            expected = API_SIGNUP_URLS if self.origin == API_ORIGIN else (SIGNUP_URL, VERIFY_URL)
            return permitted and url in expected

    class Snapshot:
        program = SimpleNamespace(policy="")

        def __init__(self, target_url):
            self.target_url = target_url
            self.target_origin = API_ORIGIN if target_url in API_SIGNUP_URLS else ORIGIN
            self.required_basis_marker = (
                api_marker if self.target_origin == API_ORIGIN else MARKER
            )

        def admit(self, envelope):
            calls.append(("admit", envelope.envelope_id, self.target_origin))
            if self.required_basis_marker not in envelope.authorization_basis.split():
                raise ValueError("review marker changed")
            return Admission(self.target_origin)

    def fetch(_client, *, handle, target_url):
        calls.append(("fetch", handle, target_url))
        return Snapshot(target_url)

    monkeypatch.setattr(
        "core.bounty.h1_active_admission.fetch_h1_active_snapshot", fetch,
    )
    monkeypatch.setattr(
        "core.server.routers.h1_signup_verification.fetch_h1_active_snapshot",
        fetch,
    )

    class Orchestrator:
        async def start(
            self, recipe_id, persona_id, *, envelope_id, native_egress_origin,
            reviewed_objects, h1_credential_username,
        ):
            reviewed_recipe, reviewed_persona, reviewed_envelope, marker = reviewed_objects
            calls.append((
                "start", recipe_id, persona_id, envelope_id, native_egress_origin,
                reviewed_recipe.recipe_id, reviewed_persona.persona_id,
                reviewed_envelope.envelope_id, marker,
                h1_credential_username,
            ))
            return type("Job", (), {"to_dict": lambda self: {"state": "pending"}})()

    if stub_orchestrator:
        monkeypatch.setattr("core.foundry.signup.get_orchestrator", Orchestrator)
    return calls


def test_reviewed_recipe_uses_only_owned_email_and_exact_staging_ui():
    recipe = build_krisp_stage_signup_recipe(
        MARKER, api_review_marker=API_MARKER, researcher_username=RESEARCHER,
    )
    assert recipe.origin == ORIGIN
    assert recipe.required_persona_fields == ["email"]
    assert [step.kind for step in recipe.steps] == [
        StepKind.NAVIGATE, StepKind.CLICK, StepKind.WAIT_FOR,
        StepKind.FILL, StepKind.CLICK, StepKind.NAVIGATE, StepKind.WAIT_FOR,
    ]
    assert [step.url for step in recipe.steps if step.url] == [SIGNUP_URL, VERIFY_URL]
    assert recipe.provenance["h1_api_review_marker"] == API_MARKER
    assert recipe.provenance["reviewed_api_urls"] == list(API_SIGNUP_URLS)
    assert recipe.steps[5].metadata == {"navigation_role": "observe"}
    assert recipe.steps[4].metadata == {"account_creation_submit": True}
    assert recipe.steps[1].selector == {
        "by": "css", "value": 'button[data-test-id="continueWithEmail"]',
    }
    assert recipe.steps[3].value_binding == "persona:email"
    assert recipe.steps[-1].selector == {
        "by": "css", "value": '[data-test-id="verifyForm"]',
    }
    assert "@wearehackerone.com" not in str(recipe.to_dict())
    assert is_reviewed_krisp_stage_signup_recipe(
        recipe, MARKER, api_review_marker=API_MARKER,
        credential_username=RESEARCHER,
    )
    recipe.steps[-1].selector = {"by": "css", "value": "button[data-test-id='paidPlan']"}
    assert not is_reviewed_krisp_stage_signup_recipe(
        recipe, MARKER, api_review_marker=API_MARKER,
        credential_username=RESEARCHER,
    )


def test_signed_current_h1_review_admits_exact_native_signup(monkeypatch):
    request, recipe, persona, envelope = _setup()
    calls = _admitted(monkeypatch)
    result = asyncio.run(start_signup_endpoint(request, _=True))
    assert result == {"state": "pending"}
    assert calls == [
        ("fetch", "krisp", SIGNUP_URL),
        ("admit", envelope.envelope_id, ORIGIN),
        ("fetch", "krisp", API_SIGNUP_URLS[0]),
        ("admit", envelope.envelope_id, API_ORIGIN),
        ("allows", SIGNUP_URL),
        ("allows", VERIFY_URL),
        ("allows", API_SIGNUP_URLS[0]),
        ("allows", API_SIGNUP_URLS[1]),
        (
            "start", recipe.recipe_id, persona.persona_id,
            envelope.envelope_id, ORIGIN, recipe.recipe_id,
            persona.persona_id, envelope.envelope_id, MARKER,
            RESEARCHER,
        ),
    ]


def _preflight_driver(monkeypatch, *, fail_at=None, diagnostic=None):
    calls = []

    class Driver:
        async def restrict_to_origins(self, origins, *, lockdown_mode,
                                      challenge_resource_profile):
            calls.append(("restrict", origins, lockdown_mode, challenge_resource_profile))
            if fail_at == "restrict":
                raise RuntimeError("restricted failure")

        def set_h1_research_username(self, username):
            calls.append(("researcher", username))

        async def navigate(self, url):
            calls.append(("navigate", url))
            if fail_at == "navigate":
                raise RuntimeError("navigation failure")

        async def start_krisp_signup_wire_diagnostic(self):
            calls.append(("start_wire",))

        async def krisp_signup_wire_snapshot(self):
            calls.append(("snapshot_wire",))
            return {
                "hook_ready": True, "observation_state": "not_observed",
                "events": [],
            }

        async def wait_for(self, selector, timeout_s):
            calls.append(("wait", selector, timeout_s))
            if fail_at == "wait":
                raise TimeoutError("selector unavailable")

        async def click(self, selector):
            calls.append(("click", selector))
            if fail_at == "click":
                raise RuntimeError("expand unavailable")

        async def _send(self, command):
            calls.append(("send", command))
            if fail_at == "diagnostic":
                raise RuntimeError("diagnostic unavailable")
            return diagnostic or {
                "page_url": SIGNUP_URL,
                "visible_error_markers": [],
                "enterprise_script_paths": [],
                "grecaptcha_present": False,
                "enterprise_execute_present": False,
                "email_field_visible": True,
                "recaptcha_iframe_count": 0,
            }

        async def current_url(self):
            calls.append(("current_url",))
            return SIGNUP_URL

        async def close(self):
            calls.append(("close",))

    async def launch(**kwargs):
        calls.append(("launch", kwargs))
        return Driver()

    monkeypatch.setattr(
        "core.foundry.driver_native.GhostNativeDriver.launch", launch,
    )
    return calls


def test_krisp_read_only_preflight_uses_signed_fence_and_closes(monkeypatch):
    request, _, persona, _ = _setup()
    _admitted(monkeypatch)
    calls = _preflight_driver(monkeypatch)
    result = asyncio.run(krisp_stage_signup_preflight_endpoint(request, _=True))
    assert result["page_preflight"] == "observed_form"
    assert result["recaptcha_readiness"] == "unobserved"
    assert result["submitted"] is False
    assert result["attempt_reserved"] is False
    assert result["wire_hook_ready"] is True
    assert calls[0] == ("launch", {"headless": False})
    assert calls[1] == (
        "restrict", list(AUTHORIZED_ORIGINS), True, CHALLENGE_RESOURCE_PROFILE,
    )
    assert calls[2] == ("start_wire",)
    assert ("navigate", SIGNUP_URL) in calls
    assert ("click", {"by": "css", "value": 'button[data-test-id="continueWithEmail"]'}) in calls
    assert not any(
        call[0] == "click" and "signUpButton" in str(call)
        for call in calls
    )
    assert calls[-1] == ("close",)
    assert PersonaVault().audit_records(
        persona_id=persona.persona_id, service_handle=SERVICE_HANDLE,
    ) == []


@pytest.mark.parametrize("failure", [
    "old_recipe", "missing_api_marker", "wrong_origin", "excluded_api",
])
def test_krisp_preflight_refuses_stale_review_before_window(monkeypatch, failure):
    request, recipe, persona, envelope = _setup()
    if failure == "old_recipe":
        recipe.visual_variant = "krisp_stage_email_v5"
        save_recipe(recipe)
    elif failure == "missing_api_marker":
        envelope.authorization_basis = f"{MARKER} {h1_signup_recipe_review_token(recipe)}"
        save_envelope(envelope)
    elif failure == "wrong_origin":
        envelope.authorized_origins = [ORIGIN]
        save_envelope(envelope)
    _admitted(monkeypatch, api_allows=failure != "excluded_api")
    calls = _preflight_driver(monkeypatch)
    with pytest.raises(HTTPException):
        asyncio.run(krisp_stage_signup_preflight_endpoint(request, _=True))
    assert calls == []
    assert PersonaVault().audit_records(
        persona_id=persona.persona_id, service_handle=SERVICE_HANDLE,
    ) == []


@pytest.mark.parametrize("failure", [
    "restrict", "navigate", "wait", "click", "diagnostic",
])
def test_krisp_preflight_closes_window_on_native_failure(monkeypatch, failure):
    request, _, persona, _ = _setup()
    _admitted(monkeypatch)
    calls = _preflight_driver(monkeypatch, fail_at=failure)
    with pytest.raises(HTTPException) as refused:
        asyncio.run(krisp_stage_signup_preflight_endpoint(request, _=True))
    assert refused.value.detail == "krisp_stage_preflight_unavailable"
    assert calls[-1] == ("close",)
    assert not any("signUpButton" in str(call) for call in calls)
    assert PersonaVault().audit_records(
        persona_id=persona.persona_id, service_handle=SERVICE_HANDLE,
    ) == []


def test_exact_krisp_recipe_is_reviewable_and_returns_signed_token(monkeypatch):
    _, recipe, _, _ = _setup()
    _admitted(monkeypatch)

    reviewed = asyncio.run(review_h1_signup_recipe_endpoint(
        recipe.recipe_id, H1SignupRecipeReviewRequest(target_handle="krisp"),
        _=True,
    ))
    rows = asyncio.run(list_recipes_endpoint(service_handle=SERVICE_HANDLE, _=True))

    assert reviewed["review_marker"] == MARKER
    assert reviewed["api_origin"] == API_ORIGIN
    assert reviewed["api_review_marker"] == API_MARKER
    assert reviewed["api_signup_urls"] == list(API_SIGNUP_URLS)
    assert reviewed["recipe_token"] == h1_signup_recipe_review_token(recipe)
    assert reviewed["researcher_identity"] == RESEARCHER
    assert len(rows) == 1 and rows[0]["h1_reviewable"] is True


@pytest.mark.parametrize("change", [
    "wrong_email_domain", "wrong_signed_persona", "wrong_recipe_workflow",
    "changed_review_marker", "changed_recipe_step", "excluded_signup_url",
    "spoofed_target_handle", "wrong_researcher_identity",
    "missing_signed_recipe_token", "missing_submit_marker",
    "missing_api_marker", "changed_api_review_marker", "excluded_api_url",
    "extra_origin", "off_origin_api_url",
])
def test_krisp_signup_denies_before_native_launch(monkeypatch, change):
    request, recipe, persona, envelope = _setup(
        email=("research@example.test" if change == "wrong_email_domain"
               else "research+alice@wearehackerone.com"),
        marker=("h1_active_review_sha256:" + "b" * 64
                if change == "changed_review_marker" else MARKER),
    )
    if change == "wrong_signed_persona":
        request.persona_id = PersonaVault().add_persona(
            label="Other", email="research+other@wearehackerone.com",
        ).persona_id
    if change == "wrong_recipe_workflow":
        envelope.allowed_workflows = ["another_workflow"]
        envelope.sign()
        save_envelope(envelope)
    if change == "spoofed_target_handle":
        envelope.target_handle = "another_program"
        envelope.sign()
        save_envelope(envelope)
    if change == "wrong_researcher_identity":
        envelope.researcher_identity = "another_researcher"
        save_envelope(envelope)
    if change == "missing_signed_recipe_token":
        envelope.authorization_basis = f"Reviewed Krisp staging policy {MARKER} {API_MARKER}"
        save_envelope(envelope)
    if change == "missing_api_marker":
        envelope.authorization_basis = (
            f"Reviewed Krisp staging policy {MARKER} "
            f"{h1_signup_recipe_review_token(recipe)}"
        )
        save_envelope(envelope)
    if change == "extra_origin":
        envelope.authorized_origins.append("https://other.example.test")
        save_envelope(envelope)
    if change == "off_origin_api_url":
        recipe.provenance["reviewed_api_urls"][0] = (
            "https://api.krisp.ai/v2/auth/email/web-sign-up"
        )
        save_recipe(recipe)
        envelope.authorization_basis = (
            f"Reviewed Krisp staging policy {MARKER} {API_MARKER} "
            f"{h1_signup_recipe_review_token(recipe)}"
        )
        save_envelope(envelope)
    if change == "changed_recipe_step":
        recipe.steps.append(RecipeStep(
            kind=StepKind.CLICK,
            selector={"by": "css", "value": "button[data-test-id='paidPlan']"},
        ))
        save_recipe(recipe)
    if change == "missing_submit_marker":
        recipe.steps[4].metadata.clear()
        save_recipe(recipe)
    calls = _admitted(
        monkeypatch,
        allows=change != "excluded_signup_url",
        api_allows=change != "excluded_api_url",
        api_marker=("h1_active_review_sha256:" + "c" * 64
                    if change == "changed_api_review_marker" else API_MARKER),
    )
    with pytest.raises(HTTPException) as error:
        asyncio.run(start_signup_endpoint(request, _=True))
    assert error.value.status_code == 409
    assert not any(call[0] == "start" for call in calls)


def _fenced_driver_factory(
    drivers, *, verify_form_present=True, email_field_present=True,
    on_wait=None, wire_events=None,
):
    from tests.unit.test_foundry_replay import MockDriver

    class FencedDriver(MockDriver):
        session_id = "krisp-native-session"

        def set_h1_research_username(self, username):
            self.calls.append({"op": "h1_research_username", "username": username})

        async def restrict_to_origins(
            self, origins, *, lockdown_mode=False, challenge_resource_profile=None,
        ):
            self.calls.append({
                "op": "restrict", "origins": origins,
                "lockdown_mode": lockdown_mode,
                "challenge_resource_profile": challenge_resource_profile,
            })

        async def start_krisp_signup_wire_diagnostic(self):
            self.calls.append({"op": "start_wire"})

        async def krisp_signup_wire_snapshot(self):
            self.calls.append({"op": "snapshot_wire"})
            events = deepcopy(wire_events or [])
            return {
                "hook_ready": True,
                "observation_state": "page_api_observed" if events else "not_observed",
                "events": events,
            }

        async def click(self, selector):
            await super().click(selector)
            if selector.get("value") == 'button[data-test-id="signUpButton"]':
                self._url = VERIFY_URL

        async def wait_for(self, selector, timeout_s):
            await super().wait_for(selector, timeout_s)
            if on_wait is not None:
                on_wait(selector)
            if (
                selector.get("value") == 'input[placeholder="name@company.com"]'
                and not email_field_present
            ):
                raise TimeoutError("email field did not appear")
            if (
                selector.get("value") == '[data-test-id="verifyForm"]'
                and not verify_form_present
            ):
                raise TimeoutError("verification form did not appear")

        async def close(self):
            self.calls.append({"op": "close"})

        async def retain_for_persona(self, persona_id, *, pending_verification=False):
            self.calls.append({
                "op": "retain", "persona_id": persona_id,
                "pending_verification": pending_verification,
            })

    async def factory():
        driver = FencedDriver()
        drivers.append(driver)
        return driver

    return factory


def test_replay_uses_reviewed_recipe_even_if_store_changes_after_preflight(monkeypatch):
    request, recipe, persona, envelope = _setup()
    _admitted(monkeypatch, stub_orchestrator=False)
    drivers = []
    orch = SignupOrchestrator(
        driver_factory=_fenced_driver_factory(drivers), vault=PersonaVault(),
    )
    reviewed_recipe = deepcopy(recipe)
    recipe.steps[-1].selector = {"by": "css", "value": "button[data-test-id='paidPlan']"}
    save_recipe(recipe)

    async def scenario():
        job = await orch.start(
            request.recipe_id, request.persona_id,
            envelope_id=request.envelope_id, native_egress_origin=ORIGIN,
            reviewed_objects=(reviewed_recipe, persona, envelope, MARKER),
            h1_credential_username=RESEARCHER,
        )
        return await orch.wait_for_job(job.job_id)

    job = asyncio.run(scenario())
    assert job.state is SignupJobState.UNVERIFIED
    assert job.pending_window_id is not None
    assert [record.outcome for record in PersonaVault().audit_records(
        persona_id=persona.persona_id, service_handle=SERVICE_HANDLE,
    )] == ["reserved", "submitted_unverified"]
    assert not PersonaVault().active_account_successes(
        persona_id=persona.persona_id, service_handle=SERVICE_HANDLE,
    )
    assert drivers[0].calls[0] == {
        "op": "restrict", "origins": list(AUTHORIZED_ORIGINS), "lockdown_mode": True,
        "challenge_resource_profile": CHALLENGE_RESOURCE_PROFILE,
    }
    assert {"op": "click", "selector": {"by": "css", "value": 'button[data-test-id="signUpButton"]'}} in drivers[0].calls
    assert not any("paidPlan" in str(call) for call in drivers[0].calls)


def test_post_submit_form_absence_keeps_uncertain_attempt_counted(monkeypatch):
    request, recipe, persona, envelope = _setup()
    _admitted(monkeypatch, stub_orchestrator=False)
    drivers = []
    vault = PersonaVault()
    orch = SignupOrchestrator(
        driver_factory=_fenced_driver_factory(drivers, verify_form_present=False),
        vault=vault,
    )

    async def scenario():
        job = await orch.start(
            request.recipe_id, request.persona_id,
            envelope_id=request.envelope_id, native_egress_origin=ORIGIN,
            reviewed_objects=(recipe, persona, envelope, MARKER),
            h1_credential_username=RESEARCHER,
        )
        return await orch.wait_for_job(job.job_id)

    job = asyncio.run(scenario())
    assert job.state is SignupJobState.UNVERIFIED
    assert "verification form did not appear" in job.error
    assert job.pending_window_id is not None
    assert job.h1_signup_wire_observation == {
        "hook_ready": True, "observation_state": "not_observed", "events": [],
    }
    assert any(
        call.get("op") == "retain" and call.get("pending_verification") is True
        for call in drivers[0].calls
    )
    assert not any(call.get("op") == "close" for call in drivers[0].calls)
    assert [record.outcome for record in vault.audit_records(
        persona_id=persona.persona_id, service_handle=SERVICE_HANDLE,
    )] == ["reserved", "submitted_unverified"]
    assert not vault.active_account_successes(
        persona_id=persona.persona_id, service_handle=SERVICE_HANDLE,
    )


def test_krisp_wire_observation_retains_only_post_metadata_on_replay_error(monkeypatch):
    request, recipe, persona, envelope = _setup()
    _admitted(monkeypatch, stub_orchestrator=False)
    events = [
        {
            "method": "POST", "url": API_SIGNUP_URLS[0], "source": "xhr",
            "transport_state": "started", "status": 0,
            "request_body": persona.email, "Authorization": "Bearer secret",
        },
        {
            "method": "POST", "url": API_SIGNUP_URLS[0], "source": "xhr",
            "transport_state": "response", "status": 403,
            "response_body": persona.email,
        },
    ]
    drivers = []
    vault = PersonaVault()
    orch = SignupOrchestrator(
        driver_factory=_fenced_driver_factory(
            drivers, verify_form_present=False, wire_events=events,
        ),
        vault=vault,
    )

    async def scenario():
        job = await orch.start(
            request.recipe_id, request.persona_id,
            envelope_id=request.envelope_id, native_egress_origin=ORIGIN,
            reviewed_objects=(recipe, persona, envelope, MARKER),
            h1_credential_username=RESEARCHER,
        )
        return await orch.wait_for_job(job.job_id)

    job = asyncio.run(scenario())
    assert job.state is SignupJobState.UNVERIFIED
    assert [record.outcome for record in vault.audit_records(
        persona_id=persona.persona_id, service_handle=SERVICE_HANDLE,
    )] == ["reserved", "submitted_unverified"]
    assert job.to_dict()["h1_signup_wire_observation"] == {
        "hook_ready": True,
        "observation_state": "page_api_observed",
        "events": [
            {key: value for key, value in event.items()
             if key in {"method", "url", "source", "transport_state", "status"}}
            for event in events
        ],
    }
    assert persona.email not in str(job.to_dict())
    assert "Bearer secret" not in str(job.to_dict())
    assert {"op": "start_wire"} in drivers[0].calls
    assert any(call.get("op") == "snapshot_wire" for call in drivers[0].calls)
    assert job.pending_window_id is not None


@pytest.mark.parametrize("event", [
    {"method": "GET", "url": API_SIGNUP_URLS[0], "source": "xhr",
     "transport_state": "response", "status": 200},
    {"method": "POST", "url": "https://api.krisp.ai/v2/auth/email/web-sign-up",
     "source": "xhr", "transport_state": "response", "status": 200},
    {"method": "POST", "url": API_SIGNUP_URLS[0], "source": "xhr",
     "transport_state": "response", "status": 0},
    {"method": "POST", "url": API_SIGNUP_URLS[0], "source": "xhr",
     "transport_state": "started", "status": 200},
])
def test_krisp_wire_snapshot_rejects_unreviewed_or_ambiguous_event(event):
    with pytest.raises(ValueError):
        normalize_krisp_stage_wire_snapshot({
            "hook_ready": True, "observation_state": "page_api_observed",
            "events": [event],
        })


def test_pre_submit_failure_releases_attempt_without_account_success(monkeypatch):
    request, recipe, persona, envelope = _setup()
    _admitted(monkeypatch, stub_orchestrator=False)
    drivers = []
    vault = PersonaVault()
    orch = SignupOrchestrator(
        driver_factory=_fenced_driver_factory(drivers, email_field_present=False),
        vault=vault,
    )

    async def scenario():
        job = await orch.start(
            request.recipe_id, request.persona_id,
            envelope_id=request.envelope_id, native_egress_origin=ORIGIN,
            reviewed_objects=(recipe, persona, envelope, MARKER),
            h1_credential_username=RESEARCHER,
        )
        return await orch.wait_for_job(job.job_id)

    job = asyncio.run(scenario())
    assert job.state is SignupJobState.FAILED
    assert "email field did not appear" in job.error
    assert [record.outcome for record in vault.audit_records(
        persona_id=persona.persona_id, service_handle=SERVICE_HANDLE,
    )] == ["reserved", "released"]
    assert not vault.active_account_successes(
        persona_id=persona.persona_id, service_handle=SERVICE_HANDLE,
    )
    assert not any(call["op"] == "click" and call["selector"].get("value")
                   == 'button[data-test-id="signUpButton"]'
                   for call in drivers[0].calls)


@pytest.mark.parametrize("excluded_url, error_text", [
    (VERIFY_URL, "navigation left scope before submit"),
    (API_SIGNUP_URLS[1], "API endpoint left scope before submit"),
])
def test_krisp_scope_drift_during_wait_blocks_submit(
    monkeypatch, excluded_url, error_text,
):
    request, recipe, persona, envelope = _setup()
    allowed_urls = {SIGNUP_URL, VERIFY_URL, *API_SIGNUP_URLS}
    _admitted(
        monkeypatch, allows=lambda url: url in allowed_urls,
        api_allows=lambda url: url in allowed_urls,
        stub_orchestrator=False,
    )
    drivers = []
    vault = PersonaVault()

    def change_scope(selector):
        if selector.get("value") == 'input[placeholder="name@company.com"]':
            allowed_urls.discard(excluded_url)

    orch = SignupOrchestrator(
        driver_factory=_fenced_driver_factory(drivers, on_wait=change_scope),
        vault=vault,
    )

    async def scenario():
        job = await orch.start(
            request.recipe_id, request.persona_id,
            envelope_id=request.envelope_id, native_egress_origin=ORIGIN,
            reviewed_objects=(recipe, persona, envelope, MARKER),
            h1_credential_username=RESEARCHER,
        )
        return await orch.wait_for_job(job.job_id)

    job = asyncio.run(scenario())
    assert job.state is SignupJobState.FAILED
    assert error_text in job.error
    assert [record.outcome for record in vault.audit_records(
        persona_id=persona.persona_id, service_handle=SERVICE_HANDLE,
    )] == ["reserved", "released"]
    assert not any(
        call["op"] == "click"
        and call["selector"].get("value") == 'button[data-test-id="signUpButton"]'
        for call in drivers[0].calls
    )


def test_background_refuses_resigned_envelope_before_driver_launch():
    request, recipe, persona, envelope = _setup()
    drivers = []
    orch = SignupOrchestrator(
        driver_factory=_fenced_driver_factory(drivers), vault=PersonaVault(),
    )

    async def scenario():
        job = await orch.start(
            request.recipe_id, request.persona_id,
            envelope_id=request.envelope_id, native_egress_origin=ORIGIN,
            reviewed_objects=(recipe, persona, envelope, MARKER),
            h1_credential_username=RESEARCHER,
        )
        envelope.authorization_basis += " changed"
        envelope.sign()
        save_envelope(envelope)
        return await orch.wait_for_job(job.job_id)

    job = asyncio.run(scenario())
    assert job.state is SignupJobState.FAILED
    assert job.error == "RuntimeError: authorization envelope changed before replay"
    assert drivers == []


def test_direct_orchestrator_refuses_krisp_stage_without_h1_review():
    request, _, persona, envelope = _setup()
    orch = SignupOrchestrator(driver_factory=_fenced_driver_factory([]))
    with pytest.raises(AuthorizationDenied, match="current H1 review"):
        asyncio.run(orch.start(
            request.recipe_id, persona.persona_id,
            envelope_id=envelope.envelope_id,
        ))


def test_mixed_origin_envelope_cannot_reach_krisp_without_review(monkeypatch):
    other_origin = "https://other.example.test"
    recipe = SignupRecipe(
        service_handle="other_signup", name="Other signup",
        origin=other_origin,
        steps=[RecipeStep(kind=StepKind.NAVIGATE, url=other_origin + "/signup")],
    )
    save_recipe(recipe)
    persona = PersonaVault().add_persona(
        label="Other Alice", email="research+alice@wearehackerone.com",
    )
    envelope = create_envelope(
        researcher_identity="owned researcher", target_handle="another_program",
        authorized_origins=[other_origin, ORIGIN],
        authorization_basis="owned staging account test",
        allowed_workflows=[recipe.service_handle], disclosure_attestation=True,
    )
    request = StartSignupRequest(
        recipe_id=recipe.recipe_id, persona_id=persona.persona_id,
        envelope_id=envelope.envelope_id,
    )
    calls = _admitted(monkeypatch)
    with pytest.raises(HTTPException) as error:
        asyncio.run(start_signup_endpoint(request, _=True))
    assert error.value.status_code == 409
    assert not any(call[0] == "start" for call in calls)

    orch = SignupOrchestrator(driver_factory=_fenced_driver_factory([]))
    with pytest.raises(AuthorizationDenied, match="current H1 review"):
        asyncio.run(orch.start(
            recipe.recipe_id, persona.persona_id,
            envelope_id=envelope.envelope_id,
        ))
