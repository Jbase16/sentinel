"""Current H1 and exact recipe review precede native staged signup replay."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import (
    AuthorizationDenied,
    create_envelope,
    save_envelope,
)
from core.bounty.h1_client import HackerOneClient
from core.foundry.h1_recaptcha_profile import RECAPTCHA_V3_SIGNUP_PROFILE
from core.foundry.h1_staged_signup import (
    h1_alias_matches_researcher, h1_signup_recipe_review_token,
    is_reviewed_h1_signup_recipe,
)
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.recipe_store import save_recipe
from core.foundry.signup import SignupJobState, SignupOrchestrator
from core.foundry.vault import PersonaVault, RateLimitExceeded
from core.server.routers.foundry import (
    StartSignupRequest, list_recipes_endpoint, start_signup_endpoint,
)
from core.server.routers.h1_signup_verification import (
    H1SignupRecipeReviewRequest, review_h1_signup_recipe_endpoint,
)


ORIGIN = "https://staging.hosted.mender.io"
SIGNUP_URL = ORIGIN + "/signup"
MARKER = "h1_active_review_sha256:" + "a" * 64
USERNAME = "owned_researcher"


@pytest.fixture(autouse=True)
def _isolated_foundry(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "personas"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))


def _setup():
    persona = PersonaVault().add_persona(
        label="Owned H1 Alice", email=f"{USERNAME}+alice@wearehackerone.com",
    )
    recipe = SignupRecipe(
        service_handle="mender_staging_signup", name="Owned H1 staging signup",
        origin=ORIGIN,
        steps=[
            RecipeStep(kind=StepKind.NAVIGATE, url=SIGNUP_URL),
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
        source="hand-written",
        provenance={
            "h1_review_marker": MARKER,
            "reviewed_url": SIGNUP_URL,
            "h1_researcher_username": USERNAME,
        },
    )
    recipe.derive_required_persona_fields()
    save_recipe(recipe)
    envelope = create_envelope(
        researcher_identity=USERNAME, target_handle="northerntechhq",
        authorized_origins=[ORIGIN],
        authorization_basis=(
            f"Reviewed staged H1 policy {MARKER} "
            f"{h1_signup_recipe_review_token(recipe)}"
        ),
        allowed_workflows=[recipe.service_handle],
        signup_persona_ids_by_origin={ORIGIN: [persona.persona_id]},
        signup_recipe_ids_by_origin={ORIGIN: recipe.recipe_id},
        disclosure_attestation=True, max_accounts_per_service=1,
    )
    request = StartSignupRequest(
        recipe_id=recipe.recipe_id, persona_id=persona.persona_id,
        envelope_id=envelope.envelope_id,
    )
    return request, recipe, persona, envelope


def _stub_h1(
    monkeypatch, *, marker=MARKER, allows=True,
    credential_username=USERNAME, stub_orchestrator=True, policy="",
):
    calls = []

    monkeypatch.setattr(
        "core.bounty.h1_client.HackerOneClient.credential_username",
        lambda self: credential_username,
    )

    class Admission:
        def allows(self, url):
            calls.append(("allows", url))
            return allows and url == SIGNUP_URL

    class Snapshot:
        target_origin = ORIGIN
        target_url = SIGNUP_URL
        required_basis_marker = marker
        program = SimpleNamespace(policy=policy)

        def admit(self, envelope):
            calls.append(("admit", envelope.envelope_id))
            if marker not in envelope.authorization_basis.split():
                raise ValueError("H1 marker is not signed")
            return Admission()

    def fetch(_client, *, handle, target_url):
        calls.append(("fetch", handle, target_url))
        return Snapshot()

    monkeypatch.setattr(
        "core.bounty.h1_active_admission.fetch_h1_active_snapshot", fetch,
    )
    monkeypatch.setattr(
        "core.server.routers.h1_signup_verification.fetch_h1_active_snapshot", fetch,
    )

    class Orchestrator:
        async def start(
            self, recipe_id, persona_id, *, envelope_id, native_egress_origin,
            reviewed_objects, h1_credential_username,
        ):
            reviewed_recipe, reviewed_persona, reviewed_envelope, review_marker = (
                reviewed_objects
            )
            calls.append((
                "start", recipe_id, persona_id, envelope_id,
                native_egress_origin, reviewed_recipe.recipe_id,
                reviewed_persona.persona_id, reviewed_envelope.envelope_id,
                review_marker, h1_credential_username,
            ))
            return type("Job", (), {"to_dict": lambda self: {"state": "pending"}})()

    if stub_orchestrator:
        monkeypatch.setattr("core.foundry.signup.get_orchestrator", Orchestrator)
    return calls


def test_h1_client_pins_effective_username_to_credential_used_for_snapshot(monkeypatch):
    for name in ("HACKERONE_API_USERNAME", "HACKERONE_API_TOKEN", "SENTINEL_H1_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    stored = SimpleNamespace(handle=USERNAME, token="synthetic-token")
    monkeypatch.setattr("core.bounty.h1_client.token_store.get", lambda _name: stored)
    client = HackerOneClient()
    assert client.credential_username() == USERNAME
    stored.handle = "another_researcher"
    stored.token = "other-synthetic-token"
    assert client._api_credentials() == (USERNAME, "synthetic-token")


def test_generic_h1_signup_binds_current_review_recipe_persona_and_native_origin(monkeypatch):
    request, recipe, persona, envelope = _setup()
    calls = _stub_h1(monkeypatch)
    assert asyncio.run(start_signup_endpoint(request, _=True)) == {"state": "pending"}
    assert calls == [
        ("fetch", "northerntechhq", SIGNUP_URL),
        ("admit", envelope.envelope_id),
        ("allows", SIGNUP_URL),
        (
            "start", recipe.recipe_id, persona.persona_id, envelope.envelope_id,
            ORIGIN, recipe.recipe_id, persona.persona_id, envelope.envelope_id,
            MARKER, USERNAME,
        ),
    ]


def test_h1_signup_envelope_rejects_capture_url_authority():
    _, recipe, persona, envelope = _setup()
    envelope.h1_capture_urls_by_origin_and_persona = {ORIGIN: {
        persona.persona_id: ORIGIN + "/workplace/11111111111111111111/getting-started",
    }}
    envelope.sign()
    assert not is_reviewed_h1_signup_recipe(
        recipe, persona, envelope, MARKER,
        credential_username=USERNAME,
    )


def test_generic_h1_signup_refuses_unattributed_native_transport_before_start(monkeypatch):
    request, _, _, _ = _setup()
    calls = _stub_h1(
        monkeypatch,
        policy="All requests must include X-Bug-Bounty: HackerOne-username.",
    )
    with pytest.raises(HTTPException) as refused:
        asyncio.run(start_signup_endpoint(request, _=True))
    assert refused.value.status_code == 409
    assert refused.value.detail == "h1_native_per_request_attribution_unavailable"
    assert calls == [("fetch", "northerntechhq", SIGNUP_URL)]


def test_generic_h1_signup_does_not_apply_production_only_header_to_staging(monkeypatch):
    request, _, _, _ = _setup()
    calls = _stub_h1(
        monkeypatch,
        policy="Production traffic: all requests must include X-Researcher: username.",
    )
    assert asyncio.run(start_signup_endpoint(request, _=True)) == {"state": "pending"}
    assert any(call[0] == "start" for call in calls)


@pytest.mark.parametrize(("alias", "expected"), [
    (f"{USERNAME}@wearehackerone.com", True),
    (f"{USERNAME}+alice@wearehackerone.com", True),
    (f"{USERNAME.upper()}+Alice@WEAREHACKERONE.COM", True),
    ("another_researcher@wearehackerone.com", False),
    (f"{USERNAME}2+alice@wearehackerone.com", False),
    (f"{USERNAME}.alice@wearehackerone.com", False),
    (f"{USERNAME}+@wearehackerone.com", False),
    (f"{USERNAME}+alice+bob@wearehackerone.com", False),
    (f"{USERNAME}+alice@hackerone.com", False),
])
def test_h1_alias_belongs_to_authenticated_researcher(alias, expected):
    assert h1_alias_matches_researcher(alias, USERNAME) is expected


@pytest.mark.parametrize("alias", [
    "another_researcher@wearehackerone.com",
    f"{USERNAME}2+alice@wearehackerone.com",
    f"{USERNAME}.alice@wearehackerone.com",
])
def test_generic_h1_signup_refuses_other_researcher_alias_before_native_start(
    monkeypatch, alias,
):
    request, recipe, _, envelope = _setup()
    other = PersonaVault().add_persona(label="Wrong H1 alias", email=alias)
    request.persona_id = other.persona_id
    envelope.signup_persona_ids_by_origin = {ORIGIN: [other.persona_id]}
    envelope.sign()
    save_envelope(envelope)
    calls = _stub_h1(monkeypatch)
    with pytest.raises(HTTPException) as refused:
        asyncio.run(start_signup_endpoint(request, _=True))
    assert refused.value.status_code == 409
    assert not any(call[0] == "start" for call in calls)


def test_generic_h1_signup_accepts_base_alias_before_native_start(monkeypatch):
    request, _, _, envelope = _setup()
    base = PersonaVault().add_persona(
        label="Base H1 alias", email=f"{USERNAME}@wearehackerone.com",
    )
    request.persona_id = base.persona_id
    envelope.signup_persona_ids_by_origin = {ORIGIN: [base.persona_id]}
    envelope.sign()
    save_envelope(envelope)
    calls = _stub_h1(monkeypatch)
    assert asyncio.run(start_signup_endpoint(request, _=True)) == {"state": "pending"}
    assert any(call[0] == "start" and call[2] == base.persona_id for call in calls)


def test_alias_binding_applies_to_unlisted_h1_program_too():
    _, recipe, persona, envelope = _setup()
    origin = "https://signup.example.test"
    recipe.origin = origin
    recipe.steps[0].url = origin + "/signup"
    recipe.provenance["reviewed_url"] = recipe.steps[0].url
    envelope.target_handle = "pilot"
    envelope.authorized_origins = [origin]
    envelope.signup_persona_ids_by_origin = {origin: [persona.persona_id]}
    envelope.signup_recipe_ids_by_origin = {origin: recipe.recipe_id}
    envelope.authorization_basis = f"{MARKER} {h1_signup_recipe_review_token(recipe)}"
    envelope.sign()
    assert is_reviewed_h1_signup_recipe(
        recipe, persona, envelope, MARKER, credential_username=USERNAME,
    )
    persona.email = "someone_else@wearehackerone.com"
    assert not is_reviewed_h1_signup_recipe(
        recipe, persona, envelope, MARKER, credential_username=USERNAME,
    )


def test_h1_signup_review_returns_current_scope_and_server_recipe_token(monkeypatch):
    _, recipe, _, _ = _setup()
    calls = _stub_h1(monkeypatch)
    response = asyncio.run(review_h1_signup_recipe_endpoint(
        recipe.recipe_id,
        H1SignupRecipeReviewRequest(target_handle="northerntechhq"),
        _=True,
    ))
    assert response == {
        "recipe_id": recipe.recipe_id,
        "service_handle": recipe.service_handle,
        "target_handle": "northerntechhq",
        "target_origin": ORIGIN,
        "reviewed_url": SIGNUP_URL,
        "researcher_identity": USERNAME,
        "review_marker": MARKER,
        "recipe_token": h1_signup_recipe_review_token(recipe),
    }
    assert calls == [("fetch", "northerntechhq", SIGNUP_URL)]
    listed = asyncio.run(list_recipes_endpoint(_=True))
    assert listed[0]["h1_reviewable"] is True


def test_h1_signup_review_accepts_exact_recaptcha_profile(monkeypatch):
    _, recipe, _, _ = _setup()
    recipe.provenance["challenge_resource_profile"] = RECAPTCHA_V3_SIGNUP_PROFILE
    save_recipe(recipe)
    calls = _stub_h1(monkeypatch)

    response = asyncio.run(review_h1_signup_recipe_endpoint(
        recipe.recipe_id,
        H1SignupRecipeReviewRequest(target_handle="northerntechhq"),
        _=True,
    ))

    assert response["recipe_token"] == h1_signup_recipe_review_token(recipe)
    assert calls == [("fetch", "northerntechhq", SIGNUP_URL)]


@pytest.mark.parametrize("profile,invalid_url", [
    ("unknown_resource_profile", False),
    (RECAPTCHA_V3_SIGNUP_PROFILE, True),
])
def test_h1_signup_review_rejects_invalid_recaptcha_profile_before_h1_fetch(
    monkeypatch, profile, invalid_url,
):
    _, recipe, _, _ = _setup()
    recipe.provenance["challenge_resource_profile"] = profile
    if invalid_url:
        recipe.steps[0].url += "?token=private"
        recipe.provenance["reviewed_url"] = recipe.steps[0].url
    save_recipe(recipe)
    calls = _stub_h1(monkeypatch)

    with pytest.raises(HTTPException) as error:
        asyncio.run(review_h1_signup_recipe_endpoint(
            recipe.recipe_id,
            H1SignupRecipeReviewRequest(target_handle="northerntechhq"),
            _=True,
        ))

    assert error.value.status_code == 409
    assert error.value.detail == "h1_signup_challenge_resource_profile_unreviewed"
    assert calls == []


@pytest.mark.parametrize("profile,invalid_url,expected", [
    (RECAPTCHA_V3_SIGNUP_PROFILE, False, True),
    ("unknown_resource_profile", False, False),
    (RECAPTCHA_V3_SIGNUP_PROFILE, True, False),
])
def test_h1_signup_runtime_profile_requires_exact_signed_page(
    profile, invalid_url, expected,
):
    _, recipe, persona, envelope = _setup()
    recipe.provenance["challenge_resource_profile"] = profile
    if invalid_url:
        recipe.steps[0].url += "?token=private"
        recipe.provenance["reviewed_url"] = recipe.steps[0].url
    envelope.authorization_basis = (
        f"{MARKER} {h1_signup_recipe_review_token(recipe)}"
    )
    envelope.sign()

    assert is_reviewed_h1_signup_recipe(
        recipe, persona, envelope, MARKER, credential_username=USERNAME,
    ) is expected


@pytest.mark.parametrize("change", [
    "review_drift", "wrong_username", "missing_submit", "changed_url",
    "false_submit_marker", "non_dict_metadata",
])
def test_h1_signup_review_refuses_stale_or_unexecutable_recipe(monkeypatch, change):
    _, recipe, _, _ = _setup()
    if change == "wrong_username":
        recipe.provenance["h1_researcher_username"] = "other_researcher"
    elif change == "missing_submit":
        recipe.steps = recipe.steps[:1]
    elif change == "changed_url":
        recipe.provenance["reviewed_url"] = ORIGIN + "/different"
    elif change == "false_submit_marker":
        recipe.steps[1].metadata["account_creation_submit"] = False
    elif change == "non_dict_metadata":
        recipe.steps[1].metadata = None
        monkeypatch.setattr(
            "core.server.routers.h1_signup_verification.load_recipe",
            lambda _recipe_id: recipe,
        )
    if change not in {"review_drift", "non_dict_metadata"}:
        save_recipe(recipe)
    calls = _stub_h1(
        monkeypatch,
        marker=("h1_active_review_sha256:" + "b" * 64
                if change == "review_drift" else MARKER),
    )
    with pytest.raises(HTTPException) as error:
        asyncio.run(review_h1_signup_recipe_endpoint(
            recipe.recipe_id,
            H1SignupRecipeReviewRequest(target_handle="northerntechhq"),
            _=True,
        ))
    assert error.value.status_code == 409
    assert not any(call[0] in {"admit", "start"} for call in calls)


@pytest.mark.parametrize("change", [
    "recipe_changed", "review_drift", "scope_denied", "wrong_persona",
    "wrong_handle", "missing_marker", "wrong_username", "mixed_origin",
    "linked_profile_mismatch", "wrong_envelope_identity",
])
def test_generic_h1_signup_denies_before_native_launch(monkeypatch, change):
    request, recipe, persona, envelope = _setup()
    if change == "recipe_changed":
        recipe.steps.append(RecipeStep(
            kind=StepKind.CLICK,
            selector={"by": "css", "value": "button[data-plan=paid]"},
        ))
        save_recipe(recipe)
    elif change == "wrong_persona":
        request.persona_id = PersonaVault().add_persona(
            label="Other", email=f"{USERNAME}+other@wearehackerone.com",
        ).persona_id
    elif change == "wrong_handle":
        envelope.target_handle = "other_program"
        envelope.sign()
        save_envelope(envelope)
    elif change == "missing_marker":
        envelope.authorization_basis = h1_signup_recipe_review_token(recipe)
        envelope.sign()
        save_envelope(envelope)
    elif change == "wrong_username":
        recipe.provenance["h1_researcher_username"] = "someone_else"
        save_recipe(recipe)
        envelope.authorization_basis = (
            f"{MARKER} {h1_signup_recipe_review_token(recipe)}"
        )
        envelope.sign()
        save_envelope(envelope)
    elif change == "mixed_origin":
        envelope.authorized_origins.append("https://other.example.test")
        envelope.sign()
        save_envelope(envelope)
    elif change == "wrong_envelope_identity":
        envelope.researcher_identity = "someone_else"
        envelope.sign()
        save_envelope(envelope)
    calls = _stub_h1(
        monkeypatch,
        marker=("h1_active_review_sha256:" + "b" * 64
                if change == "review_drift" else MARKER),
        allows=change != "scope_denied",
        credential_username=(
            "someone_else" if change == "linked_profile_mismatch" else USERNAME
        ),
    )
    with pytest.raises(HTTPException) as error:
        asyncio.run(start_signup_endpoint(request, _=True))
    assert error.value.status_code == 409
    assert not any(call[0] == "start" for call in calls)


def test_direct_orchestrator_refuses_unreviewed_staged_signup():
    request, _, persona, envelope = _setup()
    orchestrator = SignupOrchestrator(driver_factory=lambda: None)
    with pytest.raises(AuthorizationDenied, match="current H1 review"):
        asyncio.run(orchestrator.start(
            request.recipe_id, persona.persona_id,
            envelope_id=envelope.envelope_id,
        ))


def test_direct_orchestrator_refuses_substituted_h1_credential_username():
    request, recipe, persona, envelope = _setup()
    orchestrator = SignupOrchestrator(driver_factory=lambda: None)
    with pytest.raises(AuthorizationDenied, match="reviewed H1 signup binding changed"):
        asyncio.run(orchestrator.start(
            request.recipe_id, persona.persona_id,
            envelope_id=envelope.envelope_id, native_egress_origin=ORIGIN,
            h1_credential_username="someone_else",
            reviewed_objects=(recipe, persona, envelope, MARKER),
        ))


def test_navigation_only_h1_recipe_is_refused_before_native_launch(monkeypatch):
    request, recipe, _, envelope = _setup()
    recipe.steps = recipe.steps[:1]
    save_recipe(recipe)
    envelope.authorization_basis = f"{MARKER} {h1_signup_recipe_review_token(recipe)}"
    envelope.sign()
    save_envelope(envelope)
    calls = _stub_h1(monkeypatch)
    with pytest.raises(HTTPException) as error:
        asyncio.run(start_signup_endpoint(request, _=True))
    assert error.value.status_code == 409
    assert not any(call[0] == "start" for call in calls)


@pytest.mark.parametrize("change", ["wrong_marker", "second_submit", "later_fill"])
def test_h1_submit_marker_shape_is_reviewed_before_native_launch(monkeypatch, change):
    request, recipe, _, envelope = _setup()
    if change == "wrong_marker":
        recipe.steps[-1].metadata["account_creation_submit"] = "true"
    elif change == "second_submit":
        recipe.steps.append(RecipeStep(
            kind=StepKind.CLICK,
            selector={"by": "css", "value": "button.second"},
            metadata={"account_creation_submit": True},
        ))
    else:
        recipe.steps.append(RecipeStep(
            kind=StepKind.FILL,
            selector={"by": "css", "value": "input.extra"},
            value_binding="persona:email",
        ))
    save_recipe(recipe)
    envelope.authorization_basis = f"{MARKER} {h1_signup_recipe_review_token(recipe)}"
    envelope.sign()
    save_envelope(envelope)
    calls = _stub_h1(monkeypatch)
    with pytest.raises(HTTPException) as error:
        asyncio.run(start_signup_endpoint(request, _=True))
    assert error.value.status_code == 409
    assert not any(call[0] == "start" for call in calls)


def test_completed_h1_submit_is_unverified_and_counts_once_before_identity_proof(
    monkeypatch,
):
    from tests.unit.test_foundry_replay import MockDriver

    request, recipe, persona, envelope = _setup()
    _stub_h1(monkeypatch, stub_orchestrator=False)
    drivers = []

    class Driver(MockDriver):
        async def restrict_to_origins(self, origins, *, lockdown_mode=False):
            self.calls.append({"op": "restrict", "origins": origins})

        def set_h1_research_username(self, username):
            self.calls.append({"op": "research_header", "username": username})

        async def retain_for_persona(self, persona_id, *, pending_verification=False):
            self.calls.append({
                "op": "retain", "persona_id": persona_id,
                "pending_verification": pending_verification,
            })

    async def factory():
        driver = Driver()
        drivers.append(driver)
        return driver

    vault = PersonaVault(max_accounts_per_service=1)
    orchestrator = SignupOrchestrator(driver_factory=factory, vault=vault)

    async def run_once():
        job = await orchestrator.start(
            request.recipe_id, persona.persona_id,
            envelope_id=envelope.envelope_id, native_egress_origin=ORIGIN,
            h1_credential_username=USERNAME,
            reviewed_objects=(recipe, persona, envelope, MARKER),
        )
        return await orchestrator.wait_for_job(job.job_id)

    first = asyncio.run(run_once())
    assert first.state is SignupJobState.UNVERIFIED
    assert first.pending_window_id and first.pending_window_id != persona.persona_id
    assert [record.outcome for record in vault.audit_records()] == [
        "reserved", "submitted_unverified",
    ]
    assert vault.active_account_successes(service_handle=recipe.service_handle) == []
    assert drivers[0].calls[-1] == {
        "op": "retain", "persona_id": first.pending_window_id,
        "pending_verification": True,
    }
    second = asyncio.run(run_once())
    assert second.state is SignupJobState.FAILED
    assert len(drivers) == 1
    assert len(vault.audit_records()) == 2


def test_signed_recaptcha_profile_reaches_exact_native_signup_page(monkeypatch):
    from tests.unit.test_foundry_replay import MockDriver

    request, recipe, persona, envelope = _setup()
    recipe.provenance["challenge_resource_profile"] = RECAPTCHA_V3_SIGNUP_PROFILE
    save_recipe(recipe)
    envelope.authorization_basis = (
        f"{MARKER} {h1_signup_recipe_review_token(recipe)}"
    )
    envelope.sign()
    save_envelope(envelope)
    _stub_h1(monkeypatch, stub_orchestrator=False)
    drivers = []

    class Driver(MockDriver):
        async def restrict_to_origins(
            self, origins, *, lockdown_mode=False,
            challenge_resource_profile=None, challenge_page_url=None,
        ):
            self.calls.append({
                "op": "restrict", "origins": origins,
                "lockdown_mode": lockdown_mode,
                "challenge_resource_profile": challenge_resource_profile,
                "challenge_page_url": challenge_page_url,
            })

        def set_h1_research_username(self, username):
            self.calls.append({"op": "research_header", "username": username})

        async def retain_for_persona(self, persona_id, *, pending_verification=False):
            self.calls.append({
                "op": "retain", "persona_id": persona_id,
                "pending_verification": pending_verification,
            })

    async def factory():
        driver = Driver()
        drivers.append(driver)
        return driver

    vault = PersonaVault(max_accounts_per_service=1)
    orchestrator = SignupOrchestrator(driver_factory=factory, vault=vault)
    monkeypatch.setattr(
        "core.foundry.signup.get_orchestrator",
        lambda: orchestrator,
    )

    async def run_once():
        started = await start_signup_endpoint(request, _=True)
        return await orchestrator.wait_for_job(started["job_id"])

    job = asyncio.run(run_once())

    assert job.state is SignupJobState.UNVERIFIED
    assert [record.outcome for record in vault.audit_records()] == [
        "reserved", "submitted_unverified",
    ]
    assert drivers[0].calls[0] == {
        "op": "restrict", "origins": [ORIGIN],
        "lockdown_mode": True,
        "challenge_resource_profile": RECAPTCHA_V3_SIGNUP_PROFILE,
        "challenge_page_url": SIGNUP_URL,
    }
    assert not any(
        call.get("op") == "start_krisp_signup_wire_diagnostic"
        for call in drivers[0].calls
    )


def test_pre_submit_failure_releases_h1_attempt_for_retry(monkeypatch):
    from tests.unit.test_foundry_replay import MockDriver

    request, recipe, persona, envelope = _setup()
    _stub_h1(monkeypatch, stub_orchestrator=False)
    drivers = []

    class Driver(MockDriver):
        async def restrict_to_origins(self, origins, *, lockdown_mode=False):
            pass

        def set_h1_research_username(self, username):
            pass

        async def wait_for(self, selector, timeout_s):
            if len(drivers) == 1:
                raise TimeoutError("synthetic pre-submit failure")

    async def factory():
        driver = Driver()
        drivers.append(driver)
        return driver

    vault = PersonaVault(max_accounts_per_service=1)
    orchestrator = SignupOrchestrator(driver_factory=factory, vault=vault)

    async def run_once():
        job = await orchestrator.start(
            request.recipe_id, persona.persona_id,
            envelope_id=envelope.envelope_id, native_egress_origin=ORIGIN,
            h1_credential_username=USERNAME,
            reviewed_objects=(recipe, persona, envelope, MARKER),
        )
        return await orchestrator.wait_for_job(job.job_id)

    first = asyncio.run(run_once())
    assert first.state is SignupJobState.FAILED
    assert [record.outcome for record in vault.audit_records()] == [
        "reserved", "released",
    ]
    second = asyncio.run(run_once())
    assert second.state is SignupJobState.UNVERIFIED
    assert [record.outcome for record in vault.audit_records()] == [
        "reserved", "released", "reserved", "submitted_unverified",
    ]


@pytest.mark.parametrize("drift", [
    "envelope_resigned", "review_changed", "navigation_excluded",
])
def test_h1_authority_drift_during_wait_refuses_submit_and_releases_attempt(
    monkeypatch, drift,
):
    from tests.unit.test_foundry_replay import MockDriver

    request, recipe, persona, envelope = _setup()
    _stub_h1(monkeypatch, stub_orchestrator=False)
    drivers = []

    class Driver(MockDriver):
        async def restrict_to_origins(self, origins, *, lockdown_mode=False):
            pass

        def set_h1_research_username(self, username):
            pass

        async def wait_for(self, selector, timeout_s):
            await super().wait_for(selector, timeout_s)
            if selector.get("value") != "input[name=email]":
                return
            if drift == "envelope_resigned":
                changed = deepcopy(envelope)
                changed.authorization_basis += " changed"
                save_envelope(changed)
            elif drift == "review_changed":
                _stub_h1(
                    monkeypatch, marker="h1_active_review_sha256:" + "b" * 64,
                    stub_orchestrator=False,
                )
            else:
                _stub_h1(monkeypatch, allows=False, stub_orchestrator=False)

    async def factory():
        driver = Driver()
        drivers.append(driver)
        return driver

    vault = PersonaVault(max_accounts_per_service=1)
    orchestrator = SignupOrchestrator(driver_factory=factory, vault=vault)

    async def run_once():
        job = await orchestrator.start(
            request.recipe_id, persona.persona_id,
            envelope_id=envelope.envelope_id, native_egress_origin=ORIGIN,
            h1_credential_username=USERNAME,
            reviewed_objects=(recipe, persona, envelope, MARKER),
        )
        return await orchestrator.wait_for_job(job.job_id)

    job = asyncio.run(run_once())
    assert job.state is SignupJobState.FAILED
    assert [record.outcome for record in vault.audit_records()] == [
        "reserved", "released",
    ]
    assert not any(call["op"] == "click" for call in drivers[0].calls)
    assert not vault.active_account_successes(service_handle=recipe.service_handle)


def test_uncertain_submit_failure_keeps_h1_attempt_counted(monkeypatch):
    from tests.unit.test_foundry_replay import MockDriver

    request, recipe, persona, envelope = _setup()
    _stub_h1(monkeypatch, stub_orchestrator=False)
    drivers = []

    class Driver(MockDriver):
        async def restrict_to_origins(self, origins, *, lockdown_mode=False):
            pass

        def set_h1_research_username(self, username):
            pass

        async def click(self, selector):
            raise TimeoutError("submit may have reached target")

    async def factory():
        driver = Driver()
        drivers.append(driver)
        return driver

    vault = PersonaVault(max_accounts_per_service=1)
    orchestrator = SignupOrchestrator(driver_factory=factory, vault=vault)

    async def run_once():
        job = await orchestrator.start(
            request.recipe_id, persona.persona_id,
            envelope_id=envelope.envelope_id, native_egress_origin=ORIGIN,
            h1_credential_username=USERNAME,
            reviewed_objects=(recipe, persona, envelope, MARKER),
        )
        return await orchestrator.wait_for_job(job.job_id)

    first = asyncio.run(run_once())
    assert first.state is SignupJobState.UNVERIFIED
    assert first.error and "submit may have reached target" in first.error
    assert [record.outcome for record in vault.audit_records()] == [
        "reserved", "submitted_unverified",
    ]
    assert asyncio.run(run_once()).state is SignupJobState.FAILED
    assert len(drivers) == 1


def test_h1_attempt_reservations_are_service_wide_and_concurrent():
    def reserve(index):
        vault = PersonaVault()
        try:
            return vault.reserve_h1_signup_attempt(
                persona_id=f"persona-{index}", service_handle="mender_staging_signup",
                recipe_id="reviewed-recipe", max_attempts=2,
                window_seconds=30 * 86400, now=1000,
            )
        except RateLimitExceeded:
            return None

    with ThreadPoolExecutor(max_workers=4) as pool:
        attempts = list(pool.map(reserve, range(4)))
    assert sum(attempt is not None for attempt in attempts) == 2
    vault = PersonaVault()
    assert len([record for record in vault.audit_records()
                if record.outcome == "reserved"]) == 2
    first = next(attempt for attempt in attempts if attempt is not None)
    vault.transition_h1_signup_attempt(
        attempt_id=first.record_id, service_handle=first.service_handle,
        persona_id=first.persona_id, recipe_id=first.recipe_id,
        outcome="released", now=1001,
        evidence_ref=vault._h1_attempt_evidence(first.record_id, "no_submit", 1001),
    )
    assert reserve(5) is not None


def test_crashed_pre_submit_h1_reservation_expires_without_counting_a_submit():
    vault = PersonaVault()
    first = vault.reserve_h1_signup_attempt(
        persona_id="persona", service_handle="mender_staging_signup",
        recipe_id="reviewed-recipe", max_attempts=1,
        window_seconds=30 * 86400, now=1000,
    )
    second = vault.reserve_h1_signup_attempt(
        persona_id="persona", service_handle="mender_staging_signup",
        recipe_id="reviewed-recipe", max_attempts=1,
        window_seconds=30 * 86400, now=1000 + 24 * 3600 + 1,
    )
    assert second.record_id != first.record_id
    assert [record.outcome for record in vault.audit_records()] == [
        "reserved", "released", "reserved",
    ]
    with pytest.raises(ValueError, match="reservation is unavailable"):
        vault.transition_h1_signup_attempt(
            attempt_id=first.record_id, service_handle=first.service_handle,
            persona_id=first.persona_id, recipe_id=first.recipe_id,
            outcome="submitted_unverified", now=1000 + 24 * 3600 + 2,
            evidence_ref=vault._h1_attempt_evidence(
                first.record_id, "late_submit", 1000 + 24 * 3600 + 2,
            ),
        )


def test_submitted_h1_attempt_requires_evidence_linked_correction_before_retry():
    vault = PersonaVault()
    first = vault.reserve_h1_signup_attempt(
        persona_id="persona", service_handle="mender_staging_signup",
        recipe_id="reviewed-recipe", max_attempts=1,
        window_seconds=30 * 86400, now=1000,
    )
    vault.transition_h1_signup_attempt(
        attempt_id=first.record_id, service_handle=first.service_handle,
        persona_id=first.persona_id, recipe_id=first.recipe_id,
        outcome="submitted_unverified", now=1001,
        evidence_ref=vault._h1_attempt_evidence(first.record_id, "submit", 1001),
    )
    with pytest.raises(RateLimitExceeded):
        vault.reserve_h1_signup_attempt(
            persona_id="other", service_handle=first.service_handle,
            recipe_id="reviewed-recipe", max_attempts=1,
            window_seconds=30 * 86400, now=1002,
        )
    with pytest.raises(ValueError, match="correction evidence"):
        vault.correct_h1_signup_attempt(
            attempt_id=first.record_id, service_handle=first.service_handle,
            persona_id=first.persona_id, recipe_id=first.recipe_id,
            evidence_ref="operator_says_no_account",
        )
    vault.correct_h1_signup_attempt(
        attempt_id=first.record_id, service_handle=first.service_handle,
        persona_id=first.persona_id, recipe_id=first.recipe_id,
        evidence_ref=vault._h1_attempt_evidence(first.record_id, "no_account", 1003),
    )
    with pytest.raises(ValueError, match="submitted attempt is unavailable"):
        vault.correct_h1_signup_attempt(
            attempt_id=first.record_id, service_handle=first.service_handle,
            persona_id=first.persona_id, recipe_id=first.recipe_id,
            evidence_ref=vault._h1_attempt_evidence(first.record_id, "no_account", 1003),
        )
    assert vault.reserve_h1_signup_attempt(
        persona_id="other", service_handle=first.service_handle,
        recipe_id="reviewed-recipe", max_attempts=1,
        window_seconds=30 * 86400, now=1004,
    )


def test_mixed_origin_envelope_cannot_reach_h1_stage_without_review(monkeypatch):
    request, _, persona, envelope = _setup()
    other_origin = "https://other.example.test"
    other_recipe = SignupRecipe(
        service_handle="other_signup", name="Other signup", origin=other_origin,
        steps=[RecipeStep(
            kind=StepKind.NAVIGATE, url=other_origin + "/signup",
        )],
    )
    save_recipe(other_recipe)
    envelope.target_handle = "other_program"
    envelope.authorized_origins = [other_origin, ORIGIN]
    envelope.allowed_workflows = [other_recipe.service_handle]
    envelope.signup_recipe_ids_by_origin = {other_origin: other_recipe.recipe_id}
    envelope.signup_persona_ids_by_origin = {other_origin: [persona.persona_id]}
    envelope.authorization_basis = "owned test account"
    envelope.sign()
    save_envelope(envelope)
    request.recipe_id = other_recipe.recipe_id
    calls = _stub_h1(monkeypatch)

    with pytest.raises(HTTPException) as error:
        asyncio.run(start_signup_endpoint(request, _=True))
    assert error.value.status_code == 409
    assert not any(call[0] == "start" for call in calls)

    orchestrator = SignupOrchestrator(driver_factory=lambda: None)
    with pytest.raises(AuthorizationDenied, match="current H1 review"):
        asyncio.run(orchestrator.start(
            other_recipe.recipe_id, persona.persona_id,
            envelope_id=envelope.envelope_id,
        ))


def test_background_replays_immutable_reviewed_recipe_with_exact_fence_and_header(
    monkeypatch,
):
    from tests.unit.test_foundry_replay import MockDriver

    request, recipe, persona, envelope = _setup()
    _stub_h1(monkeypatch, stub_orchestrator=False)
    reviewed_recipe = deepcopy(recipe)
    recipe.steps.append(RecipeStep(
        kind=StepKind.CLICK,
        selector={"by": "css", "value": "button[data-plan=paid]"},
    ))
    save_recipe(recipe)
    drivers = []

    class FencedDriver(MockDriver):
        async def restrict_to_origins(self, origins, *, lockdown_mode=False):
            self.calls.append({
                "op": "restrict", "origins": origins,
                "lockdown_mode": lockdown_mode,
            })

        def set_h1_research_username(self, username):
            self.calls.append({"op": "research_header", "username": username})

        async def wait_for(self, selector, timeout_s):
            raise TimeoutError("synthetic post-navigation stop")

    async def factory():
        driver = FencedDriver()
        drivers.append(driver)
        return driver

    orchestrator = SignupOrchestrator(
        driver_factory=factory, vault=PersonaVault(),
    )

    async def scenario():
        job = await orchestrator.start(
            request.recipe_id, persona.persona_id,
            envelope_id=envelope.envelope_id, native_egress_origin=ORIGIN,
            h1_credential_username=USERNAME,
            reviewed_objects=(reviewed_recipe, persona, envelope, MARKER),
        )
        return await orchestrator.wait_for_job(job.job_id)

    job = asyncio.run(scenario())
    assert job.state is SignupJobState.FAILED
    assert drivers[0].calls[:3] == [
        {"op": "restrict", "origins": [ORIGIN], "lockdown_mode": True},
        {"op": "research_header", "username": USERNAME},
        {"op": "navigate", "url": SIGNUP_URL},
    ]
    assert not any("paid" in str(call) for call in drivers[0].calls)
