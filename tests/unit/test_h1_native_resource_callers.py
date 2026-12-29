"""Reviewed resource permissions reach real signup/login/readiness callers."""

from __future__ import annotations

from copy import deepcopy
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.bounty.h1_client import (
    H1ProgramSnapshot, H1ScopeDTO, H1ScopeElement,
    H1ScopeExclusionsSnapshot, HackerOneClient,
)
from core.bounty.h1_native_resources import native_resource_manifest_digest
from core.foundry.authorization import create_envelope
from core.foundry.h1_staged_signup import (
    h1_signup_recipe_review_token, is_reviewed_h1_signup_recipe,
)
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.recipe_store import save_recipe
from core.foundry.signup import SignupJobState, SignupOrchestrator
from core.foundry.vault import PersonaVault
from core.server.routers import h1_provisioned_login as login
from core.server.routers import h1_signup_readiness as readiness
from core.server.routers.foundry import StartSignupRequest, start_signup_endpoint
from core.server.routers.h1_signup_verification import (
    H1SignupRecipeReviewRequest, review_h1_signup_recipe_endpoint,
)
from tests.unit.test_foundry_replay import MockDriver


HANDLE = "resource_pilot"
ORIGIN = "https://stage.example.test"
URL = ORIGIN + "/signup"
RESOURCE = "https://static.example.test/signup.js?v=1"
USERNAME = "owned_researcher"


@pytest.fixture
def context(monkeypatch, tmp_path):
    for key, directory in (
        ("SENTINELFORGE_PERSONA_VAULT", "vault"),
        ("SENTINELFORGE_RECIPE_STORE", "recipes"),
        ("SENTINELFORGE_AUTHZ_STORE", "authz"),
    ):
        monkeypatch.setenv(key, str(tmp_path / directory))
    login._SESSIONS.clear()
    login._PACERS.clear()
    scope = H1ScopeDTO(
        handle=HANDLE,
        in_scope=[H1ScopeElement(host, "Domain", True, "Owned accounts") for host in (
            "stage.example.test", "static.example.test",
        )], out_of_scope=[],
    )
    monkeypatch.setattr(HackerOneClient, "credential_username", lambda _self: USERNAME)
    monkeypatch.setattr(HackerOneClient, "fetch_via_api", lambda _self, _handle: scope)
    monkeypatch.setattr(HackerOneClient, "fetch_program_via_api", lambda _self, _handle:
        H1ProgramSnapshot(HANDLE, "Owned test accounts", "open", "a" * 64))
    monkeypatch.setattr(HackerOneClient, "fetch_scope_exclusions_via_api", lambda _self, _handle:
        H1ScopeExclusionsSnapshot(HANDLE, (), "b" * 64))
    snapshot = fetch_h1_active_snapshot(HackerOneClient(), handle=HANDLE, target_url=URL)
    manifest = {
        "schema_version": 1, "h1_program_handle": HANDLE,
        "target_origin": ORIGIN, "h1_review_marker": snapshot.required_basis_marker,
        "source_url": URL, "document_sha256": "c" * 64,
        "resources": [{"url": RESOURCE, "resource_type": "script", "top_page_url": URL}],
    }
    digest = native_resource_manifest_digest(manifest)
    vault = PersonaVault()
    persona = vault.add_persona(label="Owned", email=USERNAME + "+alice@wearehackerone.com")
    recipe = SignupRecipe(
        service_handle="resource_signup", name="Owned signup", origin=ORIGIN,
        source="hand-written", provenance={
            "h1_review_marker": snapshot.required_basis_marker,
            "h1_researcher_username": USERNAME, "reviewed_url": URL,
            "native_resource_manifest": manifest,
            "native_resource_manifest_digest": digest,
        }, steps=[
            RecipeStep(kind=StepKind.NAVIGATE, url=URL),
            RecipeStep(kind=StepKind.WAIT_FOR, selector={"by": "css", "value": "input[name=email]"}),
            RecipeStep(kind=StepKind.FILL, selector={"by": "css", "value": "input[name=email]"}, value_binding="persona:email"),
            RecipeStep(kind=StepKind.CLICK, selector={"by": "css", "value": "button[type=submit]"}, metadata={"account_creation_submit": True}),
        ],
    )
    recipe.derive_required_persona_fields()
    save_recipe(recipe)
    return SimpleNamespace(
        scope=scope, snapshot=snapshot, manifest=manifest, digest=digest,
        vault=vault, persona=persona, recipe=recipe,
    )


def _signup_envelope(context, *, include_digest=True):
    return create_envelope(
        researcher_identity=USERNAME, target_handle=HANDLE, authorized_origins=[ORIGIN],
        authorization_basis=" ".join(filter(None, [
            context.snapshot.required_basis_marker,
            h1_signup_recipe_review_token(context.recipe),
            context.digest if include_digest else "",
        ])), allowed_workflows=[context.recipe.service_handle],
        signup_persona_ids_by_origin={ORIGIN: [context.persona.persona_id]},
        signup_recipe_ids_by_origin={ORIGIN: context.recipe.recipe_id},
        disclosure_attestation=True, max_accounts_per_service=1,
    )


def _use_page_contexts(context):
    context.manifest["schema_version"] = 3
    for resource in context.manifest["resources"]:
        resource["permission_basis"] = "h1_scope"
    context.manifest["page_contexts"] = [
        {"source_url": URL, "document_sha256": context.manifest["document_sha256"]},
        {"source_url": URL + "?email=" + context.persona.email.replace("+", "%2B") + "#name_and_password",
         "document_sha256": "d" * 64},
    ]
    context.digest = native_resource_manifest_digest(context.manifest)
    context.recipe.provenance["native_resource_manifest"] = context.manifest
    context.recipe.provenance["native_resource_manifest_digest"] = context.digest
    save_recipe(context.recipe)


@pytest.mark.asyncio
@pytest.mark.parametrize("page_contexts", [False, True])
async def test_recipe_review_returns_resource_digest_for_separate_signing(context, page_contexts):
    if page_contexts:
        _use_page_contexts(context)
    result = await review_h1_signup_recipe_endpoint(
        context.recipe.recipe_id, H1SignupRecipeReviewRequest(target_handle=HANDLE), _=True,
    )
    assert result["native_resource_manifest_digest"] == context.digest
    assert result["recipe_token"] == h1_signup_recipe_review_token(context.recipe)


@pytest.mark.asyncio
@pytest.mark.parametrize("mutation", ["missing_digest", "manifest_changed", "scope_changed"])
async def test_signup_manifest_drift_refuses_before_dispatch(context, monkeypatch, mutation):
    envelope = _signup_envelope(context, include_digest=mutation != "missing_digest")
    if mutation == "manifest_changed":
        context.recipe.provenance["native_resource_manifest"]["resources"][0]["url"] += "2"
        save_recipe(context.recipe)
    elif mutation == "scope_changed":
        context.scope.out_of_scope.append(H1ScopeElement("static.example.test", "Domain", False, "Excluded"))
    monkeypatch.setattr(
        "core.foundry.signup.get_orchestrator",
        lambda: pytest.fail("invalid resource binding reached dispatch"),
    )
    with pytest.raises(HTTPException) as refused:
        await start_signup_endpoint(StartSignupRequest(
            recipe_id=context.recipe.recipe_id, persona_id=context.persona.persona_id,
            envelope_id=envelope.envelope_id,
        ), _=True)
    assert refused.value.status_code == 409


def test_recipe_gate_requires_both_manifest_digest_and_exact_recipe_token(context):
    envelope = _signup_envelope(context)
    assert is_reviewed_h1_signup_recipe(
        context.recipe, context.persona, envelope, context.snapshot.required_basis_marker,
        credential_username=USERNAME,
    )
    envelope.authorization_basis = envelope.authorization_basis.replace(context.digest, "")
    envelope.sign()
    assert not is_reviewed_h1_signup_recipe(
        context.recipe, context.persona, envelope, context.snapshot.required_basis_marker,
        credential_username=USERNAME,
    )
    context.recipe.provenance.pop("native_resource_manifest_digest")
    envelope.authorization_basis = context.snapshot.required_basis_marker + " " + h1_signup_recipe_review_token(context.recipe)
    envelope.sign()
    assert not is_reviewed_h1_signup_recipe(
        context.recipe, context.persona, envelope, context.snapshot.required_basis_marker,
        credential_username=USERNAME,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("version", [1, 2, 3])
async def test_signup_runtime_installs_manifest_before_navigation(context, monkeypatch, version):
    if version == 3:
        _use_page_contexts(context)
        context.recipe.steps.insert(3, RecipeStep(
            kind=StepKind.NAVIGATE, url=context.manifest["page_contexts"][1]["source_url"],
        ))
        save_recipe(context.recipe)
    elif version == 2:
        context.manifest["schema_version"] = 2
        context.manifest["resources"][0]["permission_basis"] = "h1_scope"
        context.manifest["resources"].append({
            "url": "https://cdn.vendor.com/runtime.js", "resource_type": "script",
            "top_page_url": URL, "permission_basis": "observed_page_dependency",
        })
        context.digest = native_resource_manifest_digest(context.manifest)
        context.recipe.provenance["native_resource_manifest"] = context.manifest
        context.recipe.provenance["native_resource_manifest_digest"] = context.digest
        save_recipe(context.recipe)
    envelope = _signup_envelope(context)
    drivers = []

    class Driver(MockDriver):
        async def restrict_to_origins(self, origins, **kwargs):
            self.calls.append({"op": "restrict", "origins": origins, **kwargs})

        def set_h1_research_username(self, username):
            pass

        async def retain_for_persona(self, persona_id, *, pending_verification=False):
            self.calls.append({"op": "retain", "pending": pending_verification})

    async def factory():
        driver = Driver()
        drivers.append(driver)
        return driver

    orchestrator = SignupOrchestrator(driver_factory=factory, vault=context.vault)
    monkeypatch.setattr("core.foundry.signup.get_orchestrator", lambda: orchestrator)
    reviewed = await review_h1_signup_recipe_endpoint(
        context.recipe.recipe_id, H1SignupRecipeReviewRequest(target_handle=HANDLE), _=True,
    )
    assert reviewed["recipe_token"] == h1_signup_recipe_review_token(context.recipe)
    job = await start_signup_endpoint(StartSignupRequest(
        recipe_id=context.recipe.recipe_id, persona_id=context.persona.persona_id,
        envelope_id=envelope.envelope_id,
    ), _=True)
    result = await orchestrator.wait_for_job(job["job_id"])
    assert result.state is SignupJobState.UNVERIFIED
    assert drivers[0].calls[0] == {
        "op": "restrict", "origins": [ORIGIN], "lockdown_mode": True,
        "native_resource_manifest": context.manifest,
        "native_resource_manifest_digest": context.digest,
    }
    assert any(item["op"] == "navigate" for item in drivers[0].calls)
    if version == 3:
        assert any(
            item["op"] == "navigate" and item["url"] == context.manifest["page_contexts"][1]["source_url"]
            for item in drivers[0].calls
        )
    assert drivers[0].calls[-1] == {"op": "retain", "pending": True}


@pytest.mark.asyncio
async def test_signup_rechecks_resource_scope_before_reserving_attempt_or_launch(context):
    envelope = _signup_envelope(context)
    launches = []

    async def factory():
        launches.append(True)
        raise RuntimeError("unexpected launch")

    orchestrator = SignupOrchestrator(driver_factory=factory, vault=context.vault)
    job = await orchestrator.start(
        context.recipe.recipe_id, context.persona.persona_id,
        envelope_id=envelope.envelope_id, native_egress_origin=ORIGIN,
        h1_credential_username=USERNAME,
        reviewed_objects=(context.recipe, context.persona, envelope, context.snapshot.required_basis_marker),
    )
    context.scope.out_of_scope.append(
        H1ScopeElement("static.example.test", "Domain", False, "Removed resource scope"),
    )
    result = await orchestrator.wait_for_job(job.job_id)
    assert result.state is SignupJobState.FAILED
    assert launches == []
    assert context.vault.audit_records() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("page_contexts", [False, True])
async def test_manifest_readiness_observes_form_without_signup(context, monkeypatch, page_contexts):
    if page_contexts:
        _use_page_contexts(context)
    envelope = create_envelope(
        researcher_identity=USERNAME, target_handle=HANDLE, authorized_origins=[ORIGIN],
        authorization_basis=" ".join([
            context.snapshot.required_basis_marker, h1_signup_recipe_review_token(context.recipe),
            context.digest,
        ]), allowed_workflows=[readiness.WORKFLOW], disclosure_attestation=True,
        max_accounts_per_service=0,
    )
    calls = []

    class Driver:
        @classmethod
        async def launch(cls, **kwargs):
            calls.append("launch")
            return cls()

        async def restrict_to_origins(self, origins, **kwargs):
            calls.append((origins, kwargs))

        def set_h1_research_username(self, username):
            pass

        async def navigate(self, url):
            calls.append("navigate")

        async def wait_for(self, selector, timeout):
            pass

        async def current_url(self):
            return URL

        async def h1_signup_readiness_snapshot(self, url):
            return {"form_count": 1, "input_count": 2, "recaptcha_script_present": False, "recaptcha_execute_present": False}

        async def close(self):
            calls.append("close")

    monkeypatch.setattr(readiness, "GhostNativeDriver", Driver)
    result = await readiness.observe_h1_signup_readiness_endpoint(readiness.H1SignupReadinessRequest(
        recipe_id=context.recipe.recipe_id, target_handle=HANDLE, target_url=URL,
        envelope_id=envelope.envelope_id,
    ), _=True)
    assert result["status"] == "form_available"
    assert result["signup_submit_clicked"] is False
    assert result["account_attempt_reserved"] is False
    assert calls[1] == ([ORIGIN], {
        "lockdown_mode": True, "native_resource_manifest": context.manifest,
        "native_resource_manifest_digest": context.digest,
    })
    assert calls[-1] == "close"
    assert context.vault.audit_records() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("signed", [True, False])
@pytest.mark.parametrize("page_contexts", [False, True])
async def test_provisioned_login_manifest_is_bound_before_navigation(context, monkeypatch, signed, page_contexts):
    if page_contexts:
        _use_page_contexts(context)
    req = login.ProvisionedLoginReviewRequest(
        h1_program_handle=HANDLE, persona_id=context.persona.persona_id,
        login_url=URL, identity_url=ORIGIN + "/api/me", email_pointer="/email",
        native_resource_manifest=context.manifest,
        native_resource_manifest_digest=context.digest,
    )
    reviewed = await login.review_provisioned_login(req, _=None)
    assert reviewed["native_resource_manifest_digest"] == context.digest
    envelope = create_envelope(
        researcher_identity=USERNAME, target_handle=HANDLE, authorized_origins=[ORIGIN],
        authorization_basis=" ".join(filter(None, [
            context.snapshot.required_basis_marker, reviewed["review_ref"],
            context.digest if signed else "",
        ])), allowed_workflows=[reviewed["workflow"]],
        provisioned_persona_ids_by_origin={ORIGIN: [context.persona.persona_id]},
        disclosure_attestation=True,
    )
    calls = []

    async def no_existing(_persona):
        raise login.PersonaWindowUnavailable("absent")

    monkeypatch.setattr(login, "persona_session_binding", no_existing)

    class Driver:
        session_id = "owned-session"

        @classmethod
        async def launch(cls, **kwargs):
            calls.append("launch")
            return cls()

        async def restrict_to_origins(self, origins, **kwargs):
            calls.append((origins, kwargs))

        def set_h1_research_username(self, username):
            pass

        async def navigate(self, url):
            calls.append("navigate")

        async def current_url(self):
            return URL

        async def retain_for_persona(self, persona, **kwargs):
            calls.append("retain")

        async def close(self):
            calls.append("close")

    monkeypatch.setattr(login, "GhostNativeDriver", Driver)
    request = login.ProvisionedLoginStartRequest(
        **req.model_dump(), review_ref=reviewed["review_ref"], envelope_id=envelope.envelope_id,
    )
    if not signed:
        with pytest.raises(HTTPException, match="not_authorized"):
            await login.start_provisioned_login(request, _=None)
        assert calls == []
        return
    result = await login.start_provisioned_login(request, _=None)
    assert result["state"] == "pending_identity"
    assert calls == ["launch", ([ORIGIN], {
        "lockdown_mode": True, "native_resource_manifest": context.manifest,
        "native_resource_manifest_digest": context.digest,
    }), "navigate", "retain"]

    async def changed_binding(_persona):
        return SimpleNamespace(
            session_id="owned-session", current_url=URL,
            native_resource_manifest_digest="h1_native_resource_sha256:" + "0" * 64,
        )

    monkeypatch.setattr(login, "persona_session_binding", changed_binding)
    with pytest.raises(HTTPException, match="window_changed"):
        await login.verify_provisioned_login(
            login.ProvisionedLoginSessionRequest(session_ref=result["session_ref"]), _=None,
        )
    assert not login._SESSIONS[result["session_ref"]].verification_attempted


@pytest.mark.asyncio
async def test_provisioned_login_manifest_digest_changes_review_and_rejects_drift(context):
    req = login.ProvisionedLoginReviewRequest(
        h1_program_handle=HANDLE, persona_id=context.persona.persona_id,
        login_url=URL, identity_url=ORIGIN + "/api/me", email_pointer="/email",
    )
    plain = await login.review_provisioned_login(req, _=None)
    req.native_resource_manifest = deepcopy(context.manifest)
    req.native_resource_manifest_digest = context.digest
    with_manifest = await login.review_provisioned_login(req, _=None)
    assert with_manifest["review_ref"] != plain["review_ref"]
    req.native_resource_manifest["resources"][0]["url"] += "2"
    with pytest.raises(HTTPException, match="binding_invalid"):
        await login.review_provisioned_login(req, _=None)


@pytest.mark.asyncio
@pytest.mark.parametrize("mutation", ["context_url", "context_document", "primary_navigation"])
async def test_signup_page_context_drift_refuses_before_dispatch(context, monkeypatch, mutation):
    _use_page_contexts(context)
    envelope = _signup_envelope(context)
    if mutation == "context_url":
        context.manifest["page_contexts"][1]["source_url"] = URL + "?email=other@example.test#name_and_password"
    elif mutation == "context_document":
        context.manifest["page_contexts"][1]["document_sha256"] = "e" * 64
    else:
        context.recipe.steps[0].url = context.manifest["page_contexts"][1]["source_url"]
    save_recipe(context.recipe)
    monkeypatch.setattr(
        "core.foundry.signup.get_orchestrator",
        lambda: pytest.fail("changed page context reached signup dispatch"),
    )
    with pytest.raises(HTTPException) as refused:
        await start_signup_endpoint(StartSignupRequest(
            recipe_id=context.recipe.recipe_id, persona_id=context.persona.persona_id,
            envelope_id=envelope.envelope_id,
        ), _=True)
    assert refused.value.status_code == 409


@pytest.mark.asyncio
@pytest.mark.parametrize("mutation", ["query", "fragment", "unselected", "unsigned"])
async def test_signup_continuation_requires_exact_signed_context(context, monkeypatch, mutation):
    _use_page_contexts(context)
    continuation = context.manifest["page_contexts"][1]["source_url"]
    if mutation == "query":
        continuation = continuation.replace("%2Balice", "%2Bother")
    elif mutation == "fragment":
        continuation = continuation.replace("#name_and_password", "#other")
    elif mutation == "unselected":
        continuation = ORIGIN + "/other#name_and_password"
    context.recipe.steps.insert(3, RecipeStep(kind=StepKind.NAVIGATE, url=continuation))
    save_recipe(context.recipe)
    envelope = _signup_envelope(context, include_digest=mutation != "unsigned")
    monkeypatch.setattr(
        "core.foundry.signup.get_orchestrator",
        lambda: pytest.fail("unreviewed continuation reached signup dispatch"),
    )
    if mutation != "unsigned":
        with pytest.raises(HTTPException, match="navigation_unreviewed"):
            await review_h1_signup_recipe_endpoint(
                context.recipe.recipe_id, H1SignupRecipeReviewRequest(target_handle=HANDLE), _=True,
            )
    with pytest.raises(HTTPException) as refused:
        await start_signup_endpoint(StartSignupRequest(
            recipe_id=context.recipe.recipe_id, persona_id=context.persona.persona_id,
            envelope_id=envelope.envelope_id,
        ), _=True)
    assert refused.value.status_code == 409
