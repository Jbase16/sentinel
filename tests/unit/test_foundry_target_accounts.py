"""Profiles bind existing recorded flows without minting target authority."""
from __future__ import annotations

import json
from dataclasses import replace

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from core.foundry import recipe_store
from core.foundry.authorization import create_envelope, get_envelope, save_envelope
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.target_accounts import (
    TargetAccountProfile, list_target_account_profiles,
    load_target_account_profile, save_target_account_profile,
)
from core.server.routers import target_accounts as router
from core.server.routers.auth import verify_sensitive_token


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))


def profile_for(handle="example", origin="https://app.example.com"):
    login = SignupRecipe(
        service_handle=handle, name="Recorded login", origin=origin,
        provenance={"purpose": "login"}, steps=[
            RecipeStep(StepKind.NAVIGATE, url=origin + "/login"),
            RecipeStep(StepKind.FILL, selector={"by": "css", "value": "#email"}, value_binding="persona:email"),
            RecipeStep(StepKind.FILL, selector={"by": "css", "value": "#password"}, value_binding="persona:password"),
            RecipeStep(StepKind.CLICK, selector={"by": "css", "value": "button"}),
            RecipeStep(StepKind.WAIT_FOR, selector={"by": "css", "value": "#account"}),
        ],
    )
    signup = SignupRecipe(
        service_handle=handle, name="Recorded signup", origin=origin, steps=[
            RecipeStep(StepKind.NAVIGATE, url=origin + "/signup"),
            RecipeStep(StepKind.CLICK, selector={"by": "css", "value": "button"}, metadata={"account_creation_submit": True}),
        ],
    )
    recipe_store.save_recipe(login)
    recipe_store.save_recipe(signup)
    envelope = create_envelope(
        researcher_identity="researcher", target_handle=handle, authorized_origins=[origin],
        authorization_basis="explicit owned account acquisition",
        allowed_workflows=["h1_account_acquisition", "behavioral_object_authorization"], disclosure_attestation=True,
    )
    return TargetAccountProfile(
        program_handle=handle, origin=origin, login_recipe_id=login.recipe_id,
        signup_recipe_id=signup.recipe_id, identity_url=origin + "/api/me",
        email_pointer="/user/email", allow_signup=True,
        authorization_envelope_id=envelope.envelope_id,
    ), login, signup


def test_round_trip_private_stable_storage_across_targets(tmp_path):
    first, _, _ = profile_for()
    second, _, _ = profile_for("other", "https://other.example.org")
    saved = save_target_account_profile(first)
    save_target_account_profile(second)
    assert load_target_account_profile(first.program_handle, first.origin) == saved
    assert len(saved.recipe_hashes) == 2
    assert len(list_target_account_profiles()) == 2
    path = tmp_path / "target_account_profiles" / (saved.profile_id + ".json")
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    updated = save_target_account_profile(replace(saved, max_accounts=3))
    assert updated.profile_id == saved.profile_id
    assert len(list(path.parent.glob("*.json"))) == 2
    assert not list(path.parent.glob("*.tmp"))
    assert load_target_account_profile("missing", first.origin) is None


@pytest.mark.parametrize("changes", [
    {"origin": "http://app.example.com"},
    {"origin": "https://app.example.com/"},
    {"origin": "https://name:secret@app.example.com"},
    {"identity_url": "https://outside.example.org/me"},
    {"identity_url": "https://app.example.com/me?token=bad"},
    {"identity_url": "https://name:secret@app.example.com/me"},
    {"email_pointer": "email"},
    {"email_pointer": "/user/~2email"},
    {"max_accounts": 4},
    {"max_accounts": True},
    {"allow_signup": "true"},
    {"provided_persona_ids": ["a", "a"]},
    {"provided_persona_ids": ["../escape"]},
    {"signup_recipe_id": None},
    {"auth_mode": "airtable_hydration_cookie"},
    {"research_mode": "arbitrary_execution"},
    {"research_mode": []},
    {"native_resource_manifest_digest": "unbound"},
])
def test_rejects_invalid_profile(changes):
    profile, _, _ = profile_for()
    with pytest.raises(ValueError):
        save_target_account_profile(replace(profile, **changes))


@pytest.mark.parametrize("change", ["off_origin", "generated", "literal", "query", "timeout", "creation", "purpose", "no_wait"])
def test_rejects_login_recipe_that_can_create_or_leave_origin(change):
    profile, login, _ = profile_for()
    if change == "off_origin":
        login.steps[0].url = "https://outside.example.org/login"
    elif change == "generated":
        login.steps[2].value_binding = "generated:password"
    elif change == "literal":
        login.steps[2].value_binding = "literal:secret"
    elif change == "query":
        login.steps[0].url += "?token=bad"
    elif change == "timeout":
        login.steps[-1].timeout_s = 121
    elif change == "creation":
        login.steps[3].metadata["account_creation_submit"] = True
    elif change == "purpose":
        login.provenance.clear()
    else:
        login.steps.pop()
    recipe_store.save_recipe(login)
    with pytest.raises(ValueError, match="recipe_invalid"):
        save_target_account_profile(profile)


@pytest.mark.parametrize("change", ["modified", "missing", "ambiguous", "malformed"])
def test_rejects_stale_missing_ambiguous_or_malformed_recipe(change):
    profile, login, _ = profile_for()
    save_target_account_profile(profile)
    path = recipe_store._store_dir() / f"{login.service_handle}-{login.recipe_id}.json"
    if change == "modified":
        login.steps[1].selector["value"] = "#changed"
        recipe_store.save_recipe(login)
    elif change == "missing":
        path.unlink()
    elif change == "ambiguous":
        (path.parent / f"duplicate-{login.recipe_id}.json").write_text("malformed duplicate")
    else:
        path.write_text("malformed")
    with pytest.raises(ValueError, match="invalid_or_stale"):
        load_target_account_profile(profile.program_handle, profile.origin)


def test_refuses_unknown_persisted_fields_and_wrong_key(tmp_path):
    profile, _, _ = profile_for()
    saved = save_target_account_profile(profile)
    path = tmp_path / "target_account_profiles" / (saved.profile_id + ".json")
    value = json.loads(path.read_text())
    value["password"] = "not-allowed"
    path.write_text(json.dumps(value))
    with pytest.raises(ValueError, match="invalid_or_stale"):
        load_target_account_profile(profile.program_handle, profile.origin)
    del value["password"]
    value["program_handle"] = "changed"
    path.write_text(json.dumps(value))
    with pytest.raises(ValueError, match="invalid_or_stale"):
        load_target_account_profile(profile.program_handle, profile.origin)


def test_route_save_list_get_and_auth_dependency():
    profile, _, _ = profile_for()
    app = FastAPI()
    app.include_router(router.router, prefix="/foundry")
    calls = []

    async def authenticated():
        calls.append(True)
        return True

    app.dependency_overrides[verify_sensitive_token] = authenticated
    client = TestClient(app)
    body = profile.to_dict()
    body.pop("recipe_hashes")
    saved = client.post("/foundry/target-account-profiles", json=body)
    assert saved.status_code == 200
    assert saved.json()["recipe_hashes"]
    assert client.get("/foundry/target-account-profiles").json()["profiles"] == [saved.json()]
    assert client.get("/foundry/target-account-profiles/example", params={"origin": profile.origin}).json() == saved.json()
    assert client.get("/foundry/target-account-profiles/unknown", params={"origin": profile.origin}).status_code == 404
    assert len(calls) == 4
    assert client.post("/foundry/target-account-profiles", json={**body, "password": "bad"}).status_code == 422

    async def denied():
        raise HTTPException(401, "test denied")

    app.dependency_overrides[verify_sensitive_token] = denied
    assert client.get("/foundry/target-account-profiles").status_code == 401
    assert client.post("/foundry/target-account-profiles", json=body).status_code == 401


@pytest.mark.parametrize("change", ["missing", "expired", "unsigned", "handle", "origin", "broader", "workflow", "witness_workflow", "budget"])
def test_rejects_unapproved_or_broader_authority(change):
    profile, _, _ = profile_for()
    envelope = get_envelope(profile.authorization_envelope_id)
    if change == "missing":
        profile.authorization_envelope_id = "0" * 32
    else:
        if change == "expired":
            envelope.expires_at = 1
        elif change == "unsigned":
            envelope.disclosure_attestation = False
        elif change == "handle":
            envelope.target_handle = "other"
        elif change == "origin":
            envelope.authorized_origins = ["https://different.example.com"]
        elif change == "broader":
            envelope.authorized_origins.append("https://different.example.com")
        elif change == "workflow":
            envelope.allowed_workflows = ["signup"]
        elif change == "witness_workflow":
            envelope.allowed_workflows = ["h1_account_acquisition"]
        else:
            envelope.max_accounts_per_service = 1
        save_envelope(envelope)
    with pytest.raises(ValueError, match="authorization_invalid"):
        save_target_account_profile(profile)


def test_native_resource_manifest_requires_matching_origin_program_and_digest():
    from core.bounty.h1_native_resources import native_resource_manifest_digest

    profile, _, _ = profile_for()
    manifest = {
        "schema_version": 1, "target_origin": profile.origin,
        "h1_program_handle": profile.program_handle,
        "h1_review_marker": "h1_active_review_sha256:" + "a" * 64,
        "source_url": profile.origin + "/login", "document_sha256": "b" * 64,
        "resources": [{"url": "https://static.example.net/login.js",
                       "resource_type": "script", "top_page_url": profile.origin + "/login"}],
    }
    profile.native_resource_manifest = manifest
    profile.native_resource_manifest_digest = native_resource_manifest_digest(manifest)
    saved = save_target_account_profile(profile)
    assert load_target_account_profile(profile.program_handle, profile.origin) == saved
    profile.native_resource_manifest_digest = "h1_native_resource_sha256:" + "0" * 64
    with pytest.raises(ValueError, match="resource_binding_invalid"):
        save_target_account_profile(profile)
    manifest["h1_program_handle"] = "other"
    profile.native_resource_manifest_digest = native_resource_manifest_digest(manifest)
    with pytest.raises(ValueError, match="resource_binding_invalid"):
        save_target_account_profile(profile)


def test_airtable_profile_uses_existing_staging_identity_adapter():
    from core.foundry.h1_airtable_research_identity import AIRTABLE_RESEARCH_EMAIL_POINTER

    profile, _, _ = profile_for("airtable", "https://staging.airtable.com")
    profile = replace(profile, identity_url=profile.origin + "/",
                      email_pointer=AIRTABLE_RESEARCH_EMAIL_POINTER,
                      auth_mode="airtable_hydration_cookie")
    saved = save_target_account_profile(profile)
    assert load_target_account_profile(profile.program_handle, profile.origin) == saved
    with pytest.raises(ValueError, match="auth_mode_origin_invalid"):
        save_target_account_profile(replace(profile, email_pointer="/email"))


def test_research_profile_roundtrip_and_legacy_default(tmp_path):
    profile, _, _ = profile_for()
    saved = save_target_account_profile(replace(profile, research_mode="h1_derived_artifact_capture"))
    assert load_target_account_profile(profile.program_handle, profile.origin).research_mode == "h1_derived_artifact_capture"
    path = tmp_path / "target_account_profiles" / (saved.profile_id + ".json")
    value = json.loads(path.read_text())
    del value["research_mode"]
    path.write_text(json.dumps(value))
    assert load_target_account_profile(profile.program_handle, profile.origin).research_mode is None


def test_research_route_rejects_unsupported_mode():
    profile, _, _ = profile_for()
    body = profile.to_dict()
    body.pop("recipe_hashes")
    app = FastAPI()
    app.include_router(router.router, prefix="/foundry")
    app.dependency_overrides[verify_sensitive_token] = lambda: True
    client = TestClient(app)
    response = client.post("/foundry/target-account-profiles", json={
        **body, "research_mode": "h1_derived_artifact_capture",
    })
    assert response.status_code == 200
    assert response.json()["research_mode"] == "h1_derived_artifact_capture"
    assert client.post("/foundry/target-account-profiles", json={
        **body, "research_mode": "arbitrary_execution",
    }).status_code == 422
