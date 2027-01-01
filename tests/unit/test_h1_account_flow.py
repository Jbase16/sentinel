"""URL account flow composes real Foundry stores, replay, and identity proofs."""

from __future__ import annotations

import asyncio
import json
import uuid
from dataclasses import replace
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from fastapi import HTTPException

from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.bounty.h1_client import (
    H1ProgramSnapshot, H1ScopeDTO, H1ScopeElement, H1ScopeExclusionsSnapshot, HackerOneClient,
)
from core.bounty.h1_native_resources import native_resource_manifest_digest
from core.foundry.authorization import AuthorizationDenied, create_envelope, get_envelope, save_envelope
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.recipe_store import save_recipe
from core.foundry.signup import SignupJobState, SignupOrchestrator
from core.foundry.target_accounts import TargetAccountProfile, save_target_account_profile
from core.foundry.vault import PersonaVault
from core.server import h1_account_flow as flow, h1_account_recovery as recovery
from core.server.routers import h1_provisioned_login as login
from core.server.routers import h1_signup_verification as verification
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse


@pytest.fixture
def harness(monkeypatch, tmp_path):
    for name, suffix in (
        ("SENTINEL_DATA_DIR", "data"), ("SENTINELFORGE_PERSONA_VAULT", "vault"),
        ("SENTINELFORGE_AUTHZ_STORE", "authz"), ("SENTINELFORGE_RECIPE_STORE", "recipes"),
    ):
        monkeypatch.setenv(name, str(tmp_path / suffix))
    login._SESSIONS.clear()
    login._PACERS.clear()
    verification._PACERS.clear()
    monkeypatch.setattr(flow, "_LOCK", asyncio.Lock())
    state = SimpleNamespace(origins={}, policies={}, windows={}, drivers={}, calls=[],
                            wrong_identity=False, username="researcher", on_ready=None,
                            rekey_unavailable=False, pause_fill=None,
                            fill_entered=asyncio.Event(), auth_statuses={}, on_identity=None)
    vault = PersonaVault()

    monkeypatch.setattr(HackerOneClient, "credential_username", lambda _self: state.username)
    monkeypatch.setattr(HackerOneClient, "fetch_program_via_api", lambda _self, handle: H1ProgramSnapshot(
        handle, state.policies.get(handle, "Owned accounts only"), "open",
        "b" * 64 if handle in state.policies else "a" * 64,
    ))
    monkeypatch.setattr(HackerOneClient, "fetch_via_api", lambda _self, handle, **_kwargs: H1ScopeDTO(
        handle, [H1ScopeElement(urlsplit(state.origins[handle]).hostname, "Domain", True, None),
                 H1ScopeElement("static.example.test", "Domain", True, None)], [],
    ))
    monkeypatch.setattr(HackerOneClient, "fetch_scope_exclusions_via_api", lambda _self, handle: H1ScopeExclusionsSnapshot(
        handle, (), "c" * 64,
    ))

    class Driver:
        def __init__(self):
            self.session_id = uuid.uuid4().hex
            self.url = ""
            self.email = ""
            self.native_resource_manifest = None
            self.native_resource_manifest_digest = None
            state.drivers[self.session_id] = self
            state.calls.append(("launch", self.session_id))

        @classmethod
        async def launch(cls, **_kwargs):
            return cls()

        @classmethod
        async def from_pending_window(cls, session_id, pending_id):
            assert state.windows[pending_id] == session_id
            return state.drivers[session_id]

        def set_h1_research_username(self, username):
            assert username == state.username

        async def restrict_to_origins(self, origins, *, lockdown_mode,
                                      native_resource_manifest=None,
                                      native_resource_manifest_digest=None):
            assert lockdown_mode is True and len(origins) == 1
            self.origin = origins[0]
            self.native_resource_manifest = native_resource_manifest
            self.native_resource_manifest_digest = native_resource_manifest_digest

        async def navigate(self, url):
            assert url.startswith(self.origin + "/")
            state.calls.append(("navigate", url))
            self.url = url

        async def current_url(self):
            return self.url

        async def fill(self, selector, value):
            if state.pause_fill is not None:
                state.fill_entered.set()
                await state.pause_fill.wait()
            state.calls.append(("fill", selector["value"]))
            if selector["value"] == "#email":
                self.email = value

        async def click(self, selector):
            state.calls.append(("click", selector["value"]))
            self.url = self.origin + "/app"

        async def wait_for(self, selector, timeout_s):
            state.calls.append(("ready", selector["value"]))
            if state.on_ready:
                state.on_ready()

        async def retain_for_persona(self, pending, **kwargs):
            assert kwargs.get("pending_verification") is True
            state.windows[pending] = self.session_id

        async def close(self):
            state.calls.append(("close", self.session_id))

    async def driver_factory():
        return Driver()

    orchestrator = SignupOrchestrator(driver_factory=driver_factory, vault=vault)
    monkeypatch.setattr("core.foundry.signup._ORCH_SINGLETON", orchestrator)
    monkeypatch.setattr(login, "GhostNativeDriver", Driver)
    monkeypatch.setattr(recovery, "GhostNativeDriver", Driver)

    async def binding(persona_id):
        if persona_id not in state.windows:
            raise login.PersonaWindowUnavailable("window closed")
        session = state.windows[persona_id]
        driver = state.drivers[session]
        return SimpleNamespace(
            persona_id=persona_id, session_id=session, current_url=driver.url,
            native_resource_manifest=driver.native_resource_manifest,
            native_resource_manifest_digest=driver.native_resource_manifest_digest,
        )

    async def rekey(pending, persona_id, session):
        if state.rekey_unavailable:
            raise login.PersonaWindowUnavailable("temporary rekey failure")
        assert state.windows.pop(pending) == session
        state.windows[persona_id] = session
        state.calls.append(("rekey", persona_id))

    async def close_pending(pending, session):
        assert state.windows.pop(pending) == session
        state.calls.append(("close_pending", pending))

    async def close_retained(persona_id, session):
        assert state.windows.pop(persona_id) == session
        state.calls.append(("retire", session))

    class Transport:
        def __init__(self, *, scope_filter):
            self.allowed = scope_filter

        async def send_bound(self, pending, session, req, *, identity_verification=False,
                             omit_credentials=False, provisioned_identity_verification=False):
            assert (identity_verification or provisioned_identity_verification) and self.allowed(req.url)
            assert state.windows[pending] == session
            state.calls.append(("identity", omit_credentials))
            email = "wrong@example.test" if state.wrong_identity else state.drivers[session].email
            mode = "anonymous_cookie_omit" if omit_credentials else "cookie_only"
            if state.on_identity:
                state.on_identity(session, omit_credentials)
            return SessionBoundReplayResponse(
                response=ReplayResponse(status=401 if omit_credentials else state.auth_statuses.get(session, 200),
                                        body="" if omit_credentials else json.dumps({"email": email})),
                persona=pending, session_id=session,
                auth_mode="provisioned_" + mode if provisioned_identity_verification else mode,
            )

    class Pacer:
        def __init__(self, **_kwargs):
            pass

        async def before_request(self):
            pass

    for module in (login, verification):
        monkeypatch.setattr(module, "persona_session_binding", binding)
        monkeypatch.setattr(module, "rekey_pending_persona_window", rekey)
        monkeypatch.setattr(module, "SNDReplayTransport", Transport)
        monkeypatch.setattr(module, "H1RequestPacer", Pacer)
    monkeypatch.setattr("core.server.routers.driver.persona_session_binding", binding)
    monkeypatch.setattr("core.server.routers.driver.close_retained_persona_window", close_retained)
    monkeypatch.setattr(recovery, "close_retained_persona_window", close_retained)
    monkeypatch.setattr(recovery, "close_pending_persona_window", close_pending)
    yield SimpleNamespace(state=state, vault=vault, orchestrator=orchestrator)
    login._SESSIONS.clear()
    login._PACERS.clear()
    verification._PACERS.clear()


def _case(harness, *, handle="notebook", origin="https://notebook.example.test",
          provided=2, allow_signup=True):
    harness.state.origins[handle] = origin
    current = fetch_h1_active_snapshot(HackerOneClient(), handle=handle, target_url=origin + "/app")
    marker = current.required_basis_marker
    parent = create_envelope(
        researcher_identity="researcher", target_handle=handle, authorized_origins=[origin],
        authorization_basis="Owned account acquisition " + marker,
        allowed_workflows=[flow.WORKFLOW, flow.ELECTION_WORKFLOW],
        disclosure_attestation=True, max_accounts_per_service=2,
    )
    login_recipe = SignupRecipe(
        service_handle=handle + "_login", name="Recorded login", origin=origin,
        provenance={"purpose": "login"}, steps=[
            RecipeStep(StepKind.NAVIGATE, url=origin + "/login"),
            RecipeStep(StepKind.FILL, selector={"by": "css", "value": "#email"}, value_binding="persona:email"),
            RecipeStep(StepKind.FILL, selector={"by": "css", "value": "#password"}, value_binding="persona:password"),
            RecipeStep(StepKind.CLICK, selector={"by": "css", "value": "#login"}),
            RecipeStep(StepKind.WAIT_FOR, selector={"by": "css", "value": "#workspace"}),
        ],
    )
    signup = SignupRecipe(
        service_handle=handle + "_signup", name="Recorded signup", origin=origin,
        provenance={"h1_review_marker": marker, "h1_researcher_username": "researcher",
                    "reviewed_url": origin + "/signup"}, steps=[
            RecipeStep(StepKind.NAVIGATE, url=origin + "/signup"),
            RecipeStep(StepKind.FILL, selector={"by": "css", "value": "#email"}, value_binding="persona:email"),
            RecipeStep(StepKind.CLICK, selector={"by": "css", "value": "#signup"},
                       metadata={"account_creation_submit": True}),
        ],
    )
    save_recipe(login_recipe)
    save_recipe(signup)
    personas = [harness.vault.add_persona(
        label=f"Owned {index}", email=f"researcher+{handle}{index}@wearehackerone.com",
        password="synthetic-existing-password",
    ) for index in range(provided)]
    profile = save_target_account_profile(TargetAccountProfile(
        program_handle=handle, origin=origin, login_recipe_id=login_recipe.recipe_id,
        signup_recipe_id=signup.recipe_id, identity_url=origin + "/api/me", email_pointer="/email",
        authorization_envelope_id=parent.envelope_id,
        provided_persona_ids=[persona.persona_id for persona in personas], allow_signup=allow_signup,
    ))
    return SimpleNamespace(profile=profile, parent=parent, current=current, login=login_recipe,
                           signup=signup, personas=personas, target=origin + "/app")


async def _prepare(case, **kwargs):
    return await flow.prepare_account_flow(
        target_url=case.target, current=case.current,
        scope_filter=kwargs.get("scope_filter", lambda _url: True),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("handle,origin", [
    ("notebook", "https://notebook.example.test"),
    ("teamspace", "https://teamspace.example.test"),
])
async def test_two_targets_reuse_owned_accounts_through_real_login_and_identity_proof(harness, handle, origin):
    case = _case(harness, handle=handle, origin=origin, allow_signup=False)
    plan = await _prepare(case)
    election = get_envelope(plan.election_envelope_id)
    assert election.is_approved()
    assert election.authorized_origins == [origin]
    assert election.expires_at == case.parent.expires_at
    assert election.provisioned_persona_ids_by_origin == {origin: list(plan.persona_ids)}
    assert not harness.state.calls  # Preparation grants no native/target action.
    result = await flow.execute_account_flow(plan)
    assert result["status"] == "ready"
    assert [account["source"] for account in result["accounts"]] == ["reused", "reused"]
    assert set(harness.state.windows) == set(plan.persona_ids)
    assert len(harness.vault.list_personas()) == 2
    assert not harness.vault.audit_records()
    assert [value for kind, value in harness.state.calls if kind == "identity"] == [True, False, True, False]
    assert "synthetic-existing-password" not in json.dumps(result)


@pytest.mark.asyncio
async def test_missing_accounts_use_real_signup_verifier_and_rerun_relogs_without_duplicate_registration(harness):
    case = _case(harness, provided=0)
    plan = await _prepare(case)
    assert not plan.known_persona_ids
    assert len(harness.vault.list_personas()) == 2
    assert not harness.state.calls
    result = await flow.execute_account_flow(plan)
    assert [account["source"] for account in result["accounts"]] == ["created", "created"]
    assert len(harness.vault.active_account_successes()) == 2
    assert all(job.state is SignupJobState.VERIFIED for job in harness.orchestrator.list_jobs())
    harness.state.windows.clear()  # Browser/process loss does not delete saved credentials.
    resumed = await _prepare(case)
    assert set(resumed.persona_ids) == set(plan.persona_ids)
    assert set(resumed.known_persona_ids) == set(plan.persona_ids)
    rerun = await flow.execute_account_flow(resumed)
    assert [account["source"] for account in rerun["accounts"]] == ["reused", "reused"]
    assert len(harness.vault.list_personas()) == 2
    assert len(harness.orchestrator.list_jobs()) == 2
    assert len(harness.vault.active_account_successes()) == 2
    assert sum(item == ("click", "#signup") for item in harness.state.calls) == 2


@pytest.mark.asyncio
async def test_one_provided_account_only_creates_the_missing_peer(harness):
    case = _case(harness, provided=1)
    result = await flow.execute_account_flow(await _prepare(case))
    assert [account["source"] for account in result["accounts"]] == ["reused", "created"]
    assert len(harness.vault.active_account_successes()) == 1
    assert len(harness.vault.list_personas()) == 2


@pytest.mark.asyncio
async def test_repeat_preparation_reuses_allocated_identities_before_signup(harness):
    case = _case(harness, provided=0)
    first = await _prepare(case)
    second = await _prepare(case)
    assert set(first.persona_ids) == set(second.persona_ids)
    assert len(harness.vault.list_personas()) == 2
    assert not harness.state.calls


@pytest.mark.asyncio
async def test_exact_registered_origin_chooses_configured_program_without_catalog_lookup(harness, monkeypatch):
    case = _case(harness)
    monkeypatch.setattr("core.bounty.h1_target_resolution.resolve_h1_program_handle",
                        lambda *_args, **_kwargs: pytest.fail("unexpected catalog discovery"))
    assert await flow.resolve_account_program(case.target) == case.profile.program_handle


@pytest.mark.asyncio
async def test_unregistered_target_uses_catalog_resolver_without_hostname_guess(harness, monkeypatch):
    _case(harness)
    calls = []

    def resolve(client, *, target_url):
        assert isinstance(client, HackerOneClient)
        calls.append(target_url)
        return "different-program-brand"

    monkeypatch.setattr("core.bounty.h1_target_resolution.resolve_h1_program_handle", resolve)
    assert await flow.resolve_account_program("https://new.example.test/app") == "different-program-brand"
    assert calls == ["https://new.example.test/app"]


@pytest.mark.asyncio
async def test_multiple_configured_programs_for_same_origin_are_ambiguous(harness):
    first = _case(harness)
    _case(harness, handle="different", origin=first.profile.origin)
    with pytest.raises(flow.AccountFlowError, match="program_ambiguous"):
        await flow.resolve_account_program(first.target)


@pytest.mark.asyncio
async def test_unrelated_expired_profile_does_not_block_current_target_resolution(harness, monkeypatch):
    old = _case(harness)
    current = _case(harness, handle="teamspace", origin="https://teamspace.example.test")
    old.parent.expires_at = old.parent.created_at - 1
    save_envelope(old.parent)
    monkeypatch.setattr("core.bounty.h1_target_resolution.resolve_h1_program_handle",
                        lambda *_args, **_kwargs: pytest.fail("unexpected catalog discovery"))
    assert await flow.resolve_account_program(current.target) == current.profile.program_handle


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["profile", "recipe", "parent", "review", "researcher", "path"])
async def test_binding_drift_refuses_before_any_native_launch(harness, change):
    case = _case(harness)
    if change in {"profile", "recipe", "parent"}:
        plan = await _prepare(case)
        if change == "profile":
            save_target_account_profile(replace(case.profile, email_pointer="/user/email"))
        elif change == "recipe":
            case.login.steps[1].selector["value"] = "#changed"
            save_recipe(case.login)
        else:
            case.parent.authorization_basis += " changed"
            save_envelope(case.parent)
        with pytest.raises(ValueError):
            await flow.execute_account_flow(plan)
    else:
        if change == "review":
            harness.state.policies[case.profile.program_handle] = "Current changed policy"
            case.current = fetch_h1_active_snapshot(HackerOneClient(), handle=case.profile.program_handle,
                                                    target_url=case.target)
        elif change == "researcher":
            harness.state.username = "another-researcher"
        with pytest.raises(ValueError):
            await _prepare(case, scope_filter=lambda url: change != "path" or not url.endswith("/api/me"))
    assert not harness.state.calls


@pytest.mark.asyncio
async def test_failed_identity_verification_stops_before_peer_or_registration(harness):
    case = _case(harness)
    harness.state.wrong_identity = True
    with pytest.raises(HTTPException, match="identity_mismatch"):
        await flow.execute_account_flow(await _prepare(case))
    assert sum(kind == "launch" for kind, _value in harness.state.calls) == 1
    assert not harness.state.windows
    assert not harness.vault.audit_records()
    assert not harness.orchestrator.list_jobs()


@pytest.mark.asyncio
async def test_submitted_attempt_survives_job_loss_and_relogs_without_registration(harness):
    case = _case(harness, provided=0)
    plan = await _prepare(case)
    for persona_id in plan.persona_ids:
        attempt = harness.vault.reserve_h1_signup_attempt(
            persona_id=persona_id, service_handle=case.signup.service_handle,
            recipe_id=case.signup.recipe_id, max_attempts=2, window_seconds=86400,
        )
        harness.vault.transition_h1_signup_attempt(
            attempt_id=attempt.record_id, service_handle=case.signup.service_handle,
            persona_id=persona_id, recipe_id=case.signup.recipe_id,
            outcome="submitted_unverified", evidence_ref="sha256:" + "1" * 64,
        )
    before = harness.vault.audit_records()
    result = await flow.execute_account_flow(plan)
    assert [account["source"] for account in result["accounts"]] == ["reused", "reused"]
    assert not harness.orchestrator.list_jobs()
    assert harness.vault.audit_records() == before
    assert not any(item == ("click", "#signup") for item in harness.state.calls)


@pytest.mark.asyncio
async def test_profile_without_signup_permission_requires_two_owned_sources(harness):
    case = _case(harness, provided=1, allow_signup=False)
    with pytest.raises(flow.AccountFlowError, match="provided_accounts_required"):
        await _prepare(case)
    assert len(harness.vault.list_personas()) == 1
    assert not harness.state.calls


@pytest.mark.asyncio
async def test_profile_changed_during_first_login_stops_before_peer(harness):
    case = _case(harness)
    plan = await _prepare(case)

    def change_profile():
        harness.state.on_ready = None
        save_target_account_profile(replace(case.profile, email_pointer="/different/email"))

    harness.state.on_ready = change_profile
    with pytest.raises(ValueError, match="profile_changed"):
        await flow.execute_account_flow(plan)
    assert sum(kind == "launch" for kind, _value in harness.state.calls) == 1


@pytest.mark.asyncio
async def test_parent_changed_during_first_login_stops_before_peer(harness):
    case = _case(harness)
    plan = await _prepare(case)

    def change_parent():
        harness.state.on_ready = None
        case.parent.authorization_basis += " changed"
        save_envelope(case.parent)

    harness.state.on_ready = change_parent
    with pytest.raises((ValueError, AuthorizationDenied), match="authority_changed|APPROVED"):
        await flow.execute_account_flow(plan)
    assert sum(kind == "launch" for kind, _value in harness.state.calls) == 1


@pytest.mark.asyncio
async def test_lost_unverified_window_recovers_saved_account_without_second_registration(harness):
    case = _case(harness, provided=0)
    plan = await _prepare(case)
    harness.state.wrong_identity = True
    with pytest.raises(HTTPException, match="identity_mismatch"):
        await flow.execute_account_flow(plan)
    first = harness.orchestrator.list_jobs()[0]
    assert first.state is SignupJobState.UNVERIFIED
    harness.state.windows.clear()
    harness.state.wrong_identity = False
    result = await flow.execute_account_flow(await _prepare(case))
    assert [account["source"] for account in result["accounts"]] == ["reused", "created"]
    assert sum(item == ("click", "#signup") for item in harness.state.calls) == 2
    assert len(harness.vault.list_personas()) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("keep_signup", [True, False])
async def test_updated_profile_reuses_accounts_created_by_previous_recipe(harness, keep_signup):
    case = _case(harness, provided=0)
    original = await _prepare(case)
    await flow.execute_account_flow(original)
    old_ids = set(original.persona_ids)
    replacement = SignupRecipe.from_dict(case.signup.to_dict())
    replacement.recipe_id = uuid.uuid4().hex
    replacement.service_handle = case.signup.service_handle + "_rerecorded"
    save_recipe(replacement)
    case.profile = save_target_account_profile(replace(
        case.profile, signup_recipe_id=replacement.recipe_id if keep_signup else None,
        recipe_hashes={}, allow_signup=keep_signup,
    ))
    harness.state.windows.clear()
    resumed = await _prepare(case)
    assert set(resumed.persona_ids) == old_ids
    assert set(resumed.known_persona_ids) == old_ids
    result = await flow.execute_account_flow(resumed)
    assert all(account["source"] == "reused" for account in result["accounts"])
    assert len(harness.vault.list_personas()) == 2
    assert len(harness.orchestrator.list_jobs()) == 2
    assert sum(item == ("click", "#signup") for item in harness.state.calls) == 2


@pytest.mark.asyncio
async def test_concurrent_prepared_reruns_do_not_register_duplicate_accounts(harness):
    case = _case(harness, provided=0)
    first, second = await _prepare(case), await _prepare(case)
    first_result, second_result = await asyncio.gather(
        flow.execute_account_flow(first), flow.execute_account_flow(second),
    )
    assert all(account["source"] == "created" for account in first_result["accounts"])
    assert all(account["source"] == "reused" for account in second_result["accounts"])
    assert len(harness.vault.list_personas()) == 2
    assert len(harness.vault.active_account_successes()) == 2
    assert len(harness.orchestrator.list_jobs()) == 2


@pytest.mark.asyncio
async def test_parent_explicit_provisioned_pair_is_reused_without_signup(harness):
    case = _case(harness, allow_signup=False)
    ids = [persona.persona_id for persona in case.personas]
    case.parent.provisioned_persona_ids_by_origin = {case.profile.origin: ids}
    save_envelope(case.parent)
    plan = await _prepare(case)
    assert set(plan.persona_ids) == set(ids)
    result = await flow.execute_account_flow(plan)
    assert all(account["source"] == "reused" for account in result["accounts"])
    assert not harness.orchestrator.list_jobs()
    assert not harness.vault.audit_records()


@pytest.mark.asyncio
async def test_profile_cannot_select_persona_outside_explicit_parent_bindings(harness):
    case = _case(harness)
    case.parent.provisioned_persona_ids_by_origin = {
        case.profile.origin: [case.personas[0].persona_id],
    }
    save_envelope(case.parent)
    with pytest.raises(ValueError):
        await _prepare(case)
    assert not harness.state.calls
    assert len(harness.vault.list_personas()) == 2


@pytest.mark.asyncio
async def test_one_explicit_signup_identity_cannot_allocate_unbound_peer(harness):
    case = _case(harness, provided=0)
    persona = harness.vault.add_persona(label="Bound signup", email="researcher+bound@wearehackerone.com",
                                       password="synthetic-new-password")
    case.parent.signup_persona_ids_by_origin = {case.profile.origin: [persona.persona_id]}
    case.parent.signup_recipe_ids_by_origin = {case.profile.origin: case.signup.recipe_id}
    save_envelope(case.parent)
    with pytest.raises(ValueError):
        await _prepare(case)
    assert len(harness.vault.list_personas()) == 1
    assert not harness.state.calls


@pytest.mark.asyncio
@pytest.mark.parametrize("binding_kind", ["provisioned", "signup"])
async def test_explicit_empty_identity_bindings_do_not_delegate_allocation(harness, binding_kind):
    case = _case(harness, provided=0)
    setattr(case.parent, binding_kind + "_persona_ids_by_origin", {case.profile.origin: []})
    save_envelope(case.parent)
    with pytest.raises(ValueError):
        await _prepare(case)
    assert not harness.vault.list_personas()
    assert not harness.state.calls


@pytest.mark.asyncio
async def test_parent_exact_signup_recipe_binding_cannot_be_replaced_by_profile(harness):
    case = _case(harness, provided=0)
    case.parent.signup_recipe_ids_by_origin = {case.profile.origin: "f" * 32}
    save_envelope(case.parent)
    with pytest.raises(ValueError):
        await _prepare(case)
    assert not harness.vault.list_personas()
    assert not harness.state.calls


@pytest.mark.asyncio
async def test_rerecorded_signup_before_any_submit_reuses_allocations_and_creates_once(harness):
    case = _case(harness, provided=0)
    original = await _prepare(case)
    replacement = SignupRecipe.from_dict(case.signup.to_dict())
    replacement.recipe_id = uuid.uuid4().hex
    replacement.service_handle += "_rerecorded"
    save_recipe(replacement)
    case.profile = save_target_account_profile(replace(
        case.profile, signup_recipe_id=replacement.recipe_id, recipe_hashes={},
    ))
    resumed = await _prepare(case)
    assert set(resumed.persona_ids) == set(original.persona_ids)
    assert not resumed.known_persona_ids
    result = await flow.execute_account_flow(resumed)
    assert all(account["source"] == "created" for account in result["accounts"])
    assert len(harness.vault.list_personas()) == 2
    assert sum(item == ("click", "#signup") for item in harness.state.calls) == 2


@pytest.mark.asyncio
async def test_verified_pending_signup_rekeys_existing_proof_without_orphaning_window(harness):
    case = _case(harness, provided=0)
    plan = await _prepare(case)
    harness.state.rekey_unavailable = True
    with pytest.raises(flow.AccountFlowError, match="signup_not_verified"):
        await flow.execute_account_flow(plan)
    first = harness.orchestrator.list_jobs()[0]
    assert first.state is SignupJobState.VERIFIED_PENDING_WINDOW
    first_session = first.native_session_id
    assert len(harness.vault.active_account_successes()) == 1
    harness.state.rekey_unavailable = False
    resumed = await _prepare(case)
    result = await flow.execute_account_flow(resumed)
    assert result["status"] == "ready"
    assert harness.state.windows[first.persona_id] == first_session
    assert set(harness.state.windows) == set(plan.persona_ids)
    assert first.state is SignupJobState.VERIFIED
    assert len(harness.state.drivers) == 2
    assert sum(item == ("click", "#signup") for item in harness.state.calls) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("stop", ["cancel", "timeout"])
async def test_stopping_account_flow_cancels_exact_signup_before_any_late_submit(harness, monkeypatch, stop):
    case = _case(harness, provided=0)
    plan = await _prepare(case)
    harness.state.pause_fill = asyncio.Event()
    wait_for_job = harness.orchestrator.wait_for_job
    if stop == "timeout":
        async def expire_wait(job_id, *, timeout_seconds):
            assert timeout_seconds == 300
            await asyncio.wait_for(harness.state.fill_entered.wait(), timeout=2)
            return harness.orchestrator.get_job(job_id)

        monkeypatch.setattr(harness.orchestrator, "wait_for_job", expire_wait)
        with pytest.raises(flow.AccountFlowError, match="signup_wait_expired"):
            await flow.execute_account_flow(plan)
    else:
        task = asyncio.create_task(flow.execute_account_flow(plan))
        await asyncio.wait_for(harness.state.fill_entered.wait(), timeout=2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    stopped = harness.orchestrator.list_jobs()[0]
    assert stopped.state is SignupJobState.ABORTED
    assert stopped.h1_submit_at is None
    assert stopped.job_id not in harness.orchestrator._tasks
    assert ("close", stopped.native_session_id) in harness.state.calls
    assert not harness.state.windows
    assert not harness.vault.active_account_successes()
    assert not any(item == ("click", "#signup") for item in harness.state.calls)
    records = harness.vault.audit_records()
    assert [record.outcome for record in records] == ["reserved", "released"]
    # Unblocking the old native operation cannot dispatch a late submit after
    # stop has returned; the exact replay task has already finished cleanup.
    harness.state.pause_fill.set()
    await asyncio.sleep(0)
    assert not any(item == ("click", "#signup") for item in harness.state.calls)
    monkeypatch.setattr(harness.orchestrator, "wait_for_job", wait_for_job)
    harness.state.pause_fill = None
    resumed = await _prepare(case)
    assert set(resumed.persona_ids) == set(plan.persona_ids)
    result = await flow.execute_account_flow(resumed)
    assert result["status"] == "ready"
    assert len(harness.vault.list_personas()) == 2
    assert len(harness.vault.active_account_successes()) == 2
    assert sum(item == ("click", "#signup") for item in harness.state.calls) == 2


def _different_resource_contexts(case):
    def manifest(page, digest_char):
        source = case.profile.origin + page
        return {
            "schema_version": 1, "h1_program_handle": case.profile.program_handle,
            "target_origin": case.profile.origin,
            "h1_review_marker": case.current.required_basis_marker,
            "source_url": source, "document_sha256": digest_char * 64,
            "resources": [{"url": "https://static.example.test" + page + ".js",
                           "resource_type": "script", "top_page_url": source}],
        }

    signup_manifest = manifest("/signup", "a")
    login_manifest = manifest("/login", "b")
    case.signup.provenance.update({
        "native_resource_manifest": signup_manifest,
        "native_resource_manifest_digest": native_resource_manifest_digest(signup_manifest),
    })
    save_recipe(case.signup)
    case.profile = save_target_account_profile(replace(
        case.profile, native_resource_manifest=login_manifest,
        native_resource_manifest_digest=native_resource_manifest_digest(login_manifest), recipe_hashes={},
    ))
    return signup_manifest, login_manifest


@pytest.mark.asyncio
async def test_signup_resource_context_is_reused_without_rebinding_to_login_resources(harness):
    case = _case(harness, provided=0)
    signup_manifest, _login_manifest = _different_resource_contexts(case)
    plan = await _prepare(case)
    await flow.execute_account_flow(plan)
    original_windows = dict(harness.state.windows)
    before = len(harness.state.calls)
    result = await flow.execute_account_flow(await _prepare(case))
    assert all(account["source"] == "reused" for account in result["accounts"])
    assert harness.state.windows == original_windows
    assert len(harness.state.drivers) == 2
    assert all(harness.state.drivers[session].native_resource_manifest == signup_manifest
               for session in original_windows.values())
    assert [call for call in harness.state.calls[before:] if call[0] in {"navigate", "fill", "click", "retire"}] == []
    assert [call for call in harness.state.calls[before:] if call[0] == "identity"] == [
        ("identity", True), ("identity", False), ("identity", True), ("identity", False),
    ]
    assert len(harness.vault.active_account_successes()) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403])
async def test_expired_different_resource_context_retires_exact_window_then_uses_login_recipe(harness, status):
    case = _case(harness, provided=0)
    _signup_manifest, login_manifest = _different_resource_contexts(case)
    plan = await _prepare(case)
    await flow.execute_account_flow(plan)
    first_id = plan.persona_ids[0]
    original_windows = dict(harness.state.windows)
    expired = original_windows[first_id]
    harness.state.auth_statuses[expired] = status
    result = await flow.execute_account_flow(await _prepare(case))
    assert result["status"] == "ready"
    assert ("retire", expired) in harness.state.calls
    assert harness.state.windows[first_id] != expired
    assert harness.state.windows[plan.persona_ids[1]] == original_windows[plan.persona_ids[1]]
    assert harness.state.drivers[harness.state.windows[first_id]].native_resource_manifest == login_manifest
    assert len(harness.state.drivers) == 3
    assert len(harness.orchestrator.list_jobs()) == 2
    assert sum(item == ("click", "#signup") for item in harness.state.calls) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [
    "wrong_identity", "server_failure", "resource_drift", "parent_drift", "scope_drift", "target_drift",
])
async def test_unproven_different_resource_context_is_preserved_and_never_replaced(harness, failure):
    case = _case(harness, provided=0)
    _different_resource_contexts(case)
    plan = await _prepare(case)
    await flow.execute_account_flow(plan)
    original_windows = dict(harness.state.windows)
    first_session = original_windows[plan.persona_ids[0]]
    if failure == "wrong_identity":
        harness.state.wrong_identity = True
    elif failure == "server_failure":
        harness.state.auth_statuses[first_session] = 500
    elif failure == "resource_drift":
        harness.state.drivers[first_session].native_resource_manifest_digest = "h1_native_resources:" + "f" * 64
    elif failure == "scope_drift":
        harness.state.policies[case.profile.program_handle] = "Changed current H1 policy"
    elif failure == "target_drift":
        driver = harness.state.drivers[first_session]
        driver.native_resource_manifest["h1_program_handle"] = "other-program"
        driver.native_resource_manifest_digest = native_resource_manifest_digest(driver.native_resource_manifest)
    else:
        def change_parent(_session, omit):
            if not omit:
                harness.state.on_identity = None
                case.parent.authorization_basis += " revoked"
                save_envelope(case.parent)

        harness.state.on_identity = change_parent
    with pytest.raises((ValueError, HTTPException)):
        await flow.execute_account_flow(await _prepare(case))
    assert harness.state.windows == original_windows
    assert len(harness.state.drivers) == 2
    assert not any(kind == "retire" for kind, _value in harness.state.calls)
    assert len(harness.orchestrator.list_jobs()) == 2
