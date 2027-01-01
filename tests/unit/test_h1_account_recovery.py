"""Recorded relogin uses the real login admission, replay and identity verifier."""

from __future__ import annotations

import asyncio
import json
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import create_envelope, save_envelope
from core.foundry.recipe import RecipeStep, SignupRecipe, StepKind
from core.foundry.recipe_store import save_recipe
from core.foundry.vault import PersonaVault
from core.server import h1_account_recovery as recovery
from core.server.routers import h1_provisioned_login as login
from core.server.routers import driver as native
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "vault"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    login._SESSIONS.clear()
    login._PACERS.clear()
    recovery._RECOVERY_LOCKS.clear()


def _case(monkeypatch, *, origin="https://notebook.example.test", handle="notebook",
          pointer="/email", allowed=True, identity_email=None, identity_status=200,
          on_fill=None, on_ready=None, rekey_fails=False, on_identity=None):
    vault = PersonaVault()
    persona = vault.add_persona(label="Existing target account", email="alice@example.test",
                                password="stored-test-password")
    calls = []
    windows = {}
    marker = "h1_active_review_sha256:" + "a" * 64
    state = SimpleNamespace(url=origin + "/login", current_email=identity_email,
                            identity_status=identity_status, rekey_fails=rekey_fails)

    class Snapshot:
        program = SimpleNamespace(policy="")
        target_origin = origin
        review_digest = "a" * 64
        required_basis_marker = marker

        def admit(self, envelope):
            return SimpleNamespace(allows=lambda url: allowed and url in {
                origin + path for path in ("/login", "/password", "/app", "/api/identity")
            })

    def fetch(_client, *, handle: str, target_url: str):
        calls.append(("review", target_url))
        assert handle == request.h1_program_handle
        return Snapshot()

    monkeypatch.setattr(login, "HackerOneClient", lambda: SimpleNamespace(
        credential_username=lambda: "researcher",
    ))
    monkeypatch.setattr(login, "fetch_h1_active_snapshot", fetch)

    class Driver:
        session_id = "native-recorded-login"

        @classmethod
        async def launch(cls, *, headless):
            calls.append(("launch",))
            return cls()

        @classmethod
        async def from_pending_window(cls, session_id, pending_window_id):
            assert windows[pending_window_id] == session_id
            return cls()

        def set_h1_research_username(self, username):
            assert username == "researcher"

        async def restrict_to_origins(self, origins, *, lockdown_mode):
            assert origins == [origin] and lockdown_mode is True

        async def navigate(self, url):
            calls.append(("navigate", url))
            state.url = url

        async def current_url(self):
            return state.url

        async def retain_for_persona(self, pending, *, pending_verification):
            assert pending_verification is True
            windows[pending] = self.session_id
            calls.append(("retain", pending))

        async def fill(self, selector, value):
            calls.append(("fill", selector["value"]))
            assert value in {persona.email, persona.password}
            if on_fill:
                on_fill()

        async def click(self, selector):
            calls.append(("click", selector["value"]))
            state.url = origin + ("/password" if selector["value"] == "#next" else "/app")

        async def wait_for(self, selector, timeout_s):
            calls.append(("ready", selector["value"]))
            assert state.url == origin + "/app"
            if on_ready:
                on_ready()

        async def close(self):
            calls.append(("close_unretained",))

    monkeypatch.setattr(login, "GhostNativeDriver", Driver)
    monkeypatch.setattr(recovery, "GhostNativeDriver", Driver)

    async def binding(persona_id):
        if persona_id not in windows:
            raise login.PersonaWindowUnavailable("window closed")
        return SimpleNamespace(session_id=windows[persona_id], current_url=state.url)

    async def close(pending, session_id):
        calls.append(("close_pending", pending))
        assert windows[pending] == session_id
        del windows[pending]

    async def rekey(pending, persona_id, session_id):
        if state.rekey_fails:
            raise login.PersonaWindowUnavailable("rekey temporary failure")
        calls.append(("rekey",))
        assert windows.pop(pending) == session_id
        windows[persona_id] = session_id

    async def retire(persona_id, session_id):
        calls.append(("close_retained", persona_id, session_id))
        assert windows[persona_id] == session_id
        del windows[persona_id]
        state.identity_status = 200

    monkeypatch.setattr(login, "persona_session_binding", binding)
    monkeypatch.setattr(login, "rekey_pending_persona_window", rekey)
    monkeypatch.setattr(recovery, "close_pending_persona_window", close)
    monkeypatch.setattr(recovery, "close_retained_persona_window", retire)

    class Transport:
        def __init__(self, *, scope_filter):
            self.allowed = scope_filter

        async def send_bound(self, pending, session, req, *, omit_credentials,
                             identity_verification=False, provisioned_identity_verification=False):
            calls.append(("identity", omit_credentials))
            assert identity_verification != provisioned_identity_verification
            assert windows[pending] == session
            assert self.allowed(req.url) and req.url == origin + "/api/identity"
            assert req.headers == {"X-HackerOne-Research": "researcher"}
            payload = state.current_email or persona.email
            for segment in reversed(pointer.strip("/").split("/")):
                payload = {segment: payload}
            response = SessionBoundReplayResponse(
                response=ReplayResponse(status=401 if omit_credentials else state.identity_status,
                                        body="" if omit_credentials else json.dumps(payload)),
                persona=pending, session_id=session,
                auth_mode=("provisioned_" if provisioned_identity_verification else "") + (
                    "anonymous_cookie_omit" if omit_credentials else "cookie_only"),
            )
            if on_identity:
                on_identity(omit_credentials)
            return response

    class Pacer:
        def __init__(self, **kwargs):
            pass

        async def before_request(self):
            pass

    monkeypatch.setattr(login, "SNDReplayTransport", Transport)
    monkeypatch.setattr(login, "H1RequestPacer", Pacer)
    recipe = SignupRecipe(
        service_handle=handle + "_login", name="Recorded target login", origin=origin,
        provenance={"purpose": "login"}, steps=[
            RecipeStep(StepKind.NAVIGATE, url=origin + "/login"),
            RecipeStep(StepKind.FILL, selector={"by": "css", "value": "#email"},
                       value_binding="persona:email", semantic_key="email"),
            RecipeStep(StepKind.CLICK, selector={"by": "css", "value": "#next"}),
            RecipeStep(StepKind.NAVIGATE, url=origin + "/password"),
            RecipeStep(StepKind.FILL, selector={"by": "css", "value": "#password"},
                       value_binding="persona:password", semantic_key="password"),
            RecipeStep(StepKind.CLICK, selector={"by": "css", "value": "#login"}),
            RecipeStep(StepKind.WAIT_FOR, selector={"by": "css", "value": "#workspace"}),
        ],
    )
    save_recipe(recipe)
    request = login.ProvisionedLoginReviewRequest(
        h1_program_handle=handle, persona_id=persona.persona_id,
        login_url=origin + "/login", identity_url=origin + "/api/identity",
        email_pointer=pointer,
    )

    async def prepare(*, max_accounts=0, bind_recipe=True):
        review = await recovery.review_recorded_login(request, login_recipe_id=recipe.recipe_id)
        envelope = create_envelope(
            researcher_identity="researcher", target_handle=handle,
            authorized_origins=[origin], allowed_workflows=[review["workflow"]],
            authorization_basis=" ".join([
                "owned existing account", marker, review["review_ref"],
                review["login_recipe_digest"] if bind_recipe else "",
            ]), disclosure_attestation=True,
            provisioned_persona_ids_by_origin={origin: [persona.persona_id]},
            max_accounts_per_service=max_accounts,
        )
        return login.ProvisionedLoginStartRequest(
            **request.model_dump(), review_ref=review["review_ref"],
            envelope_id=envelope.envelope_id,
        ), review, envelope

    async def run(prepared=None):
        start, reviewed, _ = prepared or await prepare()
        return await recovery.run_recorded_login(
            start, login_recipe_id=recipe.recipe_id,
            login_recipe_digest=reviewed["login_recipe_digest"],
        )

    return SimpleNamespace(**locals())


@pytest.mark.parametrize(("origin", "handle", "pointer"), [
    ("https://notebook.example.test", "notebook", "/email"),
    ("https://teamspace.example.test", "teamspace", "/current/user/email"),
])
def test_two_targets_replay_existing_credentials_and_prove_identity(
    monkeypatch, origin, handle, pointer,
):
    case = _case(monkeypatch, origin=origin, handle=handle, pointer=pointer)

    async def run():
        result = await case.run()
        assert result["state"] == "verified"
        assert result["persona_id"] == case.persona.persona_id
        assert result["identity_capsule_sha256"].startswith("sha256:")
        assert case.windows[case.persona.persona_id] == login._session(result["session_ref"]).native_session_id
        return result

    result = asyncio.run(run())
    assert [item for item in case.calls if item[0] == "navigate"] == [
        ("navigate", origin + "/login"),
    ]
    assert [item for item in case.calls if item[0] == "identity"] == [
        ("identity", True), ("identity", False),
    ]
    assert case.calls.index(("ready", "#workspace")) < case.calls.index(("identity", True))
    assert len(case.vault.list_personas()) == 1
    assert not case.vault._audit_path().exists()
    assert case.persona.password not in json.dumps(result)


@pytest.mark.parametrize("change", ["missing_digest", "creation_budget", "changed_recipe"])
def test_unbound_or_changed_recipe_refuses_before_browser(monkeypatch, change):
    case = _case(monkeypatch)

    async def run():
        prepared = await case.prepare(max_accounts=1 if change == "creation_budget" else 0,
                                      bind_recipe=change != "missing_digest")
        if change == "changed_recipe":
            case.recipe.steps[1].selector["value"] = "#different-email"
            save_recipe(case.recipe)
        with pytest.raises(HTTPException, match="recipe_authorization_changed"):
            await case.run(prepared)

    asyncio.run(run())
    assert not any(item[0] == "launch" for item in case.calls)


@pytest.mark.parametrize("change", ["signup", "off_origin", "generated", "literal", "no_completion"])
def test_nonlogin_recipe_refused_before_review_or_browser(monkeypatch, change):
    case = _case(monkeypatch)
    if change == "signup":
        case.recipe.steps[-2].metadata["account_creation_submit"] = True
    elif change == "off_origin":
        case.recipe.steps[3].url = "https://outside.example.test/password"
    elif change == "generated":
        case.recipe.steps[4].value_binding = "generated:password"
    elif change == "literal":
        case.recipe.steps[1].value_binding = "literal:someone@example.test"
    else:
        case.recipe.steps.pop()
    save_recipe(case.recipe)
    with pytest.raises(HTTPException):
        asyncio.run(case.run())
    assert not case.calls
    assert not case.vault._audit_path().exists()


def test_out_of_scope_target_never_receives_credentials(monkeypatch):
    case = _case(monkeypatch, allowed=False)
    with pytest.raises(HTTPException, match="path_outside_scope"):
        asyncio.run(case.run())
    assert not any(item[0] in {"launch", "fill", "identity"} for item in case.calls)
    assert not case.vault._audit_path().exists()


@pytest.mark.parametrize(("email", "status", "reason"), [
    ("other-person@example.test", 200, "identity_mismatch"),
    (None, 401, "identity_unavailable"),
])
def test_wrong_identity_or_expired_auth_never_rekeys_or_creates_account(
    monkeypatch, email, status, reason,
):
    case = _case(monkeypatch, identity_email=email, identity_status=status)
    with pytest.raises(HTTPException, match=reason):
        asyncio.run(case.run())
    assert not any(item[0] == "rekey" for item in case.calls)
    assert sum(item[0] == "launch" for item in case.calls) == 1
    assert sum(item[0] == "close_pending" for item in case.calls) == 1
    assert not case.windows
    assert not case.vault._audit_path().exists()


def test_recipe_change_between_steps_stops_before_password(monkeypatch):
    def mutate():
        case.recipe.steps[4].selector["value"] = "#changed-password"
        save_recipe(case.recipe)

    case = _case(monkeypatch, on_fill=mutate)
    with pytest.raises(HTTPException, match="replay_incomplete"):
        asyncio.run(case.run())
    assert [item for item in case.calls if item[0] == "fill"] == [("fill", "#email")]
    assert not any(item[0] == "identity" for item in case.calls)
    assert not case.windows


def test_expired_pending_session_does_not_spend_identity_proof(monkeypatch):
    def expire():
        for session in login._SESSIONS.values():
            session.started_at = time.monotonic() - login._SESSION_TTL - 1

    case = _case(monkeypatch, on_ready=expire)
    with pytest.raises(HTTPException, match="session_unavailable"):
        asyncio.run(case.run())
    assert not any(item[0] == "identity" for item in case.calls)
    assert not case.windows


def test_revoked_grant_between_steps_stops_before_password(monkeypatch):
    def revoke():
        envelope = prepared[2]
        envelope.disclosure_attestation = False
        save_envelope(envelope)

    case = _case(monkeypatch, on_fill=revoke)

    async def run():
        nonlocal prepared
        prepared = await case.prepare()
        with pytest.raises(HTTPException, match="replay_incomplete"):
            await case.run(prepared)

    prepared = None
    asyncio.run(run())
    assert [item for item in case.calls if item[0] == "fill"] == [("fill", "#email")]
    assert not case.windows


def test_revoked_parent_after_first_fill_stops_before_next_credential_or_click(monkeypatch):
    def revoke():
        parent.disclosure_attestation = False
        save_envelope(parent)

    case = _case(monkeypatch, on_fill=revoke)
    parent = None

    async def run():
        nonlocal parent
        prepared = await case.prepare()
        parent = create_envelope(
            researcher_identity="researcher", target_handle=case.handle,
            authorized_origins=[case.origin], authorization_basis="owned target account authority",
            allowed_workflows=["h1_account_acquisition"], disclosure_attestation=True,
            max_accounts_per_service=2,
        )
        child = prepared[2]
        child.authorization_basis += f" parent_envelope:{parent.envelope_id}:{parent.attestation_signature}"
        save_envelope(child)
        with pytest.raises(HTTPException, match="replay_incomplete"):
            await case.run(prepared)

    asyncio.run(run())
    assert [item for item in case.calls if item[0] == "fill"] == [("fill", "#email")]
    assert not any(item[0] in {"click", "identity"} for item in case.calls)
    assert not case.windows


@pytest.mark.parametrize("retained", [False, True])
def test_parent_revocation_after_anonymous_control_prevents_authenticated_read(monkeypatch, retained):
    def revoke(omit):
        assert omit is True
        parent.disclosure_attestation = False
        save_envelope(parent)

    case = _case(monkeypatch, on_identity=revoke)
    if retained:
        case.windows[case.persona.persona_id] = "retained-native-session"
        case.state.url = case.origin + "/app"
    parent = None

    async def run():
        nonlocal parent
        prepared = await case.prepare()
        parent = create_envelope(
            researcher_identity="researcher", target_handle=case.handle,
            authorized_origins=[case.origin], authorization_basis="owned target account authority",
            allowed_workflows=["h1_account_acquisition"], disclosure_attestation=True,
            max_accounts_per_service=2,
        )
        child = prepared[2]
        child.authorization_basis += f" parent_envelope:{parent.envelope_id}:{parent.attestation_signature}"
        save_envelope(child)
        with pytest.raises(HTTPException, match="identity_unavailable"):
            await case.run(prepared)

    asyncio.run(run())
    assert [item for item in case.calls if item[0] == "identity"] == [("identity", True)]
    assert not any(item[0] == "close_retained" for item in case.calls)
    assert bool(case.windows) is retained


def test_rekey_failure_preserves_verified_window_for_existing_retry(monkeypatch):
    case = _case(monkeypatch, rekey_fails=True)

    async def run():
        result = await case.run()
        assert result["state"] == "verified_pending_window"
        case.state.rekey_fails = False
        result = await login.retry_provisioned_login_rekey(
            login.ProvisionedLoginSessionRequest(session_ref=result["session_ref"]), _=None,
        )
        assert result["state"] == "verified"

    asyncio.run(run())
    assert sum(item[0] == "identity" for item in case.calls) == 2
    assert not any(item[0] == "close_pending" for item in case.calls)


def test_rerun_recovers_pending_rekey_before_attempting_another_login(monkeypatch):
    case = _case(monkeypatch, rekey_fails=True)

    async def run():
        first = await case.run()
        assert first["state"] == "verified_pending_window"
        case.state.rekey_fails = False
        second = await case.run()
        assert second["state"] == "verified"
        assert login._session(first["session_ref"]).state == "verified"

    asyncio.run(run())
    assert sum(item[0] == "launch" for item in case.calls) == 1
    assert sum(item[0] == "rekey" for item in case.calls) == 1
    assert sum(item[0] == "identity" for item in case.calls) == 4
    assert not any(item[0] == "close_pending" for item in case.calls)


def test_closed_verified_window_can_relogin_without_new_account(monkeypatch):
    case = _case(monkeypatch)

    async def run():
        first = await case.run()
        case.windows.clear()
        second = await case.run()
        assert second["state"] == "verified"
        assert first["session_ref"] != second["session_ref"]
        assert len(login._SESSIONS) == 1

    asyncio.run(run())
    assert sum(item[0] == "launch" for item in case.calls) == 2
    assert len(case.vault.list_personas()) == 1
    assert not case.vault._audit_path().exists()


def test_live_verified_window_is_freshly_proved_without_replacing_or_replaying(monkeypatch):
    case = _case(monkeypatch)

    async def run():
        first = await case.run()
        second = await case.run()
        assert second["state"] == "verified"
        assert second["identity_capsule_sha256"] != first["identity_capsule_sha256"]
        assert login._session(first["session_ref"]).summary()["identity_capsule_sha256"] == first["identity_capsule_sha256"]

    asyncio.run(run())
    assert sum(item[0] == "launch" for item in case.calls) == 1
    assert sum(item[0] == "identity" for item in case.calls) == 4
    assert not case.vault._audit_path().exists()


def test_repeated_identity_proofs_preserve_refs_without_consuming_window_capacity(monkeypatch):
    case = _case(monkeypatch)

    async def run():
        results = [await case.run() for _ in range(login._MAX_SESSIONS + 2)]
        for result in results:
            assert login._session(result["session_ref"]).state == "verified"
        assert len(login._SESSIONS) == login._MAX_SESSIONS + 2
        assert len(login._native_window_ids()) == 1

    asyncio.run(run())
    assert sum(item[0] == "launch" for item in case.calls) == 1


@pytest.mark.parametrize("already_retained", [False, True])
def test_capacity_refuses_excess_distinct_windows_before_identity_or_login(monkeypatch, already_retained):
    case = _case(monkeypatch)
    for index in range(login._MAX_SESSIONS):
        ref = "pending-other-" + str(index)
        login._SESSIONS[ref] = login._LoginSession(
            session_ref=ref,
            review=case.request.model_copy(update={"persona_id": str(index) * 32}),
            review_ref="unrelated", review_digest="a" * 64,
            envelope_id="unrelated", envelope_signature="unrelated",
            pending_window_id=str(index) * 32, native_session_id="other-window-" + str(index),
            started_at=time.monotonic(),
        )
    if already_retained:
        case.windows[case.persona.persona_id] = "extra-window"
    with pytest.raises(HTTPException, match="capacity_or_duplicate"):
        asyncio.run(case.run())
    assert not any(item[0] in {"launch", "fill", "identity", "close_retained"} for item in case.calls)


def test_retained_signup_account_is_verified_and_reused_without_login_or_new_account(monkeypatch):
    case = _case(monkeypatch)
    case.windows[case.persona.persona_id] = "original-signup-native-session"
    case.state.url = case.origin + "/app"
    result = asyncio.run(case.run())
    assert result["state"] == "verified"
    assert case.windows[case.persona.persona_id] == "original-signup-native-session"
    assert not any(item[0] in {"launch", "navigate", "fill", "rekey", "close_retained"}
                   for item in case.calls)
    assert sum(item[0] == "identity" for item in case.calls) == 2
    assert not case.vault._audit_path().exists()


@pytest.mark.parametrize("status", [401, 403])
def test_retained_expired_cookie_retires_exact_session_and_logs_back_into_same_account(
    monkeypatch, status,
):
    case = _case(monkeypatch, identity_status=status)
    case.windows[case.persona.persona_id] = "expired-signup-native-session"
    case.state.url = case.origin + "/app"
    result = asyncio.run(case.run())
    assert result["state"] == "verified"
    assert ("close_retained", case.persona.persona_id, "expired-signup-native-session") in case.calls
    assert case.windows[case.persona.persona_id] == "native-recorded-login"
    assert sum(item[0] == "identity" for item in case.calls) == 4
    assert sum(item[0] == "launch" for item in case.calls) == 1
    assert len(case.vault.list_personas()) == 1
    assert not case.vault._audit_path().exists()


@pytest.mark.parametrize(("email", "status", "reason"), [
    ("different-person@example.test", 200, "identity_mismatch"),
    (None, 500, "identity_unavailable"),
])
def test_retained_identity_mismatch_or_transport_error_does_not_retire_or_replay(
    monkeypatch, email, status, reason,
):
    case = _case(monkeypatch, identity_email=email, identity_status=status)
    case.windows[case.persona.persona_id] = "retained-native-session"
    case.state.url = case.origin + "/app"
    with pytest.raises(HTTPException, match=reason):
        asyncio.run(case.run())
    assert case.windows[case.persona.persona_id] == "retained-native-session"
    assert not any(item[0] in {"close_retained", "launch", "fill"} for item in case.calls)
    assert not case.vault._audit_path().exists()


def test_replaced_native_session_is_never_closed_after_expired_cookie_response(monkeypatch):
    def replace(omit):
        if not omit:
            case.windows[case.persona.persona_id] = "replacement-native-session"

    case = _case(monkeypatch, identity_status=401, on_identity=replace)
    case.windows[case.persona.persona_id] = "expired-native-session"
    case.state.url = case.origin + "/app"
    with pytest.raises(HTTPException, match="window_changed"):
        asyncio.run(case.run())
    assert case.windows[case.persona.persona_id] == "replacement-native-session"
    assert not any(item[0] in {"close_retained", "launch", "fill"} for item in case.calls)


@pytest.mark.parametrize("identity_status", [200, 401])
def test_changed_signed_grant_during_retained_identity_never_returns_ready_or_retires(
    monkeypatch, identity_status,
):
    def change(omit):
        if not omit:
            envelope = prepared[2]
            envelope.authorization_basis += " changed signed grant"
            envelope.sign()
            save_envelope(envelope)

    case = _case(monkeypatch, identity_status=identity_status, on_identity=change)
    case.windows[case.persona.persona_id] = "retained-native-session"
    case.state.url = case.origin + "/app"
    prepared = None

    async def run():
        nonlocal prepared
        prepared = await case.prepare()
        with pytest.raises(HTTPException, match="envelope_changed"):
            await case.run(prepared)

    asyncio.run(run())
    assert case.windows[case.persona.persona_id] == "retained-native-session"
    assert not any(item[0] in {"close_retained", "launch", "fill"} for item in case.calls)


def test_failed_pending_cleanup_prevents_repeated_login_windows(monkeypatch):
    case = _case(monkeypatch, identity_email="wrong-person@example.test")

    async def fail_close(*args):
        raise login.PersonaWindowUnavailable("exact close failed")

    monkeypatch.setattr(recovery, "close_pending_persona_window", fail_close)

    async def run():
        with pytest.raises(HTTPException, match="identity_mismatch"):
            await case.run()
        with pytest.raises(HTTPException, match="cleanup_required"):
            await case.run()

    asyncio.run(run())
    assert sum(item[0] == "launch" for item in case.calls) == 1


@pytest.mark.parametrize("response", [
    None, {"persona_id": "b" * 32, "session_id": "expected", "closed": True},
    {"persona_id": "a" * 32, "session_id": "replacement", "closed": True},
    {"persona_id": "a" * 32, "session_id": "expected", "closed": False},
    {"persona_id": "a" * 32, "session_id": "expected", "closed": 1},
    {"persona_id": "a" * 32, "session_id": "expected", "closed": True, "extra": True},
])
def test_native_retirement_requires_exact_typed_attestation(monkeypatch, response):
    async def ready():
        pass

    async def send(payload, *, timeout):
        assert payload["command"] == "close_retained_window"
        assert payload["session_id"] == "expected"
        assert payload["args"] == {"persona_id": "a" * 32, "session_id": "expected"}
        assert timeout == 5
        return response

    monkeypatch.setattr(native, "_wait_for_node", ready)
    monkeypatch.setattr(native.node_manager, "send_command", send)
    with pytest.raises(native.PersonaWindowUnavailable, match="attestation invalid"):
        asyncio.run(native.close_retained_persona_window("a" * 32, "expected"))


def test_native_retirement_accepts_exact_attestation(monkeypatch):
    async def ready():
        pass

    async def send(payload, *, timeout):
        return {"persona_id": "a" * 32, "session_id": "expected", "closed": True}

    monkeypatch.setattr(native, "_wait_for_node", ready)
    monkeypatch.setattr(native.node_manager, "send_command", send)
    asyncio.run(native.close_retained_persona_window("a" * 32, "expected"))


@pytest.mark.parametrize(("persona_id", "session_id"), [
    ("invalid", "expected"), ("a" * 32, ""), ("a" * 32, "native\nsession"),
])
def test_invalid_native_retirement_never_reaches_bridge(monkeypatch, persona_id, session_id):
    async def forbidden():
        pytest.fail("Invalid binding must not reach native bridge")

    monkeypatch.setattr(native, "_wait_for_node", forbidden)
    with pytest.raises(ValueError):
        asyncio.run(native.close_retained_persona_window(persona_id, session_id))
