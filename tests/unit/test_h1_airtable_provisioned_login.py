"""Airtable's existing account login preserves distinct anonymous/native proof."""

from __future__ import annotations

import asyncio
from dataclasses import replace
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import create_envelope
from core.foundry.h1_airtable_anonymous import (
    AIRTABLE_ANONYMOUS_BODY,
    AIRTABLE_ANONYMOUS_BODY_SHA256,
    AIRTABLE_ANONYMOUS_REDIRECT,
    AirtableAnonymousControl,
)
from core.foundry.vault import PersonaVault
from core.server.routers import h1_provisioned_login as route
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse

ORIGIN = "https://staging.airtable.com"
ROOT = ORIGIN + "/"
LOGIN = ORIGIN + "/login"
POINTER = "/resolveLiveappDataPromise/rawUsers/{sessionUserId}/email"
MARKER = "h1_active_review_sha256:" + "a" * 64
USERNAME = "h1_researcher"


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "vault"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    route._SESSIONS.clear()
    route._PACERS.clear()


def setup(monkeypatch):
    persona = PersonaVault().add_persona(
        label="owned-existing", email="alice@example.test", password="owned-private"
    )
    user = "usr" + "A1" * 7
    body = (
        "<script>window.initData="
        + json.dumps({"sessionUserId": user})
        + ";window.resolveLiveappDataPromise("
        + json.dumps(
            {
                "sessionUserId": user,
                "isLoggedIn": True,
                "isPubliclyShared": False,
                "rawUsers": {
                    user: {"id": user, "email": persona.email, "isEmailVerified": True}
                },
            }
        )
        + ");</script>"
    )
    state = SimpleNamespace(
        calls=[],
        body=body,
        mime="text/html; charset=utf-8",
        status=200,
        truncated=False,
        session_id="native-session",
        current_url=LOGIN,
        marker=MARKER,
        control=AirtableAnonymousControl(
            status=301,
            location=AIRTABLE_ANONYMOUS_REDIRECT,
            content_type="text/plain",
            body_bytes=len(AIRTABLE_ANONYMOUS_BODY),
            body_sha256=AIRTABLE_ANONYMOUS_BODY_SHA256,
            body_truncated=False,
        ),
    )

    class Snapshot:
        target_origin = ORIGIN
        program = SimpleNamespace(policy="")

        @property
        def review_digest(self):
            return state.marker.split(":")[1]

        @property
        def required_basis_marker(self):
            return state.marker

        def admit(self, envelope):
            assert state.marker in envelope.authorization_basis.split()
            return SimpleNamespace(allows=lambda url: url in {ROOT, LOGIN})

    def fetch(_client, *, handle, target_url):
        assert handle == "airtable" and target_url in {ROOT, LOGIN}
        return Snapshot()

    monkeypatch.setattr(route, "fetch_h1_active_snapshot", fetch)
    monkeypatch.setattr(
        route,
        "HackerOneClient",
        lambda: SimpleNamespace(credential_username=lambda: USERNAME),
    )

    class Driver:
        session_id = "native-session"

        @classmethod
        async def launch(cls, **_kwargs):
            return cls()

        async def restrict_to_origins(self, *args, **kwargs):
            state.calls.append(("restrict",))

        def set_h1_research_username(self, _username):
            pass

        async def navigate(self, url):
            state.calls.append(("navigate", url))

        async def current_url(self):
            return LOGIN

        async def retain_for_persona(self, pending, **kwargs):
            state.pending_id = pending

        async def close(self):
            state.calls.append(("close",))

    monkeypatch.setattr(route, "GhostNativeDriver", Driver)

    async def binding(persona_id):
        if persona_id == persona.persona_id:
            raise route.PersonaWindowUnavailable("not retained")
        return SimpleNamespace(
            session_id=state.session_id, current_url=state.current_url
        )

    monkeypatch.setattr(route, "persona_session_binding", binding)

    class Pacer:
        async def before_request(self):
            if getattr(state, "on_pacing", None):
                state.on_pacing()

    monkeypatch.setattr(route, "H1RequestPacer", lambda **_kwargs: Pacer())

    async def anonymous(*, researcher_username, authorize_request):
        assert researcher_username == USERNAME
        authorize_request()
        state.calls.append(("anonymous",))
        if getattr(state, "after_control", None):
            state.after_control()
        return state.control

    monkeypatch.setattr(route, "fetch_airtable_anonymous_control", anonymous)

    class Transport:
        def __init__(self, *, scope_filter):
            self.scope_filter = scope_filter

        async def send_bound(self, pending, session, request, **kwargs):
            assert (
                self.scope_filter(request.url)
                and request.url == ROOT
                and request.method == "GET"
            )
            assert request.body is None and request.redirect_mode == "manual"
            assert request.headers == {"X-HackerOne-Research": USERNAME}
            assert request.max_response_chars == route.MAX_AIRTABLE_IDENTITY_BYTES
            assert kwargs == {"omit_credentials": False, "identity_verification": True}
            state.calls.append(("native",))
            if getattr(state, "after_native", None):
                state.after_native()
            return SessionBoundReplayResponse(
                response=ReplayResponse(
                    status=state.status,
                    body=state.body,
                    headers={"content-type": state.mime},
                    body_truncated=state.truncated,
                ),
                persona=pending,
                session_id=session,
                auth_mode="cookie_only",
            )

    monkeypatch.setattr(route, "SNDReplayTransport", Transport)

    async def rekey(*args):
        state.calls.append(("rekey",))

    monkeypatch.setattr(route, "rekey_pending_persona_window", rekey)
    state.persona = persona
    state.request = route.ProvisionedLoginReviewRequest(
        h1_program_handle="airtable",
        persona_id=persona.persona_id,
        login_url=LOGIN,
        identity_url=ROOT,
        email_pointer=POINTER,
        auth_mode="airtable_hydration_cookie",
    )
    return state


async def start(state):
    review = await route.review_provisioned_login(state.request, _=None)
    env = create_envelope(
        researcher_identity=USERNAME,
        target_handle="airtable",
        authorized_origins=[ORIGIN],
        authorization_basis=MARKER + " " + review["review_ref"],
        allowed_workflows=[review["workflow"]],
        provisioned_persona_ids_by_origin={ORIGIN: [state.persona.persona_id]},
        disclosure_attestation=True,
    )
    state.envelope = env
    result = await route.start_provisioned_login(
        route.ProvisionedLoginStartRequest(
            **state.request.model_dump(),
            review_ref=review["review_ref"],
            envelope_id=env.envelope_id,
        ),
        _=None,
    )
    state.session_ref = result["session_ref"]
    return route.ProvisionedLoginSessionRequest(session_ref=state.session_ref)


def verify(state):
    async def run():
        return await route.verify_provisioned_login(await start(state), _=None)

    return asyncio.run(run())


def test_existing_airtable_login_uses_exact_two_transports_and_verified_capsule(
    monkeypatch,
):
    state = setup(monkeypatch)
    result = verify(state)
    assert (
        result["state"] == "verified"
        and result["auth_mode"] == "airtable_hydration_cookie"
    )
    assert [x[0] for x in state.calls if x[0] in {"anonymous", "native", "rekey"}] == [
        "anonymous",
        "native",
        "rekey",
    ]
    session = route._SESSIONS[state.session_ref]
    assert session.provenance_root
    assert PersonaVault().verify_h1_identity_capsule(
        capsule_id=session.capsule_id,
        expected_sha256=session.capsule_sha256,
        expected_root=session.provenance_root,
    )
    assert (
        PersonaVault().active_account_successes(persona_id=state.persona.persona_id)
        == []
    )
    assert state.persona.password not in json.dumps(result)


@pytest.mark.parametrize(
    "field,value",
    [
        ("h1_program_handle", "other"),
        ("identity_url", ORIGIN + "/me"),
        ("identity_url", "https://www.staging.airtable.com/"),
        ("email_pointer", "/email"),
        ("login_url", "https://airtable.com/login"),
    ],
)
def test_airtable_mode_requires_exact_supported_contract(monkeypatch, field, value):
    state = setup(monkeypatch)
    state.request = state.request.model_copy(update={field: value})
    with pytest.raises(HTTPException):
        asyncio.run(route.review_provisioned_login(state.request, _=None))
    assert state.calls == []


def test_legacy_mode_review_does_not_authorize_airtable_mode(monkeypatch):
    state = setup(monkeypatch)

    async def run():
        legacy = state.request.model_copy(update={"auth_mode": "cookie_only"})
        review = await route.review_provisioned_login(legacy, _=None)
        reviewed = await route.review_provisioned_login(state.request, _=None)
        assert (
            review["review_ref"] != reviewed["review_ref"] and "auth_mode" not in review
        )

    asyncio.run(run())


@pytest.mark.parametrize(
    "change",
    [
        {"status": 200},
        {"location": ROOT},
        {"body_sha256": "0" * 64},
        {"content_type": "text/html"},
        {"body_bytes": 1},
        {"body_truncated": True},
    ],
)
def test_changed_anonymous_control_never_reaches_native_or_rekey(monkeypatch, change):
    state = setup(monkeypatch)
    state.control = replace(state.control, **change)
    with pytest.raises(HTTPException):
        verify(state)
    assert (
        ("anonymous",) in state.calls
        and ("native",) not in state.calls
        and ("rekey",) not in state.calls
    )


@pytest.mark.parametrize(
    "change",
    [
        "wrong_email",
        "unverified",
        "wrong_session_owner",
        "json",
        "redirect",
        "oversize",
        "truncated",
    ],
)
def test_unproved_authenticated_identity_never_rekeys_or_creates_success(
    monkeypatch, change
):
    state = setup(monkeypatch)
    if change == "wrong_email":
        state.body = state.body.replace("alice@example.test", "bob@example.test")
    elif change == "unverified":
        state.body = state.body.replace(
            '"isEmailVerified": true', '"isEmailVerified": false'
        )
    elif change == "wrong_session_owner":
        state.body = state.body.replace(
            '"id": "usrA1A1A1A1A1A1A1"', '"id": "usrB2B2B2B2B2B2B2"'
        )
    elif change == "json":
        state.mime = "application/json"
    elif change == "redirect":
        state.status = 302
    elif change == "oversize":
        state.body = "x" * (route.MAX_AIRTABLE_IDENTITY_BYTES + 1)
    else:
        state.truncated = True
    with pytest.raises(HTTPException):
        verify(state)
    assert ("native",) in state.calls and ("rekey",) not in state.calls
    assert (
        PersonaVault().active_account_successes(persona_id=state.persona.persona_id)
        == []
    )


@pytest.mark.parametrize("stage", ["after_control", "after_native", "on_pacing"])
def test_session_drift_during_proof_refuses_promotion(monkeypatch, stage):
    state = setup(monkeypatch)
    setattr(state, stage, lambda: setattr(state, "session_id", "changed-session"))
    with pytest.raises(HTTPException):
        verify(state)
    assert ("rekey",) not in state.calls
    if stage in {"on_pacing", "after_control"}:
        assert ("native",) not in state.calls


def test_success_or_failure_cannot_repeat_identity_requests(monkeypatch):
    state = setup(monkeypatch)

    async def run():
        request = await start(state)
        await route.verify_provisioned_login(request, _=None)
        before = list(state.calls)
        with pytest.raises(HTTPException, match="proof_spent"):
            await route.verify_provisioned_login(request, _=None)
        assert state.calls == before

    asyncio.run(run())


@pytest.mark.parametrize("selected", [True, False])
def test_workspace_manifest_requires_exact_selected_v3_login_context(
    monkeypatch, selected
):
    state = setup(monkeypatch)
    from core.bounty.h1_native_resources import (
        native_resource_manifest_digest,
        validate_native_resource_manifest,
    )

    workspace = ORIGIN + "/workspace"
    manifest = validate_native_resource_manifest(
        {
            "schema_version": 3,
            "h1_program_handle": "airtable",
            "target_origin": ORIGIN,
            "h1_review_marker": MARKER,
            "source_url": workspace,
            "document_sha256": "b" * 64,
            "page_contexts": [
                {"source_url": workspace, "document_sha256": "b" * 64},
                {
                    "source_url": LOGIN if selected else ORIGIN + "/other-login",
                    "document_sha256": "c" * 64,
                },
            ],
            "resources": [
                {
                    "url": "https://static.staging.airtable.com/app.js",
                    "resource_type": "script",
                    "top_page_url": workspace,
                    "permission_basis": "h1_scope",
                }
            ],
        }
    )
    request = state.request.model_copy(
        update={
            "native_resource_manifest": manifest,
            "native_resource_manifest_digest": native_resource_manifest_digest(
                manifest
            ),
        }
    )
    monkeypatch.setattr(
        route,
        "review_native_resource_manifest",
        lambda value, snapshot: validate_native_resource_manifest(value),
    )
    if selected:
        assert route._resource_manifest(request, object()) == manifest
    else:
        with pytest.raises(ValueError, match="resource_binding_invalid"):
            route._resource_manifest(request, object())


def test_authority_removed_during_pacing_prevents_any_identity_request(monkeypatch):
    state = setup(monkeypatch)
    original = route.get_envelope
    state.authority_present = True
    monkeypatch.setattr(
        route,
        "get_envelope",
        lambda ref: original(ref) if state.authority_present else None,
    )
    state.on_pacing = lambda: setattr(state, "authority_present", False)
    with pytest.raises(HTTPException):
        verify(state)
    assert not any(item[0] in {"anonymous", "native", "rekey"} for item in state.calls)


def test_changed_current_scope_after_control_refuses_authenticated_request(monkeypatch):
    state = setup(monkeypatch)
    state.after_control = lambda: setattr(
        state, "marker", "h1_active_review_sha256:" + "c" * 64
    )
    with pytest.raises(HTTPException):
        verify(state)
    assert ("anonymous",) in state.calls and ("native",) not in state.calls
