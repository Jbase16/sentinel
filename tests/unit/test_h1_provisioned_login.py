"""Reviewed program-provided accounts need independent native identity proof."""

from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.foundry.authorization import create_envelope, save_envelope
from core.foundry.vault import PersonaVault
from core.server.routers import h1_provisioned_login as route
from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse


ORIGIN = "https://stage.example.test"
LOGIN = ORIGIN + "/login"
IDENTITY = ORIGIN + "/api/me"
MARKER = "h1_active_review_sha256:" + "a" * 64
USERNAME = "h1_researcher"


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_PERSONA_VAULT", str(tmp_path / "vault"))
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    route._SESSIONS.clear()
    route._PACERS.clear()


def _setup(monkeypatch, *, allowed=True, anonymous_status=401,
           authenticated_email=None, rekey_fails=False, policy=""):
    persona = PersonaVault().add_persona(
        label="program-provided", email="alice@example.test", password="private",
    )
    calls = []

    class Snapshot:
        program = SimpleNamespace(policy=policy)
        target_origin = ORIGIN
        review_digest = "a" * 64
        required_basis_marker = MARKER

        def admit(self, envelope):
            assert MARKER in envelope.authorization_basis.split()
            return SimpleNamespace(allows=lambda url: allowed and url in {LOGIN, IDENTITY})

    monkeypatch.setattr(
        route, "HackerOneClient",
        lambda: SimpleNamespace(credential_username=lambda: USERNAME),
    )

    def fetch(_client, *, handle, target_url):
        calls.append(("review", target_url))
        assert handle == "pilot"
        assert target_url in {LOGIN, IDENTITY}
        return Snapshot()

    monkeypatch.setattr(route, "fetch_h1_active_snapshot", fetch)

    class Driver:
        session_id = "native-session-1"

        @classmethod
        async def launch(cls, *, headless):
            calls.append(("launch", headless))
            return cls()

        async def restrict_to_origins(self, origins, *, lockdown_mode):
            calls.append(("restrict", origins, lockdown_mode))

        def set_h1_research_username(self, username):
            calls.append(("researcher", username))

        async def navigate(self, url):
            calls.append(("navigate", url))

        async def current_url(self):
            return LOGIN

        async def retain_for_persona(self, pending, *, pending_verification):
            calls.append(("retain", pending, pending_verification))

        async def close(self):
            calls.append(("close",))

    monkeypatch.setattr(route, "GhostNativeDriver", Driver)

    async def binding(persona_id):
        calls.append(("binding", persona_id))
        if persona_id == persona.persona_id:
            raise route.PersonaWindowUnavailable("no existing window")
        return SimpleNamespace(session_id=Driver.session_id, current_url=LOGIN)

    monkeypatch.setattr(route, "persona_session_binding", binding)

    class Transport:
        def __init__(self, *, scope_filter):
            self.scope_filter = scope_filter

        async def send_bound(self, pending, session, request, *, omit_credentials,
                             identity_verification):
            calls.append(("send", pending, request.url, omit_credentials))
            assert identity_verification is True
            assert session == Driver.session_id
            assert self.scope_filter(request.url)
            assert request.headers == {"X-HackerOne-Research": USERNAME}
            return SessionBoundReplayResponse(
                response=ReplayResponse(
                    status=(anonymous_status if omit_credentials else 200),
                    body=("" if omit_credentials else '{"email":"' + (
                        authenticated_email or persona.email
                    ) + '"}'),
                ),
                persona=pending,
                session_id=session,
                auth_mode=("anonymous_cookie_omit" if omit_credentials else "cookie_only"),
            )

    monkeypatch.setattr(route, "SNDReplayTransport", Transport)

    async def rekey(pending, persona_id, session_id):
        calls.append(("rekey", pending, persona_id, session_id))
        if rekey_fails:
            raise route.PersonaWindowUnavailable("temporary local failure")

    monkeypatch.setattr(route, "rekey_pending_persona_window", rekey)
    request = route.ProvisionedLoginReviewRequest(
        h1_program_handle="pilot", persona_id=persona.persona_id,
        login_url=LOGIN, identity_url=IDENTITY, email_pointer="/email",
    )
    return persona, request, calls


async def _review_and_sign(request):
    reviewed = await route.review_provisioned_login(request, _=None)
    envelope = create_envelope(
        researcher_identity=USERNAME, target_handle="pilot",
        authorized_origins=[ORIGIN],
        authorization_basis=f"program account {MARKER} {reviewed['review_ref']}",
        allowed_workflows=[reviewed["workflow"]],
        provisioned_persona_ids_by_origin={ORIGIN: [request.persona_id]},
        disclosure_attestation=True,
    )
    return reviewed, envelope


def test_required_per_request_header_refuses_native_login_before_target(
    monkeypatch,
):
    _, request, calls = _setup(
        monkeypatch,
        policy="Use X-Bug-Bounty: HackerOne-username in requests.",
    )

    async def run():
        reviewed, envelope = await _review_and_sign(request)
        with pytest.raises(HTTPException) as refused:
            await route.start_provisioned_login(
                route.ProvisionedLoginStartRequest(
                    **request.model_dump(), review_ref=reviewed["review_ref"],
                    envelope_id=envelope.envelope_id,
                ), _=None,
            )
        return refused.value

    error = asyncio.run(run())
    assert error.status_code == 409
    assert error.detail == "h1_native_per_request_attribution_unavailable"
    assert not any(call[0] in {"launch", "navigate", "send"} for call in calls)


def test_provisioned_login_retains_only_after_independent_identity(monkeypatch):
    persona, request, calls = _setup(monkeypatch)

    async def run():
        reviewed, envelope = await _review_and_sign(request)
        started = await route.start_provisioned_login(
            route.ProvisionedLoginStartRequest(
                **request.model_dump(), review_ref=reviewed["review_ref"],
                envelope_id=envelope.envelope_id,
            ), _=None,
        )
        assert started["state"] == "pending_identity"
        assert started["identity_evidence_ref"] is None
        verified = await route.verify_provisioned_login(
            route.ProvisionedLoginSessionRequest(session_ref=started["session_ref"]),
            _=None,
        )
        assert verified["state"] == "verified"
        assert verified["persona_id"] == persona.persona_id
        assert verified["identity_evidence_ref"]
        assert verified["identity_capsule_sha256"].startswith("sha256:")

    asyncio.run(run())
    assert [item[3] for item in calls if item[0] == "send"] == [True, False]
    assert len([item for item in calls if item[0] == "rekey"]) == 1
    assert calls.index(("restrict", [ORIGIN], True)) < calls.index(("navigate", LOGIN))


@pytest.mark.parametrize("override", [
    {"login_url": "http://stage.example.test/login"},
    {"identity_url": "https://other.example.test/api/me"},
    {"identity_url": ORIGIN + "/api/me?redirect=/"},
    {"login_url": ORIGIN + "/private%2fadmin"},
])
def test_review_refuses_ambiguous_or_off_origin_urls(monkeypatch, override):
    _, request, calls = _setup(monkeypatch)
    changed = request.model_copy(update=override)
    with pytest.raises(HTTPException, match="context_invalid"):
        asyncio.run(route.review_provisioned_login(changed, _=None))
    assert not calls


def test_changed_review_or_unbound_persona_refuses_before_window(monkeypatch):
    _, request, calls = _setup(monkeypatch)

    async def run():
        reviewed, envelope = await _review_and_sign(request)
        with pytest.raises(HTTPException, match="envelope_invalid"):
            await route.start_provisioned_login(
                route.ProvisionedLoginStartRequest(
                    **request.model_dump(), review_ref="h1_provisioned_login_review:" + "0" * 64,
                    envelope_id=envelope.envelope_id,
                ), _=None,
            )
        unbound = create_envelope(
            researcher_identity=USERNAME, target_handle="pilot",
            authorized_origins=[ORIGIN],
            authorization_basis=f"program account {MARKER} {reviewed['review_ref']}",
            allowed_workflows=[reviewed["workflow"]],
            disclosure_attestation=True,
        )
        with pytest.raises(HTTPException, match="envelope_invalid"):
            await route.start_provisioned_login(
                route.ProvisionedLoginStartRequest(
                    **request.model_dump(), review_ref=reviewed["review_ref"],
                    envelope_id=unbound.envelope_id,
                ), _=None,
            )

    asyncio.run(run())
    assert not [item for item in calls if item[0] in {"launch", "send"}]


def test_scope_refusal_precedes_native_window(monkeypatch):
    _, request, calls = _setup(monkeypatch, allowed=False)

    async def run():
        reviewed, envelope = await _review_and_sign(request)
        with pytest.raises(HTTPException, match="path_outside_scope"):
            await route.start_provisioned_login(
                route.ProvisionedLoginStartRequest(
                    **request.model_dump(), review_ref=reviewed["review_ref"],
                    envelope_id=envelope.envelope_id,
                ), _=None,
            )

    asyncio.run(run())
    assert not [item for item in calls if item[0] in {"launch", "send"}]


@pytest.mark.parametrize("anonymous_status,email,expected,send_count", [
    (200, None, "anonymous_not_denied", 1),
    (401, "bob@example.test", "identity_mismatch", 2),
])
def test_failed_identity_never_rekeys_or_replays(
    monkeypatch, anonymous_status, email, expected, send_count,
):
    _, request, calls = _setup(
        monkeypatch, anonymous_status=anonymous_status,
        authenticated_email=email,
    )

    async def run():
        reviewed, envelope = await _review_and_sign(request)
        started = await route.start_provisioned_login(
            route.ProvisionedLoginStartRequest(
                **request.model_dump(), review_ref=reviewed["review_ref"],
                envelope_id=envelope.envelope_id,
            ), _=None,
        )
        request_session = route.ProvisionedLoginSessionRequest(
            session_ref=started["session_ref"],
        )
        with pytest.raises(HTTPException, match=expected):
            await route.verify_provisioned_login(request_session, _=None)
        with pytest.raises(HTTPException, match="proof_spent"):
            await route.verify_provisioned_login(request_session, _=None)

    asyncio.run(run())
    assert len([item for item in calls if item[0] == "send"]) == send_count
    assert not [item for item in calls if item[0] == "rekey"]


def test_rekey_retry_is_local_only(monkeypatch):
    _, request, calls = _setup(monkeypatch, rekey_fails=True)

    async def run():
        reviewed, envelope = await _review_and_sign(request)
        started = await route.start_provisioned_login(
            route.ProvisionedLoginStartRequest(
                **request.model_dump(), review_ref=reviewed["review_ref"],
                envelope_id=envelope.envelope_id,
            ), _=None,
        )
        session = route.ProvisionedLoginSessionRequest(session_ref=started["session_ref"])
        first = await route.verify_provisioned_login(session, _=None)
        assert first["state"] == "verified_pending_window"
        second = await route.retry_provisioned_login_rekey(session, _=None)
        assert second["state"] == "verified_pending_window"

    asyncio.run(run())
    assert len([item for item in calls if item[0] == "send"]) == 2
    assert len([item for item in calls if item[0] == "rekey"]) == 2


async def _start_owned_login(request):
    reviewed, envelope = await _review_and_sign(request)
    start_request = route.ProvisionedLoginStartRequest(
        **request.model_dump(), review_ref=reviewed["review_ref"],
        envelope_id=envelope.envelope_id,
    )
    started = await route.start_provisioned_login(start_request, _=None)
    return start_request, envelope, route._SESSIONS[started["session_ref"]]


def test_verified_context_outlives_pending_deadline_without_repeating_identity(monkeypatch):
    _, request, calls = _setup(monkeypatch)

    async def run():
        _, _, session = await _start_owned_login(request)
        reference = route.ProvisionedLoginSessionRequest(session_ref=session.session_ref)
        await route.verify_provisioned_login(reference, _=None)
        session.started_at -= 2 * route._SESSION_TTL
        route._purge_expired_sessions()
        assert route._session(session.session_ref) is session
        with pytest.raises(HTTPException, match="proof_spent"):
            await route.verify_provisioned_login(reference, _=None)

    asyncio.run(run())
    assert len([item for item in calls if item[0] == "send"]) == 2
    assert len([item for item in calls if item[0] == "rekey"]) == 1


@pytest.mark.parametrize("change", ["expired", "revoked", "tampered", "replaced"])
def test_verified_context_requires_original_current_authority(monkeypatch, change):
    _, request, calls = _setup(monkeypatch)

    async def run():
        _, envelope, session = await _start_owned_login(request)
        await route.verify_provisioned_login(
            route.ProvisionedLoginSessionRequest(session_ref=session.session_ref), _=None,
        )
        session.started_at -= 2 * route._SESSION_TTL
        if change == "revoked":
            save_envelope(envelope).unlink()
        else:
            if change == "expired":
                envelope.expires_at = time.time() - 1
                envelope.sign()
            elif change == "tampered":
                envelope.authorization_basis += " changed"
            else:
                envelope.authorization_basis += " separately_signed_replacement"
                envelope.sign()
            save_envelope(envelope)
        with pytest.raises(HTTPException, match="session_unavailable"):
            route._session(session.session_ref)
        route._purge_expired_sessions()
        assert session.session_ref not in route._SESSIONS

    asyncio.run(run())
    assert len([item for item in calls if item[0] == "send"]) == 2


def test_pending_identity_keeps_short_deadline(monkeypatch):
    _, request, calls = _setup(monkeypatch)

    async def run():
        _, _, session = await _start_owned_login(request)
        session.started_at -= route._SESSION_TTL
        with pytest.raises(HTTPException, match="session_unavailable"):
            await route.verify_provisioned_login(
                route.ProvisionedLoginSessionRequest(session_ref=session.session_ref), _=None,
            )
        route._purge_expired_sessions()
        assert session.session_ref not in route._SESSIONS

    asyncio.run(run())
    assert not [item for item in calls if item[0] in {"send", "rekey"}]


def test_pending_window_rekey_keeps_short_deadline(monkeypatch):
    _, request, calls = _setup(monkeypatch, rekey_fails=True)

    async def run():
        _, _, session = await _start_owned_login(request)
        reference = route.ProvisionedLoginSessionRequest(session_ref=session.session_ref)
        await route.verify_provisioned_login(reference, _=None)
        assert session.state == "verified_pending_window"
        session.started_at -= route._SESSION_TTL
        with pytest.raises(HTTPException, match="session_unavailable"):
            await route.retry_provisioned_login_rekey(reference, _=None)

    asyncio.run(run())
    assert len([item for item in calls if item[0] == "rekey"]) == 1


@pytest.mark.parametrize("window_state", ["closed", "live", "driver_unavailable"])
def test_fresh_login_uses_actual_verified_window_availability(monkeypatch, window_state):
    persona, request, calls = _setup(monkeypatch)

    async def run():
        start_request, _, session = await _start_owned_login(request)
        await route.verify_provisioned_login(
            route.ProvisionedLoginSessionRequest(session_ref=session.session_ref), _=None,
        )
        session.started_at -= 2 * route._SESSION_TTL

        async def current_binding(persona_id):
            assert persona_id == persona.persona_id
            if window_state == "closed":
                raise route.PersonaWindowUnavailable("closed")
            if window_state == "driver_unavailable":
                raise route.DriverUnavailable("driver disconnected")
            return SimpleNamespace(session_id=session.native_session_id, current_url=LOGIN)

        monkeypatch.setattr(route, "persona_session_binding", current_binding)
        if window_state == "closed":
            fresh = await route.start_provisioned_login(start_request, _=None)
            assert fresh["state"] == "pending_identity"
            assert fresh["session_ref"] != session.session_ref
            assert session.session_ref not in route._SESSIONS
        else:
            with pytest.raises(HTTPException) as error:
                await route.start_provisioned_login(start_request, _=None)
            assert error.value.status_code == 409
            assert route._SESSIONS[session.session_ref] is session

    asyncio.run(run())
    assert len([item for item in calls if item[0] == "send"]) == 2
    assert len([item for item in calls if item[0] == "launch"]) == (
        2 if window_state == "closed" else 1
    )
