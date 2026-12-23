"""Strict native-window session replay contracts for R5C5."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.wraith.bola_replay import ReplayRequest, SNDReplayTransport


ROOT = Path(__file__).resolve().parents[2]
DRIVER_BRIDGE = ROOT / "ui" / "Sources" / "Services" / "DriverBridgeClient.swift"


class _DriverCommandError(RuntimeError):
    pass


def test_python_transport_requests_and_rechecks_exact_native_session(
    monkeypatch,
):
    commands = []

    class NodeManager:
        async def send_command(self, command, *, timeout):
            commands.append((command, timeout))
            return {
                "status": 200,
                "body": '{"state":"active"}',
                "headers": {},
                "session_id": command["args"]["session_id"],
            }

    monkeypatch.setitem(
        sys.modules,
        "core.server.routers.driver",
        SimpleNamespace(
            DriverCommandError=_DriverCommandError,
            node_manager=NodeManager(),
        ),
    )

    async def exercise():
        transport = SNDReplayTransport(
            scope_filter=lambda value: value.startswith(
                "https://roles.example.test/"
            ),
        )
        return await transport.send_bound(
            "persona-owned",
            "native-window-session-1",
            ReplayRequest(
                "POST",
                "https://roles.example.test/api/memberships",
                body='{"member":"owned"}',
            ),
        )

    response = asyncio.run(exercise())

    assert response.response.status == 200
    assert response.persona == "persona-owned"
    assert response.session_id == "native-window-session-1"
    command, timeout = commands[0]
    assert timeout == 30.0
    assert command["command"] == "session_replay"
    assert command["args"]["persona"] == "persona-owned"
    assert command["args"]["session_id"] == "native-window-session-1"
    assert command["args"]["redirect_mode"] == "manual"


def test_python_transport_rejects_missing_native_session_attestation(
    monkeypatch,
):
    class NodeManager:
        async def send_command(self, _command, *, timeout):
            assert timeout == 30.0
            return {"status": 200, "body": "{}", "headers": {}}

    monkeypatch.setitem(
        sys.modules,
        "core.server.routers.driver",
        SimpleNamespace(
            DriverCommandError=_DriverCommandError,
            node_manager=NodeManager(),
        ),
    )
    transport = SNDReplayTransport(
        scope_filter=lambda value: value.startswith(
            "https://roles.example.test/"
        ),
    )

    with pytest.raises(
        _DriverCommandError,
        match="attestation mismatch",
    ):
        asyncio.run(
            transport.send_bound(
                "persona-owned",
                "native-window-session-1",
                ReplayRequest(
                    "GET",
                    "https://roles.example.test/api/memberships/owned",
                ),
            )
        )


def test_anonymous_identity_control_omits_cookies_in_same_native_session(
    monkeypatch,
):
    commands = []

    class NodeManager:
        async def send_command(self, command, *, timeout):
            commands.append(command)
            return {
                "status": 401, "body": "", "headers": {},
                "session_id": command["args"]["session_id"],
                "auth_mode": "anonymous_cookie_omit",
            }

    monkeypatch.setitem(
        sys.modules, "core.server.routers.driver",
        SimpleNamespace(
            DriverCommandError=_DriverCommandError,
            node_manager=NodeManager(),
        ),
    )
    transport = SNDReplayTransport(
        scope_filter=lambda value: value == "https://roles.example.test/me",
    )
    request = ReplayRequest(
        "GET", "https://roles.example.test/me",
        headers={"X-HackerOne-Research": "researcher"},
        redirect_mode="manual",
    )
    response = asyncio.run(transport.send_bound(
        "pending-window", "native-window-session-1", request,
        omit_credentials=True, identity_verification=True,
    ))
    assert response.auth_mode == "anonymous_cookie_omit"
    assert response.response.status == 401
    assert commands[0]["args"]["omit_credentials"] is True
    assert commands[0]["args"]["identity_verification"] is True
    assert commands[0]["args"]["session_id"] == "native-window-session-1"
    with pytest.raises(ValueError, match="bounded GET"):
        asyncio.run(transport.send_bound(
            "pending-window", "native-window-session-1",
            ReplayRequest("POST", "https://roles.example.test/me"),
            omit_credentials=True, identity_verification=True,
        ))
    with pytest.raises(ValueError, match="unauthenticated GET"):
        asyncio.run(transport.send_bound(
            "pending-window", "native-window-session-1", request,
            omit_credentials=True,
        ))
    with pytest.raises(ValueError, match="bounded GET"):
        asyncio.run(transport.send_bound(
            "pending-window", "native-window-session-1",
            ReplayRequest(
                "GET", "https://roles.example.test/me",
                headers={"Authorization": "Bearer value"},
            ),
            omit_credentials=True, identity_verification=True,
        ))
    assert len(commands) == 1


def test_anonymous_identity_control_refuses_native_mode_mismatch(monkeypatch):
    class NodeManager:
        async def send_command(self, command, *, timeout):
            return {
                "status": 401, "body": "", "headers": {},
                "session_id": command["args"]["session_id"],
                "auth_mode": "cookie_only",
            }

    monkeypatch.setitem(
        sys.modules, "core.server.routers.driver",
        SimpleNamespace(
            DriverCommandError=_DriverCommandError,
            node_manager=NodeManager(),
        ),
    )
    transport = SNDReplayTransport(
        scope_filter=lambda value: value == "https://roles.example.test/me",
    )
    with pytest.raises(_DriverCommandError, match="auth mode attestation"):
        asyncio.run(transport.send_bound(
            "pending-window", "native-window-session-1",
            ReplayRequest("GET", "https://roles.example.test/me"),
            omit_credentials=True, identity_verification=True,
        ))


def test_provisioned_identity_mode_is_bound_and_distinct_from_pending(monkeypatch):
    commands = []

    class NodeManager:
        async def send_command(self, command, *, timeout):
            commands.append(command)
            anonymous = command["args"].get("omit_credentials") is True
            return {
                "status": 401 if anonymous else 200,
                "body": "" if anonymous else '{"email":"owned@example.test"}',
                "session_id": command["args"]["session_id"],
                "auth_mode": (
                    "provisioned_anonymous_cookie_omit" if anonymous
                    else "provisioned_cookie_only"
                ),
            }

    monkeypatch.setitem(sys.modules, "core.server.routers.driver", SimpleNamespace(
        DriverCommandError=_DriverCommandError, node_manager=NodeManager(),
    ))
    transport = SNDReplayTransport(
        scope_filter=lambda url: url == "https://roles.example.test/me",
    )
    request = ReplayRequest("GET", "https://roles.example.test/me")
    for anonymous in (True, False):
        response = asyncio.run(transport.send_bound(
            "provisioned-persona", "native-session-1", request,
            omit_credentials=anonymous, provisioned_identity_verification=True,
        ))
        assert response.auth_mode == (
            "provisioned_anonymous_cookie_omit" if anonymous
            else "provisioned_cookie_only"
        )
    assert len(commands) == 2
    assert all(command["args"]["provisioned_identity_verification"] is True
               for command in commands)
    assert all("identity_verification" not in command["args"] for command in commands)
    with pytest.raises(ValueError, match="identity modes cannot be combined"):
        asyncio.run(transport.send_bound(
            "provisioned-persona", "native-session-1", request,
            identity_verification=True, provisioned_identity_verification=True,
        ))
    with pytest.raises(ValueError, match="bounded GET"):
        asyncio.run(transport.send_bound(
            "provisioned-persona", "native-session-1",
            ReplayRequest("GET", request.url, headers={"Cookie": "owned"}),
            provisioned_identity_verification=True,
        ))
    assert len(commands) == 2


def test_provisioned_identity_refuses_pending_mode_attestation(monkeypatch):
    class NodeManager:
        async def send_command(self, command, *, timeout):
            return {
                "status": 200, "body": "{}",
                "session_id": command["args"]["session_id"],
                "auth_mode": "cookie_only",
            }

    monkeypatch.setitem(sys.modules, "core.server.routers.driver", SimpleNamespace(
        DriverCommandError=_DriverCommandError, node_manager=NodeManager(),
    ))
    transport = SNDReplayTransport(
        scope_filter=lambda url: url == "https://roles.example.test/me",
    )
    with pytest.raises(_DriverCommandError, match="auth mode attestation"):
        asyncio.run(transport.send_bound(
            "provisioned-persona", "native-session-1",
            ReplayRequest("GET", "https://roles.example.test/me"),
            provisioned_identity_verification=True,
        ))


def test_krisp_identity_mode_requires_exact_safe_request(monkeypatch):
    commands = []
    exact_url = "https://stage.api.krisp.ai/v2/user/profile/2"

    class NodeManager:
        async def send_command(self, command, *, timeout):
            commands.append(command)
            return {
                "status": 200,
                "body": '{"email":"owned@example.test"}',
                "session_id": command["args"]["session_id"],
                "auth_mode": "krisp_stage_user_profile_bearer",
            }

    monkeypatch.setitem(sys.modules, "core.server.routers.driver", SimpleNamespace(
        DriverCommandError=_DriverCommandError, node_manager=NodeManager(),
    ))
    transport = SNDReplayTransport(scope_filter=lambda url: url == exact_url)
    response = asyncio.run(transport.send_bound(
        "pending-window", "native-session-1", ReplayRequest("GET", exact_url),
        identity_verification=True, krisp_stage_user_profile_bearer=True,
    ))
    assert response.auth_mode == "krisp_stage_user_profile_bearer"
    assert commands[0]["args"]["krisp_stage_user_profile_bearer"] is True
    for request, kwargs in (
        (ReplayRequest("POST", exact_url), {}),
        (ReplayRequest("GET", exact_url, headers={"Authorization": "Bearer x"}), {}),
        (ReplayRequest("GET", exact_url, headers={"X-HackerOne-Research": "alias"}), {}),
        (ReplayRequest("GET", exact_url, body="{}"), {}),
        (ReplayRequest("GET", exact_url), {"omit_credentials": True}),
        (ReplayRequest("GET", exact_url), {"provisioned_identity_verification": True}),
        (ReplayRequest("GET", exact_url), {"mender_stage_own_user_jwt": True}),
    ):
        with pytest.raises(ValueError):
            asyncio.run(transport.send_bound(
                "pending-window", "native-session-1", request,
                identity_verification=True,
                krisp_stage_user_profile_bearer=True, **kwargs,
            ))
    with pytest.raises(ValueError):
        asyncio.run(transport.send_bound(
            "pending-window", "native-session-1",
            ReplayRequest("GET", "https://stage.api.krisp.ai/v2/user/profile/3"),
            identity_verification=True, krisp_stage_user_profile_bearer=True,
        ))
    assert len(commands) == 1


def test_swift_session_check_precedes_fetch_and_echoes_actual_session():
    source = DRIVER_BRIDGE.read_text(encoding="utf-8")
    command = source.index('case "session_replay":')
    handler = source.index(
        "requiredSessionId: String? = nil",
        command,
    )
    identity_check = source.index(
        "window.eventSessionId != requiredSessionId",
        handler,
    )
    target_session_ref = source.index(
        'requestHeaders["X-Sentinel-Native-Session-Ref"]',
        identity_check,
    )
    fetch = source.index("await fetch(p.url", target_session_ref)
    attestation = source.index(
        'response["session_id"] = window.eventSessionId',
        fetch,
    )

    assert (
        command
        < handler
        < identity_check
        < target_session_ref
        < fetch
        < attestation
    )
    assert "session-bound replay refused before target dispatch" in source[
        identity_check:fetch
    ]
    assert '"native_session:\\(digest)"' in source[identity_check:fetch]
    assert "credentials: p.omitCredentials || p.krispStageUserProfileBearer" in source[fetch:]
    assert "identity verification session changed" in source[fetch:]
    assert "|| provisionedIdentityVerification || menderStageOwnUserJWT" in source[fetch:]


def test_swift_provisioned_identity_isolated_from_pending_before_and_after_fetch():
    source = DRIVER_BRIDGE.read_text(encoding="utf-8")
    handler = source.index("private func executeReplay(")
    pending_check = source.index(
        "if provisionedIdentityVerification && pendingVerificationWindowIds.contains(persona)",
        handler,
    )
    pre_fetch = source.index("if identityVerification || provisionedIdentityVerification", handler)
    fetch = source.index("await fetch(p.url", pending_check)
    post_fetch = source.index("if provisionedIdentityVerification {", fetch)
    guard_end = source.index("provisioned identity session changed", post_fetch)
    assert handler < pending_check < fetch < post_fetch < guard_end
    assert "personaSessionWindows[persona]?[requiredSessionId] === window" in source[
        pre_fetch:pending_check
    ]
    assert "!pendingVerificationWindowIds.contains(persona)" in source[
        post_fetch:guard_end
    ]
    assert "personaSessionWindows[persona]?[requiredSessionId] === window" in source[
        post_fetch:guard_end
    ]
    assert "window.eventSessionId == requiredSessionId" in source[
        post_fetch:guard_end
    ]
    assert "? .defaultClient : .page" in source[fetch:post_fetch]


def test_swift_krisp_identity_suppresses_custom_header_and_omits_cookies():
    source = DRIVER_BRIDGE.read_text(encoding="utf-8")
    handler = source.index("private func executeReplay(")
    exact = source.index("let exactKrispIdentityRequest = identityVerification", handler)
    header = source.index('requestHeaders["X-Sentinel-Native-Session-Ref"]', exact)
    fetch = source.index("await fetch(p.url", header)
    assert "requestedURL == KrispStageUserProfileBearerPolicy.identityURL" in source[
        exact:header
    ]
    assert "pendingVerificationWindowIds.contains(persona)" in source[exact:header]
    assert "if !exactKrispIdentityRequest" in source[exact:header]
    assert "window.localStorage.getItem('auth')" in source[header:fetch]
    assert "credentials: p.omitCredentials || p.krispStageUserProfileBearer" in source[
        fetch:
    ]


def test_swift_registry_preserves_distinct_sessions_for_one_persona():
    source = DRIVER_BRIDGE.read_text(encoding="utf-8")
    registry = source.index(
        "private var personaSessionWindows: [String: [String: GhostBrowserWindow]]"
    )
    # Module visibility permits the native XCTest to exercise this production
    # transition; the registry/session checks below remain the contract.
    retain = source.index("func retainBrowser(")
    register = source.index(
        "personaSessionWindows[personaId, default: [:]][sessionId] = window",
        retain,
    )
    replay = source.index("private func executeReplay(", register)
    exact_lookup = source.index(
        "personaSessionWindows[persona]?[$0]",
        replay,
    )
    identity_check = source.index(
        "window.eventSessionId != requiredSessionId",
        exact_lookup,
    )
    fetch = source.index("await fetch(p.url", identity_check)

    assert registry < retain < register < replay < exact_lookup < identity_check < fetch
    retain_body = source[retain:replay]
    assert "existing.eventSessionId.isEmpty || window.eventSessionId.isEmpty" in retain_body


def test_swift_binding_reads_only_registered_current_window_session():
    source = DRIVER_BRIDGE.read_text(encoding="utf-8")
    command = source.index('case "persona_session_binding":')
    handler = source.index("private func personaSessionBinding(personaId: String)", command)
    first_registry_check = source.index(
        "personaSessionWindows[personaId]?[sessionId] === window", handler,
    )
    current_url = source.index("window.currentUrl()", first_registry_check)
    current_window_check = source.index(
        "personaWindows[personaId] === window", current_url,
    )
    second_registry_check = source.index(
        "personaSessionWindows[personaId]?[sessionId] === window",
        current_window_check,
    )
    result = source.index('"current_url": currentURL', second_registry_check)

    assert command < handler < first_registry_check < current_url
    assert current_url < current_window_check < second_registry_check < result
