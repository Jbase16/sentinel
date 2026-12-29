from __future__ import annotations

import asyncio

import pytest


def test_native_driver_close_sends_once_before_marking_closed(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    sent = []

    async def send_command(payload, *, timeout):
        sent.append((payload, timeout))
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("session-1")

    asyncio.run(native.close())
    asyncio.run(native.close())

    assert len(sent) == 1
    assert sent[0][0]["command"] == "close"
    assert sent[0][0]["session_id"] == "session-1"
    assert native._is_closed is True


def test_retained_native_driver_transfers_ownership_without_closing(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    sent = []

    async def send_command(payload, *, timeout):
        sent.append((payload, timeout))
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("session-2")

    asyncio.run(native.retain_for_persona("persona-2"))
    asyncio.run(native.close())

    assert [item[0]["command"] for item in sent] == ["retain_for_persona"]
    assert sent[0][0]["args"] == {"persona_id": "persona-2"}
    assert native._retained_for_persona is True


def test_pending_h1_window_retention_marks_native_verification_registry(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    sent = []

    async def send_command(payload, *, timeout):
        sent.append(payload)
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("h1-session")
    asyncio.run(native.retain_for_persona("b" * 32, pending_verification=True))
    assert sent[0]["command"] == "retain_for_persona"
    assert sent[0]["args"] == {
        "persona_id": "b" * 32, "pending_verification": True,
    }
    assert native._retained_for_persona is True


def test_pending_h1_replay_uses_retained_window_and_exact_native_session(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    sent = []
    pending_id = "b" * 32

    async def send_command(payload, *, timeout):
        sent.append(payload)
        if payload["command"] == "persona_session_binding":
            return {
                "persona_id": pending_id,
                "session_id": "h1-session",
                "current_url": "https://owned.example.test/confirm",
            }
        if payload["command"] == "extract":
            return "displayed email"
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("h1-session")

    async def run():
        await native.click({"by": "css", "value": "#submit"})
        await native.retain_for_persona(pending_id, pending_verification=True)
        await native.click({"by": "css", "value": "#submit"})
        await native.wait_for({"by": "css", "value": "h2 strong"}, 5)
        assert await native.extract({"by": "css", "value": "h2 strong"}, "text") == "displayed email"
        await native.fill({"by": "css", "value": "input[name=key]"}, "test-code")
        await native.close()

    asyncio.run(run())
    commands = [payload["command"] for payload in sent]
    assert commands == [
        "click", "retain_for_persona", "persona_session_binding", "click",
        "persona_session_binding", "wait_for", "persona_session_binding",
        "extract", "persona_session_binding", "fill",
    ]
    assert "persona" not in sent[0]["args"]
    for payload in sent[2:]:
        assert payload["session_id"] == "h1-session"
        assert payload["args"]["persona"] == pending_id


def test_pending_h1_replay_refuses_changed_native_session_before_click(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    sent = []

    async def send_command(payload, *, timeout):
        sent.append(payload)
        if payload["command"] == "persona_session_binding":
            return {
                "persona_id": "b" * 32, "session_id": "different-session",
                "current_url": "https://owned.example.test/register",
            }
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("h1-session")
    asyncio.run(native.retain_for_persona("b" * 32, pending_verification=True))
    with pytest.raises(RuntimeError, match="retained native session binding changed"):
        asyncio.run(native.click({"by": "css", "value": "#submit"}))
    assert [payload["command"] for payload in sent] == [
        "retain_for_persona", "persona_session_binding",
    ]


def test_background_scroll_uses_exact_retained_session_and_css(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    sent = []
    persona_id = "b" * 32

    async def send_command(payload, *, timeout):
        sent.append((payload, timeout))
        if payload["command"] == "persona_session_binding":
            return {
                "persona_id": persona_id, "session_id": "h1-session",
                "current_url": "https://owned.example.test/settings",
            }
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("h1-session")

    async def run():
        await native.retain_for_persona(persona_id, pending_verification=True)
        await native.scroll_into_view({"by": "css", "value": "main button:nth-child(2)"})

    asyncio.run(run())
    assert [payload["command"] for payload, _ in sent] == [
        "retain_for_persona", "persona_session_binding", "scroll_into_view",
    ]
    payload, timeout = sent[-1]
    assert payload["session_id"] == "h1-session"
    assert payload["args"] == {
        "selector": {"by": "css", "value": "main button:nth-child(2)"},
        "persona": persona_id,
    }
    assert timeout == 5.0


def test_background_scroll_rejects_unbound_invalid_or_moved_session(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    sent = []

    async def send_command(payload, *, timeout):
        sent.append(payload["command"])
        if payload["command"] == "persona_session_binding":
            return {"persona_id": "b" * 32, "session_id": "other-session"}
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("h1-session")
    with pytest.raises(RuntimeError, match="retained native session"):
        asyncio.run(native.scroll_into_view({"by": "css", "value": "button"}))
    assert sent == []

    asyncio.run(native.retain_for_persona("b" * 32, pending_verification=True))
    for selector in [
        {"by": "text", "value": "Delete Workplace"},
        {"by": "css", "value": ""},
        {"by": "css", "value": "button\nclick"},
        {"by": "css", "value": "button", "extra": "ignored"},
    ]:
        with pytest.raises(ValueError, match="selector is invalid"):
            asyncio.run(native.scroll_into_view(selector))
    assert sent == ["retain_for_persona"]
    with pytest.raises(RuntimeError, match="binding changed"):
        asyncio.run(native.scroll_into_view({"by": "css", "value": "button"}))
    assert sent == ["retain_for_persona", "persona_session_binding"]


def test_background_scroll_requires_native_success_ack(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    async def send_command(payload, *, timeout):
        if payload["command"] == "persona_session_binding":
            return {"persona_id": "b" * 32, "session_id": "h1-session"}
        if payload["command"] == "scroll_into_view":
            return {"scrolled": True}
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("h1-session")
    asyncio.run(native.retain_for_persona("b" * 32, pending_verification=True))
    with pytest.raises(RuntimeError, match="not confirmed"):
        asyncio.run(native.scroll_into_view({"by": "css", "value": "button"}))


def test_pending_h1_driver_adopts_only_exact_registered_session(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    sent = []

    async def send_command(payload, *, timeout):
        sent.append(payload)
        if payload["command"] == "persona_session_binding":
            return {"persona_id": "b" * 32, "session_id": "h1-session"}
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = asyncio.run(GhostNativeDriver.from_pending_window(
        "h1-session", "b" * 32,
    ))
    asyncio.run(native.click({"by": "css", "value": "#submit"}))
    asyncio.run(native.close())
    assert [payload["command"] for payload in sent] == [
        "persona_session_binding", "persona_session_binding", "click",
    ]
    assert sent[-1]["args"]["persona"] == "b" * 32
    with pytest.raises(ValueError, match="binding is invalid"):
        asyncio.run(GhostNativeDriver.from_pending_window(
            "h1-session", "not-a-pending-id",
        ))


def test_failed_pending_retention_does_not_route_later_click_to_persona(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    sent = []

    async def send_command(payload, *, timeout):
        sent.append(payload)
        if payload["command"] == "retain_for_persona":
            raise RuntimeError("retention refused")
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("h1-session")
    with pytest.raises(RuntimeError, match="retention refused"):
        asyncio.run(native.retain_for_persona("b" * 32, pending_verification=True))
    asyncio.run(native.click({"by": "css", "value": "#submit"}))
    assert [payload["command"] for payload in sent] == [
        "retain_for_persona", "click",
    ]
    assert "persona" not in sent[-1]["args"]
    assert native._retained_for_persona is False


def test_scan_signup_sends_lockdown_with_native_origin_fence(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    sent = []

    async def send_command(payload, *, timeout):
        sent.append((payload, timeout))
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("scan-session")

    asyncio.run(native.restrict_to_origins(
        ["https://owned.example.test"], lockdown_mode=True,
    ))

    assert len(sent) == 1
    payload, timeout = sent[0]
    assert payload["command"] == "restrict_origins"
    assert payload["session_id"] == "scan-session"
    assert payload["args"] == {
        "origins": ["https://owned.example.test"],
        "lockdown_mode": True,
    }
    assert timeout == 10.0


def test_h1_research_username_is_bounded_and_sent_on_navigation_only(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    sent = []

    async def send_command(payload, *, timeout):
        sent.append((payload, timeout))
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("h1-session")
    for invalid in ("", "user name", "user\r\nInjected: yes", "u" * 65):
        with pytest.raises(ValueError, match="username is invalid"):
            native.set_h1_research_username(invalid)
    native.set_h1_research_username("owned_researcher")
    asyncio.run(native.navigate("https://staging.example.test/signup"))
    assert sent[0][0]["command"] == "navigate"
    assert sent[0][0]["args"] == {
        "url": "https://staging.example.test/signup",
        "h1_research_username": "owned_researcher",
    }


def test_h1_signup_readiness_uses_fixed_native_command(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    sent = []
    snapshot = {
        "form_count": 1, "input_count": 3,
        "recaptcha_script_present": True,
        "recaptcha_execute_present": False,
    }

    async def send_command(payload, *, timeout):
        sent.append((payload, timeout))
        return snapshot

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("readiness-session")
    result = asyncio.run(native.h1_signup_readiness_snapshot(
        "https://dashboard.example.test/register"
    ))

    assert result == snapshot
    assert sent == [({
        "request_id": sent[0][0]["request_id"],
        "command": "h1_signup_readiness_snapshot",
        "session_id": "readiness-session",
        "args": {"page_url": "https://dashboard.example.test/register"},
    }, 5.0)]


@pytest.mark.parametrize("snapshot", [{"source_url": "https://owned.example.test/signup"}, None])
@pytest.mark.parametrize("page", [
    "https://owned.example.test/signup",
    "https://owned.example.test/signup?email=owned+test@example.com#name_and_password",
])
def test_h1_render_diagnostics_use_fixed_command_and_exact_session(monkeypatch, snapshot, page):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    sent = []

    async def send_command(payload, *, timeout):
        sent.append((payload, timeout))
        return snapshot

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("render-session")
    if snapshot is None:
        with pytest.raises(RuntimeError, match="render diagnostics unavailable"):
            asyncio.run(native.h1_page_render_diagnostics(page))
    else:
        assert asyncio.run(native.h1_page_render_diagnostics(page)) == snapshot
    payload, timeout = sent[0]
    assert payload["command"] == "h1_page_render_diagnostics"
    assert payload["session_id"] == "render-session"
    assert payload["args"] == {"page_url": page}
    assert timeout == 10.0


def test_reviewed_krisp_profile_reaches_native_bridge_only_under_stage_lockdown(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.foundry.krisp_stage_recipe import (
        AUTHORIZED_ORIGINS, CHALLENGE_RESOURCE_PROFILE, ORIGIN,
    )
    from core.server.routers import driver as driver_router

    sent = []

    async def send_command(payload, *, timeout):
        sent.append((payload, timeout))
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("krisp-session")

    asyncio.run(native.restrict_to_origins(
        list(AUTHORIZED_ORIGINS), lockdown_mode=True,
        challenge_resource_profile=CHALLENGE_RESOURCE_PROFILE,
    ))
    assert sent[0][0]["args"] == {
        "origins": list(AUTHORIZED_ORIGINS), "lockdown_mode": True,
        "challenge_resource_profile": CHALLENGE_RESOURCE_PROFILE,
    }

    for origins, lockdown, profile in [
        (list(AUTHORIZED_ORIGINS), False, CHALLENGE_RESOURCE_PROFILE),
        ([ORIGIN], True, CHALLENGE_RESOURCE_PROFILE),
        (["https://other.example.test"], True, CHALLENGE_RESOURCE_PROFILE),
        ([ORIGIN, "https://api.krisp.ai"], True, CHALLENGE_RESOURCE_PROFILE),
    ]:
        with pytest.raises(ValueError, match="requires Krisp staging lockdown"):
            asyncio.run(native.restrict_to_origins(
                origins, lockdown_mode=lockdown,
                challenge_resource_profile=profile,
            ))
    with pytest.raises(ValueError, match="unsupported challenge resource profile"):
        asyncio.run(native.restrict_to_origins(
            list(AUTHORIZED_ORIGINS), lockdown_mode=True,
            challenge_resource_profile="other_profile",
        ))
    assert len(sent) == 1


def test_reviewed_v3_signup_profile_is_bound_to_one_https_page(monkeypatch):
    from core.foundry.driver_native import GhostNativeDriver
    from core.foundry.h1_recaptcha_profile import RECAPTCHA_V3_SIGNUP_PROFILE
    from core.server.routers import driver as driver_router

    sent = []

    async def send_command(payload, *, timeout):
        sent.append(payload)
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send_command)
    native = GhostNativeDriver("v3-session")
    origin = "https://dashboard.example.test"
    page = origin + "/register"
    asyncio.run(native.restrict_to_origins(
        [origin], lockdown_mode=True,
        challenge_resource_profile=RECAPTCHA_V3_SIGNUP_PROFILE,
        challenge_page_url=page,
    ))
    assert sent[0]["args"] == {
        "origins": [origin], "lockdown_mode": True,
        "challenge_resource_profile": RECAPTCHA_V3_SIGNUP_PROFILE,
        "challenge_page_url": page,
    }
    for origins, lockdown, target in [
        ([origin], False, page),
        ([origin], True, None),
        ([origin], True, "http://dashboard.example.test/register"),
        ([origin], True, origin + "/register?token=x"),
        ([origin], True, origin + "/%72egister"),
        ([origin], True, "https://other.example.test/register"),
        ([origin, "https://api.example.test"], True, page),
        (["https://*.example.test"], True, page),
    ]:
        with pytest.raises(ValueError, match="requires one exact HTTPS page"):
            asyncio.run(native.restrict_to_origins(
                origins, lockdown_mode=lockdown,
                challenge_resource_profile=RECAPTCHA_V3_SIGNUP_PROFILE,
                challenge_page_url=target,
            ))
    with pytest.raises(ValueError, match="challenge page requires"):
        asyncio.run(native.restrict_to_origins(
            [origin], lockdown_mode=True, challenge_page_url=page,
        ))
    assert len(sent) == 1


@pytest.mark.parametrize("failure", [RuntimeError("launch reply lost"), asyncio.CancelledError()])
def test_failed_native_launch_closes_only_its_exact_session(monkeypatch, failure):
    from core.foundry.driver_native import GhostNativeDriver
    from core.server.routers import driver as driver_router

    calls = []

    async def send(payload, *, timeout):
        calls.append(payload)
        if payload["command"] == "launch":
            raise failure
        return "ok"

    monkeypatch.setattr(driver_router.node_manager, "send_command", send)
    with pytest.raises(type(failure)):
        asyncio.run(GhostNativeDriver.launch())
    assert [call["command"] for call in calls] == ["launch", "close"]
    assert calls[1]["session_id"] == calls[0]["session_id"]
