"""Persona-scoped SND capture lifecycle tests."""

from __future__ import annotations

import hashlib
import hmac
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.server.routers import driver

SOURCE_PERSONA_ID = "a" * 32
PEER_PERSONA_ID = "b" * 32


@pytest.mark.asyncio
@pytest.mark.parametrize("fence_fails", (False, True))
async def test_native_capture_installs_target_fence_before_navigation(
    monkeypatch, tmp_path, fence_fails
):
    target_url = "https://owned.example.test/object/1"
    capture_file = tmp_path / "capture.jsonl"
    capture_file.touch()
    commands = []

    async def ready():
        return None

    async def send_command(payload, **_kwargs):
        commands.append(payload)
        if fence_fails and payload["command"] == "start_network_capture":
            raise RuntimeError("native egress fence unavailable")
        return "ok"

    monkeypatch.setattr(driver, "_wait_for_node", ready)
    monkeypatch.setattr(driver, "_allocate_capture_file", lambda _persona: str(capture_file))
    monkeypatch.setattr(driver.node_manager, "send_command", send_command)
    driver._claim_capture_owner("test-owner")
    try:
        if fence_fails:
            with pytest.raises(RuntimeError, match="native egress fence unavailable"):
                await driver._begin_owned_capture(
                    owner_id="test-owner", target_url=target_url,
                    persona_id=SOURCE_PERSONA_ID,
                )
            assert [item["command"] for item in commands] == ["start_network_capture"]
            assert driver.ACTIVE_CAPTURE_PATH is None
        else:
            await driver._begin_owned_capture(
                owner_id="test-owner", target_url=target_url,
                persona_id=SOURCE_PERSONA_ID,
            )
            assert [item["command"] for item in commands] == [
                "start_network_capture", "navigate",
            ]
            assert commands[0]["args"]["target_url"] == target_url
            assert commands[1]["args"]["url"] == target_url
    finally:
        driver._release_capture_owner("test-owner")


def _interaction_control(index: int, *, destination_ref: str = ""):
    control = {
        "tag": "a",
        "role": "link",
        "input_type": "",
        "form_method": "none",
        "destination": "same_origin",
        "locator": [
            {"tag": "html", "sibling_index": 1},
            {"tag": "body", "sibling_index": 1},
            {"tag": "a", "sibling_index": index},
        ],
        "locator_truncated": False,
        "visible": True,
        "disabled": False,
        "content_editable": False,
        "aria_expanded": False,
        "aria_haspopup": False,
        "sensitive_form": False,
        "download": False,
        "scripted_handler": False,
        "submitter": False,
    }
    if destination_ref:
        control["destination_ref"] = destination_ref
    return control


def _ownership_witness(token: str, *, destination_ref: str):
    create_ref = "interaction_creation:" + "c" * 64
    material = "\n".join(
        (
            "sentinelforge-native-owned-creation-v1",
            SOURCE_PERSONA_ID,
            create_ref,
            destination_ref,
        )
    )
    signature = hmac.new(
        token.encode("utf-8"),
        material.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {
        "schema_version": 1,
        "persona_id": SOURCE_PERSONA_ID,
        "create_ref": create_ref,
        "destination_ref": destination_ref,
        "proof_ref": f"native_ownership_witness:{signature}",
    }


class _Request:
    def __init__(self, body):
        self.body = body

    async def json(self):
        return dict(self.body)


@pytest.fixture(autouse=True)
def _reset_capture_state(monkeypatch):
    driver.ACTIVE_CAPTURE_PATH = None
    driver.ACTIVE_CAPTURE_PERSONA_ID = None
    driver.ACTIVE_CAPTURE_OWNER_ID = None
    driver.ACTIVE_CAPTURE_SESSION_ID = None
    driver._reset_capture_counters()
    monkeypatch.setattr(driver.node_manager, "active_node", object())
    yield
    driver.ACTIVE_CAPTURE_PATH = None
    driver.ACTIVE_CAPTURE_PERSONA_ID = None
    driver.ACTIVE_CAPTURE_OWNER_ID = None
    driver.ACTIVE_CAPTURE_SESSION_ID = None
    driver._reset_capture_counters()


def _event(persona_id: str, marker: str):
    return {
        "event": "recorded_action",
        "action": {
            "action": "network_capture",
            "persona_id": persona_id,
            "url": "/api/private",
            "response_body": marker,
        },
    }


@pytest.mark.asyncio
async def test_driver_websocket_refuses_connection_when_shared_validator_denies(
    monkeypatch,
):
    async def deny(_websocket, endpoint_name):
        assert endpoint_name == "/v1/driver/bridge"
        return False

    async def forbidden(_websocket):
        raise AssertionError("denied WebSocket must not become the active SND node")

    monkeypatch.setattr(driver, "validate_websocket_connection", deny)
    monkeypatch.setattr(driver.node_manager, "connect", forbidden)

    await driver.driver_bridge_endpoint(object())


@pytest.mark.asyncio
async def test_node_command_timeout_is_typed_and_clears_pending_response():
    class _Node:
        async def send_text(self, _payload):
            return None

    manager = driver.NodeManager()
    manager.active_node = _Node()

    with pytest.raises(driver.DriverUnavailable, match="command timed out"):
        await manager.send_command(
            {"request_id": "request", "command": "current_url"},
            timeout=0,
        )

    assert manager.pending_responses == {}


@pytest.mark.asyncio
async def test_interaction_navigation_resolver_reads_both_catalogs_without_activation(
    monkeypatch,
):
    calls = []

    async def send_command(payload, timeout=30.0):
        calls.append((payload, timeout))
        command = payload["command"]
        persona = payload["args"]["persona"]
        if command == "interaction_controls":
            if persona == SOURCE_PERSONA_ID:
                return [_interaction_control(1), _interaction_control(3)]
            return [_interaction_control(2)]
        if command == "current_url":
            return "https://example.test/app"
        if command == "resolve_interaction_navigation":
            return {
                "current_url": "https://example.test/app",
                "destination_url": "https://example.test/details",
                "control": _interaction_control(1),
            }
        raise AssertionError(f"unexpected command {command}")

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)

    result = await driver.resolve_interaction_navigation(
        SOURCE_PERSONA_ID,
        _interaction_control(1)["locator"],
        PEER_PERSONA_ID,
    )

    assert result["destination_url"] == "https://example.test/details"
    assert len(result["catalog_controls"]) == 2
    assert len(result["peer_catalog_controls"]) == 1
    assert [payload["command"] for payload, _timeout in calls] == [
        "interaction_controls",
        "interaction_controls",
        "current_url",
        "resolve_interaction_navigation",
    ]
    assert all("click" not in payload["command"] for payload, _timeout in calls)


@pytest.mark.asyncio
async def test_interaction_navigation_verifies_exact_native_creation_witness(
    monkeypatch,
):
    token = "test-api-token"
    destination_ref = "interaction_destination:" + "d" * 64
    witness = _ownership_witness(token, destination_ref=destination_ref)

    async def send_command(payload, timeout=30.0):
        command = payload["command"]
        if command == "interaction_controls":
            return [_interaction_control(1, destination_ref=destination_ref)]
        if command == "current_url":
            return "https://example.test/app"
        if command == "resolve_interaction_navigation":
            return {
                "current_url": "https://example.test/app",
                "destination_url": "https://example.test/documents/doc-owned",
                "control": _interaction_control(
                    1,
                    destination_ref=destination_ref,
                ),
                "owned_creation_witness": witness,
            }
        raise AssertionError(f"unexpected command {command}")

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)
    monkeypatch.setattr(
        driver,
        "get_config",
        lambda: SimpleNamespace(
            security=SimpleNamespace(api_token=token),
        ),
    )

    result = await driver.resolve_interaction_navigation(
        SOURCE_PERSONA_ID,
        _interaction_control(1)["locator"],
        PEER_PERSONA_ID,
    )

    assert result["ownership_witness"].persona_id == SOURCE_PERSONA_ID
    assert result["ownership_witness"].destination_ref == destination_ref

    tampered = dict(witness)
    tampered["create_ref"] = "interaction_creation:" + "e" * 64
    assert driver._verified_owned_creation_witness(
        tampered,
        persona_id=SOURCE_PERSONA_ID,
        destination_ref=destination_ref,
    ) is None


@pytest.mark.asyncio
async def test_interaction_response_observation_is_inert_and_bounded(monkeypatch):
    calls = []

    async def send_command(payload, timeout=30.0):
        calls.append((payload, timeout))
        assert payload["command"] == "inspect_interaction_response"
        return {
            "base_url": "https://example.test/details",
            "controls": [_interaction_control(1)],
            "scanned_nodes": 1,
            "controls_truncated": False,
        }

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)

    result = await driver.inspect_interaction_response(
        SOURCE_PERSONA_ID,
        base_url="https://example.test/details",
        html='<a href="/next">Next</a>',
    )

    assert result["target_requests_sent"] == 0
    assert result["bytes_inspected"] == len('<a href="/next">Next</a>')
    assert result["controls"] == (_interaction_control(1),)
    assert [payload["command"] for payload, _timeout in calls] == [
        "inspect_interaction_response"
    ]
    assert all(
        payload["command"] not in {"navigate", "click"}
        for payload, _timeout in calls
    )

    with pytest.raises(ValueError, match="exceeds the observation limit"):
        await driver.inspect_interaction_response(
            SOURCE_PERSONA_ID,
            base_url="https://example.test/details",
            html="x" * (2 * 1024 * 1024 + 1),
        )
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_interaction_response_observation_rejects_dropped_controls(
    monkeypatch,
):
    async def send_command(_payload, timeout=30.0):
        return {
            "base_url": "https://example.test/details",
            "controls": [{"tag": "a"}],
            "scanned_nodes": 1,
            "controls_truncated": False,
        }

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)

    with pytest.raises(
        driver.DriverCommandError,
        match="controls are invalid",
    ):
        await driver.inspect_interaction_response(
            SOURCE_PERSONA_ID,
            base_url="https://example.test/details",
            html='<a href="/next">Next</a>',
        )


@pytest.mark.asyncio
async def test_inert_response_navigation_resolution_sends_no_target_command(
    monkeypatch,
):
    calls = []

    async def send_command(payload, timeout=30.0):
        calls.append((payload, timeout))
        assert payload["command"] == (
            "resolve_interaction_response_navigation"
        )
        return {
            "base_url": "https://example.test/details",
            "destination_url": "https://example.test/next",
            "locator": _interaction_control(1)["locator"],
            "controls": [_interaction_control(1)],
            "scanned_nodes": 1,
            "controls_truncated": False,
        }

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)

    result = await driver.resolve_interaction_response_navigation(
        SOURCE_PERSONA_ID,
        _interaction_control(1)["locator"],
        base_url="https://example.test/details",
        html='<a href="/next">Next</a>',
    )

    assert result["current_url"] == "https://example.test/details"
    assert result["destination_url"] == "https://example.test/next"
    assert result["control"] == _interaction_control(1)
    assert result["peer_catalog_controls"] == ()
    assert [payload["command"] for payload, _timeout in calls] == [
        "resolve_interaction_response_navigation"
    ]
    assert all(
        payload["command"] not in {"navigate", "click", "replay"}
        for payload, _timeout in calls
    )


@pytest.mark.asyncio
async def test_inert_response_navigation_rejects_external_destination(
    monkeypatch,
):
    async def send_command(_payload, timeout=30.0):
        return {
            "base_url": "https://example.test/details",
            "destination_url": "https://outside.test/next",
            "locator": _interaction_control(1)["locator"],
            "controls": [_interaction_control(1)],
            "scanned_nodes": 1,
            "controls_truncated": False,
        }

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)

    with pytest.raises(
        driver.DriverCommandError,
        match="binding is invalid",
    ):
        await driver.resolve_interaction_response_navigation(
            SOURCE_PERSONA_ID,
            _interaction_control(1)["locator"],
            base_url="https://example.test/details",
            html='<a href="https://outside.test/next">Next</a>',
        )


def test_capture_events_are_ignored_without_active_capture(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("inactive capture must not open a file")

    monkeypatch.setattr("builtins.open", forbidden)
    driver._handle_node_event("recorded_action", _event("source", "secret"))


def test_only_active_persona_is_written(tmp_path):
    path = tmp_path / "source.jsonl"
    path.write_text("")
    path.chmod(0o600)
    driver.ACTIVE_CAPTURE_PATH = str(path)
    driver.ACTIVE_CAPTURE_PERSONA_ID = "source"

    driver._handle_node_event("recorded_action", _event("peer", "peer-secret"))
    driver._handle_node_event("recorded_action", _event("source", "source-secret"))

    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert len(records) == 1
    assert records[0]["persona_id"] == "source"
    assert records[0]["response_body"] == "source-secret"


def test_capture_nonce_rejects_late_events_and_tracks_current_inflight(tmp_path):
    path = tmp_path / "source.jsonl"
    path.write_text("")
    path.chmod(0o600)
    driver.ACTIVE_CAPTURE_PATH = str(path)
    driver.ACTIVE_CAPTURE_PERSONA_ID = "source"
    driver.ACTIVE_CAPTURE_SESSION_ID = "current-session"

    stale = _event("source", "stale-secret")
    stale["action"]["capture_session"] = "old-session"
    current = _event("source", "current-secret")
    current["action"]["capture_session"] = "current-session"
    driver._handle_node_event(
        "recorded_action",
        {
            "action": {
                "action": "network_activity",
                "persona_id": "source",
                "capture_session": "old-session",
                "phase": "start",
            }
        },
    )
    driver._handle_node_event(
        "recorded_action",
        {
            "action": {
                "action": "network_activity",
                "persona_id": "source",
                "capture_session": "current-session",
                "phase": "start",
            }
        },
    )
    driver._handle_node_event("recorded_action", stale)
    driver._handle_node_event("recorded_action", current)

    assert driver.ACTIVE_CAPTURE_INFLIGHT == 1
    driver._handle_node_event(
        "recorded_action",
        {
            "action": {
                "action": "network_activity",
                "persona_id": "source",
                "capture_session": "current-session",
                "phase": "end",
            }
        },
    )
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert driver.ACTIVE_CAPTURE_INFLIGHT == 0
    assert [record["response_body"] for record in records] == ["current-secret"]
    assert "capture_session" not in records[0]


@pytest.mark.asyncio
async def test_quiescence_waits_until_current_session_has_no_inflight_requests(
    monkeypatch,
):
    sleep_calls = 0

    async def fake_sleep(_seconds):
        nonlocal sleep_calls
        sleep_calls += 1
        if sleep_calls == 2:
            driver.ACTIVE_CAPTURE_INFLIGHT = 0

    monkeypatch.setattr(driver.asyncio, "sleep", fake_sleep)
    monkeypatch.setattr(driver, "_CAPTURE_MIN_SETTLE_SECONDS", 0.0)
    monkeypatch.setattr(driver, "_CAPTURE_QUIET_SECONDS", 0.0)
    monkeypatch.setattr(driver, "_CAPTURE_MAX_SETTLE_SECONDS", 10.0)
    driver.ACTIVE_CAPTURE_LAST_EVENT_AT = driver.time.monotonic()
    driver.ACTIVE_CAPTURE_RECORDS = 1
    driver.ACTIVE_CAPTURE_INFLIGHT = 1

    await driver._wait_for_capture_quiescence()

    assert sleep_calls == 2


def test_capture_event_is_schema_limited_and_marks_truncation(monkeypatch, tmp_path):
    monkeypatch.setattr(driver, "_MAX_CAPTURE_REQUEST_CHARS", 8)
    monkeypatch.setattr(driver, "_MAX_CAPTURE_RESPONSE_CHARS", 10)
    monkeypatch.setattr(driver, "_MAX_CAPTURE_HEADERS", 1)
    path = tmp_path / "source.jsonl"
    path.write_text("")
    path.chmod(0o600)
    driver.ACTIVE_CAPTURE_PATH = str(path)
    driver.ACTIVE_CAPTURE_PERSONA_ID = "source"
    event = _event("source", "response-is-too-long")
    event["action"].update({
        "method": "post",
        "request_body": "request-is-too-long",
        "request_headers": {"x-first": "one", "x-second": "two"},
        "unexpected_secret_field": "must-not-persist",
    })

    driver._handle_node_event("recorded_action", event)

    record = json.loads(path.read_text())
    assert record["method"] == "POST"
    assert record["request_body"] == "request-"
    assert record["response_body"] == "response-i"
    assert record["request_truncated"] is True
    assert record["response_truncated"] is True
    assert list(record["request_headers"]) == ["x-first"]
    assert "unexpected_secret_field" not in record


def test_capture_file_limit_fails_closed_without_partial_record(monkeypatch, tmp_path):
    monkeypatch.setattr(driver, "_MAX_CAPTURE_BYTES", 32)
    path = tmp_path / "source.jsonl"
    path.write_text("")
    driver.ACTIVE_CAPTURE_PATH = str(path)
    driver.ACTIVE_CAPTURE_PERSONA_ID = "source"

    driver._handle_node_event("recorded_action", _event("source", "too-large"))

    assert path.read_text() == ""
    assert driver.ACTIVE_CAPTURE_RECORDS == 0
    assert driver.ACTIVE_CAPTURE_BYTES == 0
    assert driver.ACTIVE_CAPTURE_LIMIT_REACHED is True


def test_capture_file_mutation_fails_closed_before_append(tmp_path):
    path = tmp_path / "source.jsonl"
    path.write_text("tampered")
    path.chmod(0o600)
    driver.ACTIVE_CAPTURE_PATH = str(path)
    driver.ACTIVE_CAPTURE_PERSONA_ID = "source"

    driver._handle_node_event("recorded_action", _event("source", "secret"))

    assert path.read_text() == "tampered"
    assert driver.ACTIVE_CAPTURE_RECORDS == 0
    assert driver.ACTIVE_CAPTURE_WRITE_FAILED is True


@pytest.mark.asyncio
async def test_persona_capture_routes_commands_without_launching_generic_window(
    monkeypatch, tmp_path
):
    calls = []

    async def send_command(payload, timeout=30.0):
        calls.append((payload, timeout))
        return "ok"

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)
    capture_store = tmp_path / "captures"
    monkeypatch.setenv("SENTINELFORGE_CAPTURE_STORE", str(capture_store))
    result = await driver.start_capture(_Request({
        "url": "https://api.example.test/app",
        "persona_id": SOURCE_PERSONA_ID,
    }), _=True)

    path = Path(result["capture_file"])
    assert result == {
        "status": "ok",
        "persona_id": SOURCE_PERSONA_ID,
        "capture_file": str(path),
    }
    assert path.read_text() == ""
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert driver.ACTIVE_CAPTURE_PATH == str(path)
    assert driver.ACTIVE_CAPTURE_PERSONA_ID == SOURCE_PERSONA_ID
    assert driver.ACTIVE_CAPTURE_SESSION_ID
    commands = [payload["command"] for payload, _ in calls]
    assert commands == ["start_network_capture", "navigate"]
    assert all(payload["args"]["persona"] == SOURCE_PERSONA_ID for payload, _ in calls)
    assert calls[0][0]["args"]["capture_session"] == driver.ACTIVE_CAPTURE_SESSION_ID

    stopped = await driver.stop_capture(_=True)
    assert stopped == {
        "status": "ok",
        "records": 0,
        "bytes": 0,
        "limit_reached": False,
    }
    assert calls[-1][0]["command"] == "stop_network_capture"
    assert driver.ACTIVE_CAPTURE_PATH is None
    assert driver.ACTIVE_CAPTURE_PERSONA_ID is None
    assert driver.ACTIVE_CAPTURE_SESSION_ID is None


@pytest.mark.asyncio
async def test_failed_capture_start_resets_global_state(monkeypatch, tmp_path):
    from fastapi import HTTPException

    async def fail(_payload, timeout=30.0):
        raise RuntimeError("persona window missing")

    monkeypatch.setattr(driver.node_manager, "send_command", fail)
    capture_store = tmp_path / "captures"
    monkeypatch.setenv("SENTINELFORGE_CAPTURE_STORE", str(capture_store))
    with pytest.raises(HTTPException) as error:
        await driver.start_capture(_Request({
            "url": "https://api.example.test/app",
            "persona_id": SOURCE_PERSONA_ID,
        }), _=True)

    assert error.value.status_code == 503
    assert "persona window missing" in error.value.detail
    assert driver.ACTIVE_CAPTURE_PATH is None
    assert driver.ACTIVE_CAPTURE_PERSONA_ID is None
    assert not list(capture_store.glob("*.jsonl"))


@pytest.mark.asyncio
async def test_failed_navigation_stops_installed_capture_hook(monkeypatch, tmp_path):
    from fastapi import HTTPException

    commands = []

    async def send_command(payload, timeout=30.0):
        commands.append(payload["command"])
        if payload["command"] == "navigate":
            raise RuntimeError("navigation failed")
        return "ok"

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)
    capture_store = tmp_path / "captures"
    monkeypatch.setenv("SENTINELFORGE_CAPTURE_STORE", str(capture_store))

    with pytest.raises(HTTPException) as error:
        await driver.start_capture(_Request({
            "url": "https://api.example.test/app",
            "persona_id": SOURCE_PERSONA_ID,
        }), _=True)

    assert error.value.status_code == 503
    assert commands == ["start_network_capture", "navigate", "stop_network_capture"]
    assert driver.ACTIVE_CAPTURE_PATH is None
    assert driver.ACTIVE_CAPTURE_PERSONA_ID is None
    assert not list(capture_store.glob("*.jsonl"))


@pytest.mark.asyncio
async def test_capture_path_is_backend_allocated_and_client_path_is_ignored(
    monkeypatch, tmp_path
):
    async def send_command(_payload, timeout=30.0):
        return "ok"

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)
    capture_store = tmp_path / "captures"
    outside = tmp_path / "must-not-be-truncated.txt"
    outside.write_text("preserve me")
    monkeypatch.setenv("SENTINELFORGE_CAPTURE_STORE", str(capture_store))

    result = await driver.start_capture(_Request({
        "url": "https://api.example.test/app",
        "persona_id": SOURCE_PERSONA_ID,
        "capture_file": str(outside),
    }), _=True)

    assert outside.read_text() == "preserve me"
    assert Path(result["capture_file"]).parent == capture_store
    await driver.stop_capture(_=True)


@pytest.mark.asyncio
async def test_non_http_capture_url_is_rejected_before_driver_or_filesystem(
    monkeypatch, tmp_path
):
    from fastapi import HTTPException

    async def forbidden(*_args, **_kwargs):
        raise AssertionError("invalid URL must not reach the driver")

    monkeypatch.setattr(driver.node_manager, "send_command", forbidden)
    capture_store = tmp_path / "captures"
    monkeypatch.setenv("SENTINELFORGE_CAPTURE_STORE", str(capture_store))

    with pytest.raises(HTTPException) as error:
        await driver.start_capture(_Request({
            "url": "file:///etc/passwd",
            "persona_id": SOURCE_PERSONA_ID,
        }), _=True)

    assert error.value.status_code == 400
    assert not capture_store.exists()


@pytest.mark.parametrize(
    "url",
    (
        "https://example.test:invalid/path",
        "https://example.test:0/path",
        "https://example.test/path with space",
        "https://example.test/path\u00a0with-space",
        "https://example.test\\@other.example/path",
        "https://user:password@example.test/path",
    ),
)
def test_capture_url_rejects_ambiguous_or_credentialed_authorities(url):
    with pytest.raises(ValueError):
        driver.validate_capture_url(url)


@pytest.mark.asyncio
async def test_paired_capture_is_sequential_persona_isolated_and_exclusive(
    monkeypatch, tmp_path
):
    calls = []

    async def send_command(payload, timeout=30.0):
        calls.append((payload, timeout))
        command = payload["command"]
        if command == "navigate":
            persona_id = payload["args"]["persona"]
            driver._handle_node_event(
                "recorded_action",
                {
                    "event": "recorded_action",
                    "action": {
                        "action": "network_capture",
                        "persona_id": persona_id,
                        "capture_session": driver.ACTIVE_CAPTURE_SESSION_ID,
                        "type": "navigation",
                        "url": payload["args"]["url"],
                        "response_status": 200,
                        "response_body": f"private-{persona_id}",
                    },
                },
            )
        if command == "script_resource_urls":
            return ["https://api.example.test/assets/app.js"]
        if command == "interaction_controls":
            return [{
                "tag": "a",
                "role": "link",
                "input_type": "",
                "form_method": "none",
                "destination": "same_origin",
                "destination_ref": "interaction_destination:" + "a" * 64,
                "locator": [
                    {"tag": "html", "sibling_index": 1},
                    {"tag": "a", "sibling_index": 2},
                ],
                "locator_truncated": False,
                "visible": True,
                "disabled": False,
                "content_editable": False,
                "aria_expanded": False,
                "aria_haspopup": False,
                "sensitive_form": False,
                "download": False,
                "scripted_handler": False,
                "submitter": False,
                "text": "must-not-cross-the-bridge",
                "value": "must-not-cross-the-bridge",
            }]
        if command == "current_url":
            return "https://api.example.test/app"
        return "ok"

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)
    monkeypatch.setattr(driver, "_CAPTURE_MIN_SETTLE_SECONDS", 0.0)
    monkeypatch.setattr(driver, "_CAPTURE_QUIET_SECONDS", 0.0)
    monkeypatch.setattr(driver, "_CAPTURE_MAX_SETTLE_SECONDS", 0.2)
    capture_store = tmp_path / "captures"
    monkeypatch.setenv("SENTINELFORGE_CAPTURE_STORE", str(capture_store))

    source, peer, script_urls = await driver.capture_persona_pair(
        target_url="https://api.example.test/app",
        source_persona_id=SOURCE_PERSONA_ID,
        peer_persona_id=PEER_PERSONA_ID,
    )

    assert [payload["command"] for payload, _ in calls] == [
        "validate_persona_windows",
        "current_url",
        "current_url",
        "start_network_capture",
        "navigate",
        "stop_network_capture",
        "interaction_controls",
        "current_url",
        "start_network_capture",
        "navigate",
        "stop_network_capture",
        "interaction_controls",
        "current_url",
        "script_resource_urls",
    ]
    capture_sessions = [
        payload["args"]["capture_session"]
        for payload, _ in calls
        if payload["command"] == "start_network_capture"
    ]
    assert len(capture_sessions) == len(set(capture_sessions)) == 2
    assert source.persona_id == SOURCE_PERSONA_ID
    assert peer.persona_id == PEER_PERSONA_ID
    assert source.records[0]["persona_id"] == SOURCE_PERSONA_ID
    assert peer.records[0]["persona_id"] == PEER_PERSONA_ID
    assert PEER_PERSONA_ID not in source.records[0]["response_body"]
    assert SOURCE_PERSONA_ID not in peer.records[0]["response_body"]
    assert source.controls[0]["destination"] == "same_origin"
    assert peer.controls[0]["destination"] == "same_origin"
    assert source.controls[0]["destination_ref"] == (
        "interaction_destination:" + "a" * 64
    )
    assert source.page_url == peer.page_url == "https://api.example.test/app"
    assert "text" not in source.controls[0]
    assert "value" not in source.controls[0]
    assert stat.S_IMODE(Path(source.path).stat().st_mode) == 0o600
    assert stat.S_IMODE(Path(peer.path).stat().st_mode) == 0o600
    assert script_urls == ("https://api.example.test/assets/app.js",)
    assert driver.ACTIVE_CAPTURE_OWNER_ID is None


def test_paired_capture_preserves_only_a_shared_target_origin_page():
    target = "https://api.example.test"

    assert driver._paired_capture_url(
        target,
        "https://api.example.test/documents#alice",
        "https://api.example.test/documents#bob",
    ) == "https://api.example.test/documents"
    assert driver._paired_capture_url(
        target,
        "https://api.example.test/documents",
        "https://api.example.test/app",
    ) == target
    assert driver._paired_capture_url(
        target,
        "https://outside.example/documents",
        "https://outside.example/documents",
    ) == target


@pytest.mark.asyncio
async def test_retained_peer_capture_uses_distinct_same_route_urls(monkeypatch, tmp_path):
    source_url = "https://api.example.test/api/documents/doc-alice-0001"
    peer_url = "https://api.example.test/api/documents/doc-bob-0001"
    current = {SOURCE_PERSONA_ID: source_url, PEER_PERSONA_ID: peer_url}
    navigated = []

    async def send_command(payload, timeout=30.0):
        command = payload["command"]
        args = payload.get("args", {})
        if command == "current_url":
            return current[args["persona"]]
        if command == "navigate":
            persona_id = args["persona"]
            current[persona_id] = args["url"]
            navigated.append((persona_id, args["url"], args.get("lab_correlation_id")))
            driver._handle_node_event(
                "recorded_action",
                {"event": "recorded_action", "action": {
                    "action": "network_capture", "persona_id": persona_id,
                    "capture_session": driver.ACTIVE_CAPTURE_SESSION_ID,
                    "type": "navigation", "url": args["url"],
                    "response_status": 200,
                    "response_body": '{"owner":{"id":"owned"}}',
                }},
            )
        if command in {"interaction_controls", "script_resource_urls"}:
            return []
        return "ok"

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)
    monkeypatch.setattr(driver, "_CAPTURE_MIN_SETTLE_SECONDS", 0.0)
    monkeypatch.setattr(driver, "_CAPTURE_QUIET_SECONDS", 0.0)
    monkeypatch.setattr(driver, "_CAPTURE_MAX_SETTLE_SECONDS", 0.2)
    monkeypatch.setenv("SENTINELFORGE_CAPTURE_STORE", str(tmp_path / "captures"))
    source, peer, _ = await driver.capture_persona_pair(
        target_url=source_url,
        source_persona_id=SOURCE_PERSONA_ID,
        peer_persona_id=PEER_PERSONA_ID,
        prefer_target_url=True,
        retained_peer_url=peer_url,
        lab_correlation_id="lab:" + "a" * 32,
    )
    assert navigated == [
        (SOURCE_PERSONA_ID, source_url, "lab:" + "a" * 32),
        (PEER_PERSONA_ID, peer_url, "lab:" + "a" * 32),
    ]
    assert source.page_url == source_url
    assert peer.page_url == peer_url
    assert driver.ACTIVE_CAPTURE_OWNER_ID is None


@pytest.mark.asyncio
async def test_retained_peer_url_change_after_source_capture_blocks_peer_navigation(
    monkeypatch, tmp_path
):
    source_url = "https://api.example.test/api/documents/doc-alice-0001"
    peer_url = "https://api.example.test/api/documents/doc-bob-0001"
    changed_peer_url = "https://api.example.test/api/documents/doc-bob-0002"
    current = {SOURCE_PERSONA_ID: source_url, PEER_PERSONA_ID: peer_url}
    navigated = []

    async def send_command(payload, timeout=30.0):
        command = payload["command"]
        args = payload.get("args", {})
        if command == "current_url":
            return current[args["persona"]]
        if command == "navigate":
            persona_id = args["persona"]
            navigated.append(persona_id)
            current[persona_id] = args["url"]
            driver._handle_node_event(
                "recorded_action",
                {"event": "recorded_action", "action": {
                    "action": "network_capture", "persona_id": persona_id,
                    "capture_session": driver.ACTIVE_CAPTURE_SESSION_ID,
                    "type": "navigation", "url": args["url"],
                    "response_status": 200,
                    "response_body": '{"owner":{"id":"owned"}}',
                }},
            )
        if command == "stop_network_capture" and args["persona"] == SOURCE_PERSONA_ID:
            current[PEER_PERSONA_ID] = changed_peer_url
        if command in {"interaction_controls", "script_resource_urls"}:
            return []
        return "ok"

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)
    monkeypatch.setattr(driver, "_CAPTURE_MIN_SETTLE_SECONDS", 0.0)
    monkeypatch.setattr(driver, "_CAPTURE_QUIET_SECONDS", 0.0)
    monkeypatch.setattr(driver, "_CAPTURE_MAX_SETTLE_SECONDS", 0.2)
    monkeypatch.setenv("SENTINELFORGE_CAPTURE_STORE", str(tmp_path / "captures"))

    with pytest.raises(driver.PersonaWindowUnavailable, match="retained peer URL changed"):
        await driver.capture_persona_pair(
            target_url=source_url,
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=PEER_PERSONA_ID,
            prefer_target_url=True,
            retained_peer_url=peer_url,
            lab_correlation_id="lab:" + "a" * 32,
        )

    assert navigated == [SOURCE_PERSONA_ID]
    assert driver.ACTIVE_CAPTURE_OWNER_ID is None
    assert driver.ACTIVE_CAPTURE_PATH is None


@pytest.mark.asyncio
async def test_passive_interaction_snapshot_failure_degrades_to_empty(
    monkeypatch,
):
    async def unavailable(_payload, timeout=30.0):
        raise driver.DriverBridgeError("older driver has no snapshot command")

    monkeypatch.setattr(driver.node_manager, "send_command", unavailable)

    controls = await driver._persona_interaction_controls(SOURCE_PERSONA_ID)

    assert controls == ()


@pytest.mark.asyncio
async def test_paired_capture_missing_window_fails_before_navigation_or_file(
    monkeypatch, tmp_path
):
    calls = []

    async def send_command(payload, timeout=30.0):
        calls.append(payload["command"])
        raise driver.DriverCommandError("peer window missing")

    monkeypatch.setattr(driver.node_manager, "send_command", send_command)
    capture_store = tmp_path / "captures"
    monkeypatch.setenv("SENTINELFORGE_CAPTURE_STORE", str(capture_store))

    with pytest.raises(driver.PersonaWindowUnavailable, match="peer window missing"):
        await driver.capture_persona_pair(
            target_url="https://api.example.test/app",
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=PEER_PERSONA_ID,
        )

    assert calls == ["validate_persona_windows"]
    assert not capture_store.exists()
    assert driver.ACTIVE_CAPTURE_OWNER_ID is None


@pytest.mark.asyncio
async def test_manual_stop_cannot_release_capture_while_start_is_pending():
    from fastapi import HTTPException

    driver.ACTIVE_CAPTURE_OWNER_ID = "manual:pending"

    with pytest.raises(HTTPException) as error:
        await driver.stop_capture(_=True)

    assert error.value.status_code == 409
    assert error.value.detail == "capture is still starting"
    assert driver.ACTIVE_CAPTURE_OWNER_ID == "manual:pending"


def test_capture_store_uses_isolated_data_root(monkeypatch, tmp_path):
    from core.server.routers.driver import _capture_store

    monkeypatch.delenv("SENTINELFORGE_CAPTURE_STORE", raising=False)
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    assert _capture_store() == tmp_path / "captures"
