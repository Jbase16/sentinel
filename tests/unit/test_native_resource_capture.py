"""Resource-bound windows retain exact policy during the existing capture path."""
from __future__ import annotations

import copy

import pytest

from core.bounty import h1_active_admission
from core.bounty.h1_native_resources import native_resource_manifest_digest
from core.foundry.driver_native import GhostNativeDriver
from core.server.routers import driver
from tests.unit.test_h1_native_resources import ORIGIN, SOURCE, _manifest, _snapshot


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [None, "digest", "scope", "persona"])
async def test_capture_rechecks_manifest_before_native_commands(monkeypatch, tmp_path, failure):
    snapshot = _snapshot(monkeypatch)
    manifest = _manifest(snapshot.required_basis_marker)
    digest = native_resource_manifest_digest(manifest)
    if failure == "scope":
        manifest["h1_review_marker"] = "h1_active_review_sha256:" + "0" * 64
        digest = native_resource_manifest_digest(manifest)
    binding = driver.PersonaSessionBinding(
        "b" * 32 if failure == "persona" else "a" * 32,
        "session-1", SOURCE, manifest,
        digest + "0" if failure == "digest" else digest,
    )
    calls = []

    async def ready():
        pass

    async def send(payload, **_kwargs):
        calls.append(payload)
        return "ok"

    monkeypatch.setattr(driver, "_wait_for_node", ready)
    monkeypatch.setattr(driver.node_manager, "send_command", send)
    monkeypatch.setattr(h1_active_admission, "fetch_h1_active_snapshot", lambda *_a, **_k: snapshot)
    monkeypatch.setattr(driver, "_allocate_capture_file", lambda _p: str(tmp_path / "capture.jsonl"))
    driver._claim_capture_owner("resource-test")
    try:
        if failure:
            with pytest.raises((ValueError, driver.PersonaWindowUnavailable)):
                await driver._begin_owned_capture(
                    owner_id="resource-test", target_url=SOURCE, persona_id="a" * 32,
                    native_binding=binding,
                )
            assert calls == []
        else:
            await driver._begin_owned_capture(
                owner_id="resource-test", target_url=SOURCE, persona_id="a" * 32,
                native_binding=binding,
            )
            assert [call["command"] for call in calls] == ["start_network_capture", "navigate"]
            assert calls[0]["args"]["expected_native_resource_manifest_digest"] == digest
            assert calls[0]["args"]["expected_session_id"] == "session-1"
            assert calls[1]["args"]["url"] == SOURCE
    finally:
        driver.ACTIVE_CAPTURE_PATH = None
        driver.ACTIVE_CAPTURE_PERSONA_ID = None
        driver.ACTIVE_CAPTURE_SESSION_ID = None
        driver._release_capture_owner("resource-test")


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [None, "digest", "partial", "manifest"])
async def test_persona_binding_validates_native_resource_attestation(monkeypatch, failure):
    manifest = _manifest()
    result = {
        "persona_id": "a" * 32, "session_id": "session-1", "current_url": SOURCE,
        "native_resource_manifest": manifest,
        "native_resource_manifest_digest": native_resource_manifest_digest(manifest),
    }
    if failure == "digest":
        result["native_resource_manifest_digest"] += "0"
    elif failure == "partial":
        del result["native_resource_manifest"]
    elif failure == "manifest":
        result["native_resource_manifest"]["resources"][0]["resource_type"] = "raw"

    async def validate(_personas):
        pass

    async def send(*_args, **_kwargs):
        return result

    monkeypatch.setattr(driver, "validate_persona_windows", validate)
    monkeypatch.setattr(driver.node_manager, "send_command", send)
    if failure:
        with pytest.raises(driver.PersonaWindowUnavailable):
            await driver.persona_session_binding("a" * 32)
    else:
        binding = await driver.persona_session_binding("a" * 32)
        result["native_resource_manifest"]["resources"].clear()
        assert binding.native_resource_manifest["resources"]
        assert binding.native_resource_manifest_digest not in repr(binding)


@pytest.mark.asyncio
async def test_driver_forwards_only_valid_lockdown_resource_binding(monkeypatch):
    manifest = _manifest()
    digest = native_resource_manifest_digest(manifest)
    calls = []

    async def send(payload, **_kwargs):
        calls.append(payload)
        return "ok"

    monkeypatch.setattr(driver.node_manager, "send_command", send)
    native = GhostNativeDriver("session-1")
    for origins, lockdown, supplied_digest in [
        ([ORIGIN], False, digest), ([ORIGIN, "https://static.example.test"], True, digest),
        ([ORIGIN], True, digest + "0"),
    ]:
        with pytest.raises(ValueError):
            await native.restrict_to_origins(
                origins, lockdown_mode=lockdown, native_resource_manifest=manifest,
                native_resource_manifest_digest=supplied_digest,
            )
    assert calls == []
    original = copy.deepcopy(manifest)
    await native.restrict_to_origins(
        [ORIGIN], lockdown_mode=True, native_resource_manifest=manifest,
        native_resource_manifest_digest=digest,
    )
    manifest["resources"].clear()
    assert calls[0]["args"]["native_resource_manifest"] == original
    assert calls[0]["args"]["origins"] == [ORIGIN]


@pytest.mark.asyncio
async def test_manual_capture_carries_registered_manifest_to_shared_admission(monkeypatch):
    from starlette.requests import Request
    import json

    manifest = _manifest()
    binding = driver.PersonaSessionBinding(
        "a" * 32, "manual-session", SOURCE, manifest,
        native_resource_manifest_digest(manifest),
    )
    calls = []

    async def get_binding(persona_id):
        assert persona_id == binding.persona_id
        return binding

    async def begin(**kwargs):
        calls.append(kwargs)
        return "/private/tmp/manual-resource-capture.jsonl"

    async def receive():
        return {"type": "http.request", "body": json.dumps({
            "url": SOURCE, "persona_id": binding.persona_id,
        }).encode()}

    monkeypatch.setattr(driver, "persona_session_binding", get_binding)
    monkeypatch.setattr(driver, "_begin_owned_capture", begin)
    request = Request({"type": "http", "method": "POST", "path": "/start_capture"}, receive)
    try:
        response = await driver.start_capture(request, _=True)
        assert response["status"] == "ok"
        assert calls[0]["native_binding"] is binding
        assert calls[0]["persona_id"] == binding.persona_id
    finally:
        driver._release_capture_owner(driver.ACTIVE_CAPTURE_OWNER_ID)
