"""Resource-bound windows retain exact policy during the existing capture path."""
from __future__ import annotations

import copy

import pytest

from core.bounty import h1_active_admission
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_native_resources import native_resource_manifest_digest
from core.foundry.driver_native import GhostNativeDriver
from core.server.routers import driver
from tests.unit.test_h1_native_resources import ORIGIN, SOURCE, _dependency_manifest, _manifest, _snapshot


def _context_manifest(marker="h1_active_review_sha256:" + "a" * 64):
    manifest = _manifest(marker)
    manifest["schema_version"] = 3
    manifest["resources"][0]["permission_basis"] = "h1_scope"
    manifest["page_contexts"] = [
        {"source_url": SOURCE, "document_sha256": manifest["document_sha256"]},
        {"source_url": SOURCE + "?email=owned@example.test#name_and_password",
         "document_sha256": "c" * 64},
    ]
    return manifest


@pytest.mark.asyncio
@pytest.mark.parametrize("version", [1, 2, 3])
@pytest.mark.parametrize("failure", [None, "digest", "scope", "persona"])
async def test_capture_rechecks_manifest_before_native_commands(monkeypatch, tmp_path, failure, version):
    snapshot = _snapshot(monkeypatch)
    manifest = {1: _manifest, 2: _dependency_manifest, 3: _context_manifest}[version](snapshot.required_basis_marker)
    capture_url = manifest["page_contexts"][1]["source_url"] if version == 3 else SOURCE
    digest = native_resource_manifest_digest(manifest)
    if failure == "scope":
        manifest["h1_review_marker"] = "h1_active_review_sha256:" + "0" * 64
        digest = native_resource_manifest_digest(manifest)
    binding = driver.PersonaSessionBinding(
        "b" * 32 if failure == "persona" else "a" * 32,
        "session-1", capture_url, manifest,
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
    def refresh_snapshot(_client, *, handle, target_url):
        assert handle == manifest["h1_program_handle"]
        assert target_url == capture_url.partition("#")[0]
        return snapshot

    monkeypatch.setattr(h1_active_admission, "fetch_h1_active_snapshot", refresh_snapshot)
    monkeypatch.setattr(driver, "_allocate_capture_file", lambda _p: str(tmp_path / "capture.jsonl"))
    driver._claim_capture_owner("resource-test")
    try:
        if failure:
            with pytest.raises((ValueError, driver.PersonaWindowUnavailable)):
                await driver._begin_owned_capture(
                    owner_id="resource-test", target_url=capture_url, persona_id="a" * 32,
                    native_binding=binding,
                )
            assert calls == []
        else:
            await driver._begin_owned_capture(
                owner_id="resource-test", target_url=capture_url, persona_id="a" * 32,
                native_binding=binding,
            )
            assert [call["command"] for call in calls] == ["start_network_capture", "navigate"]
            assert calls[0]["args"]["expected_native_resource_manifest_digest"] == digest
            assert calls[0]["args"]["expected_session_id"] == "session-1"
            assert calls[1]["args"]["url"] == capture_url
    finally:
        driver.ACTIVE_CAPTURE_PATH = None
        driver.ACTIVE_CAPTURE_PERSONA_ID = None
        driver.ACTIVE_CAPTURE_SESSION_ID = None
        driver._release_capture_owner("resource-test")


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [None, "fragment", "query", "origin", "no_fragment_other"])
async def test_context_capture_uses_real_http_scope_and_exact_native_page(monkeypatch, tmp_path, change):
    snapshot = _snapshot(monkeypatch)
    manifest = _context_manifest(snapshot.required_basis_marker)
    page_url = manifest["page_contexts"][1]["source_url"]
    target_url = {
        None: page_url,
        "fragment": page_url.replace("#name_and_password", "#unreviewed"),
        "query": page_url.replace("owned@", "other@"),
        "origin": page_url.replace(ORIGIN, "https://elsewhere.example.test"),
        "no_fragment_other": ORIGIN + "/account",
    }[change]
    binding = driver.PersonaSessionBinding(
        "a" * 32, "session-1", target_url, manifest,
        native_resource_manifest_digest(manifest),
    )
    refreshes = []
    commands = []

    def program(_client, handle):
        refreshes.append(handle)
        return snapshot.program

    monkeypatch.setattr(HackerOneClient, "fetch_program_via_api", program)
    monkeypatch.setattr(HackerOneClient, "fetch_via_api", lambda _c, _h: snapshot._dto)
    monkeypatch.setattr(HackerOneClient, "fetch_scope_exclusions_via_api", lambda _c, _h: snapshot.exclusions)

    async def ready():
        pass

    async def send(payload, **_kwargs):
        commands.append(payload)
        return "ok"

    monkeypatch.setattr(driver, "_wait_for_node", ready)
    monkeypatch.setattr(driver.node_manager, "send_command", send)
    monkeypatch.setattr(driver, "_allocate_capture_file", lambda _p: str(tmp_path / "capture.jsonl"))
    driver._claim_capture_owner("context-test")
    try:
        if change in {"fragment", "query", "origin"}:
            with pytest.raises(h1_active_admission.H1ActiveAdmissionError):
                await driver._begin_owned_capture(
                    owner_id="context-test", target_url=target_url,
                    persona_id="a" * 32, native_binding=binding,
                )
            assert refreshes == [manifest["h1_program_handle"]]
            assert commands == []
        else:
            await driver._begin_owned_capture(
                owner_id="context-test", target_url=target_url,
                persona_id="a" * 32, native_binding=binding,
            )
            assert refreshes == [manifest["h1_program_handle"]]
            assert commands[0]["args"]["target_url"] == target_url
            assert commands[1]["args"]["url"] == target_url
    finally:
        driver.ACTIVE_CAPTURE_PATH = None
        driver.ACTIVE_CAPTURE_PERSONA_ID = None
        driver.ACTIVE_CAPTURE_SESSION_ID = None
        driver._release_capture_owner("context-test")


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [None, "digest", "partial", "manifest"])
@pytest.mark.parametrize("page_contexts", [False, True])
async def test_persona_binding_validates_native_resource_attestation(monkeypatch, failure, page_contexts):
    manifest = (_context_manifest if page_contexts else _manifest)()
    current_url = manifest["page_contexts"][1]["source_url"] if page_contexts else SOURCE
    result = {
        "persona_id": "a" * 32, "session_id": "session-1", "current_url": current_url,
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
        if page_contexts:
            assert binding.native_resource_manifest["page_contexts"] == manifest["page_contexts"]
            result["native_resource_manifest"]["page_contexts"].clear()
            assert binding.native_resource_manifest["page_contexts"]
        result["native_resource_manifest"]["resources"].clear()
        assert binding.native_resource_manifest["resources"]
        assert binding.native_resource_manifest_digest not in repr(binding)


@pytest.mark.asyncio
@pytest.mark.parametrize("page_contexts", [False, True])
async def test_driver_forwards_only_valid_lockdown_resource_binding(monkeypatch, page_contexts):
    manifest = (_context_manifest if page_contexts else _manifest)()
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
    if page_contexts:
        manifest["page_contexts"].clear()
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
