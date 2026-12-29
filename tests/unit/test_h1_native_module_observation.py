"""Module source reads require their own native-rooted, zero-account authority."""

from __future__ import annotations

import copy
import json
from dataclasses import replace

import httpx
import pytest
from fastapi import HTTPException
from fastapi.responses import JSONResponse

from core.bounty import h1_module_resources as modules
from core.bounty.h1_native_resources import native_resource_manifest_digest
from core.foundry import authorization
from core.foundry.authorization import create_envelope, save_envelope
from core.server.routers import h1_signup_entry as entry
from tests.unit.test_h1_native_resource_observation import _Driver, _install, _request, _snapshot
from tests.unit.test_h1_signup_entry import HANDLE, URL, USERNAME, _h1


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    entry._PACERS.clear()
    entry._OBSERVATIONS.clear()


async def _context(monkeypatch):
    request = await _request(monkeypatch)
    snapshot = _snapshot() | {"module_import_map_present": False}
    snapshot["resource_candidates"].append({
        "url": "https://static.example.test/login.css", "resource_type": "style-sheet",
        "top_page_url": request.target_url,
    })
    driver = _Driver(snapshot)
    _install(monkeypatch, driver)
    observed = await entry.observe_h1_native_resources_endpoint(request, _=True)
    review = await entry.review_h1_signup_resources_endpoint(entry.SignupResourceReviewRequest(
        h1_program_handle=HANDLE, source_observation_ref=observed["observation_ref"],
        resources=snapshot["resource_candidates"],
    ), _=True)
    envelope = create_envelope(
        researcher_identity=USERNAME, target_handle=HANDLE, authorized_origins=[URL.rstrip("/")],
        authorization_basis=" ".join([
            review["review_marker"], review["source_observation_ref"], review["native_resource_manifest_digest"],
        ]),
        allowed_workflows=[review["module_observation_workflow"]],
        max_accounts_per_service=0, disclosure_attestation=True,
    )
    module_request = entry.SignupModuleObserveRequest(
        h1_program_handle=HANDLE, source_observation_ref=review["source_observation_ref"],
        native_resource_manifest=review["native_resource_manifest"],
        native_resource_manifest_digest=review["native_resource_manifest_digest"],
        envelope_id=envelope.envelope_id,
    )
    return module_request, envelope, observed, request


def _graph():
    return {
        "resource_candidates": [
            {"url": url, "resource_type": "script", "top_page_url": URL + "login"}
            for url in (
                "https://static.example.test/login.js", "https://static.example.test/chunk.js",
                "https://cdn.vendor.com/shared.js", URL + "same-origin.js",
            )
        ],
        "module_sources": [{
            "url": "https://static.example.test/login.js", "sha256": "a" * 64, "bytes": 123,
            "dependencies": ["https://static.example.test/chunk.js", "https://cdn.vendor.com/shared.js"],
            "static_dependencies": ["https://static.example.test/chunk.js"],
            "deferred_dependencies": ["https://cdn.vendor.com/shared.js"],
            "unresolved_dynamic_imports": 0,
        }],
        "target_requests_sent": 2, "total_bytes": 123, "graph_sha256": "b" * 64,
        "unresolved_dynamic_imports": 0,
    }


def _install_graph(monkeypatch, calls, *, on_read=None):
    async def observe(**kwargs):
        calls.append(kwargs)
        if on_read is not None:
            on_read()
        return copy.deepcopy(_graph())
    monkeypatch.setattr(modules, "observe_native_module_graph", observe)


@pytest.mark.asyncio
async def test_signed_module_observation_retains_sources_and_merges_native_resources(monkeypatch):
    request, _, native, _ = await _context(monkeypatch)
    calls = []
    _install_graph(monkeypatch, calls)
    result = await entry.observe_h1_module_resources_endpoint(request, _=True)
    assert len(calls) == 1
    assert calls[0]["manifest"] == request.native_resource_manifest
    assert calls[0]["researcher_username"] == USERNAME
    assert callable(calls[0]["authorize_request"])
    assert result["review_ref"] == native["review_ref"]
    assert result["eligible_signup_urls"] == []
    assert result["account_creation_authority"] is False
    assert result["target_requests_sent"] == 2
    assert result["navigation_count"] == 0
    assert result["module_provenance"]["module_sources"] == _graph()["module_sources"]
    assert [item["scope_eligible"] for item in result["resource_candidates"]] == [True, True, True, False]
    assert URL + "same-origin.js" not in {item["url"] for item in result["resource_candidates"]}
    record = entry._OBSERVATIONS[result["observation_ref"]]
    assert record.source_kind == "native_module_graph"
    assert record.module_import_map_present is False
    assert json.loads(record.source_provenance_json)["native_resource_manifest_digest"] == request.native_resource_manifest_digest
    resources = [
        {key: value for key, value in item.items() if key not in {"scope_eligible", "deferred"}}
        | {"permission_basis": "h1_scope" if item["scope_eligible"] else "observed_page_dependency"}
        for item in result["resource_candidates"]
    ]
    reviewed = await entry.review_h1_signup_resources_endpoint(entry.SignupResourceReviewRequest(
        h1_program_handle=HANDLE, source_observation_ref=result["observation_ref"], resources=resources,
    ), _=True)
    assert reviewed["native_resource_manifest"]["schema_version"] == 2
    assert reviewed["module_observation_workflow"] != entry._module_observation_workflow(
        request.source_observation_ref, request.native_resource_manifest_digest,
    )


@pytest.mark.asyncio
async def test_graph_marks_only_unfetched_deferred_imports_optional(monkeypatch):
    request, envelope, _, _ = await _context(monkeypatch)
    graph = _graph()
    page = URL + "login"
    optional = "https://static.example.test/lazy.js"
    fetched = "https://static.example.test/fetched.js"
    static = "https://cdn.vendor.com/required.js"
    original = "https://static.example.test/login.css"
    graph["resource_candidates"].extend(
        {"url": url, "resource_type": "script", "top_page_url": page}
        for url in (optional, fetched, static)
    )
    graph["module_sources"][0]["deferred_dependencies"].extend([optional, fetched, static, original])
    graph["module_sources"][0]["static_dependencies"].append(static)
    graph["module_sources"].append({
        "url": fetched, "sha256": "c" * 64, "bytes": 8, "dependencies": [],
        "static_dependencies": [], "deferred_dependencies": [], "unresolved_dynamic_imports": 0,
    })

    async def observe(**_kwargs):
        return copy.deepcopy(graph)

    monkeypatch.setattr(modules, "observe_native_module_graph", observe)
    result = await entry.observe_h1_module_resources_endpoint(request, _=True)
    candidates = {item["url"]: item for item in result["resource_candidates"]}
    assert candidates[optional]["deferred"] is True
    assert candidates["https://cdn.vendor.com/shared.js"]["deferred"] is True
    assert candidates[fetched]["deferred"] is False
    assert candidates[static]["deferred"] is False
    assert candidates[original]["deferred"] is False
    assert candidates[optional]["scope_eligible"] is True
    assert candidates[static]["scope_eligible"] is False
    assert candidates["https://cdn.vendor.com/shared.js"]["scope_eligible"] is False
    record = entry._OBSERVATIONS[result["observation_ref"]]
    assert (optional, "script", page) in record.resource_candidates
    assert (optional, "script", page) in record.deferred_resource_candidates

    # Deliberately selected optional imports use the same exact resource tuple.
    reviewed = await entry.review_h1_signup_resources_endpoint(entry.SignupResourceReviewRequest(
        h1_program_handle=HANDLE, source_observation_ref=result["observation_ref"],
        resources=[{key: value for key, value in candidates[optional].items()
                    if key not in {"deferred", "scope_eligible"}}],
    ), _=True)
    assert set(reviewed["native_resource_manifest"]["resources"][0]) == {"url", "resource_type", "top_page_url"}

    # An iterative graph does not silently promote a previously deferred import.
    request.source_observation_ref = result["observation_ref"]
    envelope.authorization_basis = " ".join([
        request.native_resource_manifest["h1_review_marker"], request.source_observation_ref,
        request.native_resource_manifest_digest,
    ])
    envelope.allowed_workflows = [entry._module_observation_workflow(
        request.source_observation_ref, request.native_resource_manifest_digest,
    )]
    save_envelope(envelope)
    again = await entry.observe_h1_module_resources_endpoint(request, _=True)
    assert next(item for item in again["resource_candidates"] if item["url"] == optional)["deferred"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", [
    "old_native_workflow", "account_budget", "identity_binding", "missing_digest",
    "missing_source", "wrong_digest", "unobserved_resource", "document_changed",
    "researcher_changed", "scope_changed", "expired", "http_source", "import_map", "unknown_import_map",
])
async def test_module_observation_refuses_changed_authority_before_transport(monkeypatch, failure):
    request, envelope, _, native_request = await _context(monkeypatch)
    record = entry._OBSERVATIONS[request.source_observation_ref]
    if failure == "old_native_workflow":
        envelope.allowed_workflows = [entry._workflow(native_request.review_ref)]
    elif failure == "account_budget":
        envelope.max_accounts_per_service = 1
    elif failure == "identity_binding":
        envelope.signup_persona_ids_by_origin = {URL.rstrip("/"): ["a" * 32]}
    elif failure == "missing_digest":
        envelope.authorization_basis = envelope.authorization_basis.replace(request.native_resource_manifest_digest, "")
    elif failure == "missing_source":
        envelope.authorization_basis = envelope.authorization_basis.replace(request.source_observation_ref, "")
    elif failure == "wrong_digest":
        request.native_resource_manifest_digest = "h1_native_resource_sha256:" + "0" * 64
    elif failure in {"unobserved_resource", "document_changed"}:
        if failure == "unobserved_resource":
            request.native_resource_manifest["resources"][0]["url"] = "https://static.example.test/unobserved.js"
        else:
            request.native_resource_manifest["document_sha256"] = "f" * 64
        digest = native_resource_manifest_digest(request.native_resource_manifest)
        envelope.authorization_basis = envelope.authorization_basis.replace(request.native_resource_manifest_digest, digest)
        request.native_resource_manifest_digest = digest
        envelope.allowed_workflows = [entry._module_observation_workflow(request.source_observation_ref, digest)]
    elif failure == "researcher_changed":
        monkeypatch.setattr(entry.HackerOneClient, "credential_username", lambda _: "other")
    elif failure == "scope_changed":
        _h1(monkeypatch, policy="Changed", scope_domain="*.example.test", scope_asset_type="Wildcard")
    elif failure == "expired":
        monkeypatch.setattr(entry.time, "monotonic", lambda: record.observed_at + entry._OBSERVATION_TTL)
    elif failure == "http_source":
        entry._OBSERVATIONS[request.source_observation_ref] = replace(record, source_kind="http_entry")
    elif failure in {"import_map", "unknown_import_map"}:
        entry._OBSERVATIONS[request.source_observation_ref] = replace(
            record, module_import_map_present=True if failure == "import_map" else None,
        )
    save_envelope(envelope)
    monkeypatch.setattr(entry, "create_async_client", lambda **_: pytest.fail("refused authority reached transport"))
    with pytest.raises(HTTPException) as error:
        await entry.observe_h1_module_resources_endpoint(request, _=True)
    assert error.value.status_code == 409


@pytest.mark.asyncio
async def test_module_observation_rechecks_policy_after_reads(monkeypatch):
    request, _, _, _ = await _context(monkeypatch)
    before = set(entry._OBSERVATIONS)
    _install_graph(monkeypatch, [], on_read=lambda: _h1(
        monkeypatch, policy="Changed", scope_domain="*.example.test", scope_asset_type="Wildcard",
    ))
    with pytest.raises(HTTPException, match="observation_changed"):
        await entry.observe_h1_module_resources_endpoint(request, _=True)
    assert set(entry._OBSERVATIONS) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("expiry_phase", ["during_graph", "after_graph", "after_scope"])
async def test_module_observation_does_not_retain_receipt_after_authorization_expiry(monkeypatch, expiry_phase):
    request, envelope, _, _ = await _context(monkeypatch)
    before = set(entry._OBSERVATIONS)

    def expire():
        monkeypatch.setattr(authorization.time, "time", lambda: envelope.expires_at + 1)

    async def observe(**kwargs):
        kwargs["authorize_request"]()
        if expiry_phase in {"during_graph", "after_graph"}:
            expire()
        if expiry_phase == "during_graph":
            kwargs["authorize_request"]()
        return copy.deepcopy(_graph())

    original_fetch = entry.fetch_h1_active_snapshot
    scope_reads = 0

    def fetch(*args, **kwargs):
        nonlocal scope_reads
        scope_reads += 1
        snapshot = original_fetch(*args, **kwargs)
        if expiry_phase == "after_scope" and scope_reads == 2:
            expire()
        return snapshot

    monkeypatch.setattr(modules, "observe_native_module_graph", observe)
    monkeypatch.setattr(entry, "fetch_h1_active_snapshot", fetch)
    with pytest.raises(HTTPException, match="authorization_expired_or_changed") as error:
        await entry.observe_h1_module_resources_endpoint(request, _=True)
    assert error.value.status_code == 409
    assert set(entry._OBSERVATIONS) == before


@pytest.mark.asyncio
async def test_production_module_route_uses_scoped_source_parser_and_no_native_launch(monkeypatch):
    request, _, _, _ = await _context(monkeypatch)
    calls = []

    def transport(req):
        calls.append(req)
        assert "cookie" not in req.headers
        assert "authorization" not in req.headers
        body = b'import "./chunk.js"; import "https://cdn.vendor.com/unapproved.js";' if req.url.path.endswith("login.js") else b"export const value = 1;"
        return httpx.Response(200, content=body, headers={"Content-Type": "text/javascript"}, request=req)

    monkeypatch.setattr(entry, "create_async_client", lambda **_: httpx.AsyncClient(transport=httpx.MockTransport(transport)))
    monkeypatch.setattr(entry.GhostNativeDriver, "launch", lambda **_: pytest.fail("module source reads launched a native window"))
    result = await entry.observe_h1_module_resources_endpoint(request, _=True)
    assert [str(req.url) for req in calls] == [
        "https://static.example.test/login.js", "https://static.example.test/chunk.js",
    ]
    assert result["target_requests_sent"] == 2
    assert result["module_provenance"]["graph_sha256"]
    outside = next(item for item in result["resource_candidates"] if item["url"] == "https://cdn.vendor.com/unapproved.js")
    assert outside["scope_eligible"] is False


@pytest.mark.asyncio
async def test_module_parse_failure_returns_source_metadata_without_partial_receipt(monkeypatch):
    request, _, _, _ = await _context(monkeypatch)
    before = set(entry._OBSERVATIONS)
    calls = []
    invalid_source = b'const privateDiagnosticMarker = "must not leave source"; export const missing = ;'

    def transport(req):
        calls.append(req)
        body = b'import "./broken.js";' if req.url.path.endswith("login.js") else invalid_source
        return httpx.Response(200, content=body, headers={"Content-Type": "text/javascript"}, request=req)

    monkeypatch.setattr(entry, "create_async_client", lambda **_: httpx.AsyncClient(transport=httpx.MockTransport(transport)))
    result = await entry.observe_h1_module_resources_endpoint(request, _=True)
    assert isinstance(result, JSONResponse)
    assert result.status_code == 502
    payload = json.loads(result.body)
    assert payload["detail"] == "h1_module_source_syntax_unsupported"
    diagnostic = payload["module_diagnostic"]
    assert diagnostic["source_url"] == "https://static.example.test/broken.js"
    assert diagnostic["source_bytes"] == len(invalid_source)
    assert len(diagnostic["source_sha256"]) == 64
    assert diagnostic["target_requests_sent"] == 2
    assert 1 <= len(diagnostic["parse_error_ranges"]) <= 8
    assert b"privateDiagnosticMarker" not in result.body
    assert b"must not leave source" not in result.body
    assert len(calls) == 2
    assert set(entry._OBSERVATIONS) == before
