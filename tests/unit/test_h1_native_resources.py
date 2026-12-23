"""Signed static resources never expand the native navigation target."""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.bounty.h1_client import (
    H1ProgramSnapshot, H1ScopeDTO, H1ScopeElement,
    H1ScopeExclusionsSnapshot, HackerOneClient,
)
from core.bounty.h1_native_resources import (
    authorize_native_resource_manifest, exact_native_resource_url,
    native_resource_manifest_digest, review_native_resource_manifest,
    validate_native_resource_manifest,
)
from core.foundry.authorization import AuthorizationEnvelope


ORIGIN = "https://app.example.test"
SOURCE = ORIGIN + "/signup"
RESOURCE = "https://static.example.test/application.js?v=1"


def _manifest(marker="h1_active_review_sha256:" + "a" * 64):
    return {
        "schema_version": 1, "h1_program_handle": "resource_pilot",
        "target_origin": ORIGIN, "h1_review_marker": marker,
        "source_url": SOURCE, "document_sha256": "b" * 64,
        "resources": [{"url": RESOURCE, "resource_type": "script", "top_page_url": SOURCE}],
    }


def _snapshot(monkeypatch, *, denied=(), eligible=True):
    client = HackerOneClient(api_token="synthetic-token", api_username="synthetic-user")
    monkeypatch.setattr(client, "fetch_program_via_api", lambda _: H1ProgramSnapshot(
        "resource_pilot", "Owned accounts only", "open", "a" * 64,
    ))
    monkeypatch.setattr(client, "fetch_scope_exclusions_via_api", lambda _: H1ScopeExclusionsSnapshot(
        "resource_pilot", (), "b" * 64,
    ))
    monkeypatch.setattr(client, "fetch_via_api", lambda _: H1ScopeDTO(
        "resource_pilot", [
            H1ScopeElement("app.example.test", "DOMAIN", True, "Owned accounts"),
            H1ScopeElement("static.example.test", "DOMAIN", eligible, "Static assets"),
        ], list(denied),
    ))
    return fetch_h1_active_snapshot(client, handle="resource_pilot", target_url=SOURCE)


def _envelope(snapshot, *, token=""):
    envelope = AuthorizationEnvelope(
        envelope_id="d" * 32, researcher_identity="owned_researcher",
        target_handle="resource_pilot", authorized_origins=[ORIGIN],
        authorization_basis=f"{snapshot.required_basis_marker} {token}",
        disclosure_attestation=True, allowed_workflows=["signup"],
    )
    envelope.sign()
    return envelope


def test_manifest_digest_matches_exact_canonical_json_and_isolated_copy():
    manifest = _manifest()
    expected = "h1_native_resource_sha256:" + hashlib.sha256(json.dumps(
        manifest, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode()).hexdigest()
    assert native_resource_manifest_digest(manifest) == expected
    validated = validate_native_resource_manifest(
        manifest, target_origin=ORIGIN, review_marker=manifest["h1_review_marker"],
    )
    manifest["resources"][0]["url"] = "https://elsewhere.test/a.js"
    assert validated["resources"][0]["url"] == RESOURCE
    assert native_resource_manifest_digest(manifest) != expected


@pytest.mark.parametrize("url", [
    "http://static.example.test/a.js", "HTTPS://static.example.test/a.js",
    "https://STATIC.example.test/a.js", "https://static.example.test:443/a.js",
    "https://static.example.test/a.js#", "https://static.example.test/a.js?",
    "https://static.example.test/a%2fb.js", "https://static.example.test/a.js?v=%31",
    "https://static.example.test/a.js;v=1", "https://static.example.test/a\\b.js",
    "https://static.example.test//a.js", "https://static.example.test/../a.js",
    "https://user@static.example.test/a.js", "https://static.example.test",
    "https://static.example.test/a.js\n", "https://static.example.test/a\x7f.js",
    "https://static.example.test/café.js", "https://static.example.test./a.js",
])
def test_ambiguous_resource_urls_are_rejected(url):
    with pytest.raises(ValueError):
        exact_native_resource_url(url)


@pytest.mark.parametrize("change", [
    {"schema_version": True}, {"schema_version": 2}, {"unexpected": 1},
    {"h1_program_handle": "Wrong Case"}, {"resources": []},
    {"document_sha256": "B" * 64}, {"h1_review_marker": "a" * 64},
    {"target_origin": ORIGIN + "/"}, {"source_url": "https://elsewhere.test/signup"},
])
def test_manifest_structure_and_binding_are_strict(change):
    with pytest.raises(ValueError):
        validate_native_resource_manifest(_manifest() | change)


@pytest.mark.parametrize("change", [
    {"resource_type": "raw"}, {"resource_type": "child-document"},
    {"resource_type": "websocket"}, {"resource_type": "document"},
    {"top_page_url": ORIGIN + "/other"}, {"url": ORIGIN + "/same.js"},
    {"extra": True},
])
def test_resource_types_context_and_cross_origin_boundary(change):
    manifest = _manifest()
    manifest["resources"][0].update(change)
    with pytest.raises(ValueError):
        validate_native_resource_manifest(manifest)


def test_duplicate_and_oversized_resource_lists_are_rejected():
    for resources in (
        _manifest()["resources"] * 2,
        [{"url": f"https://static.example.test/{i}.js", "resource_type": "script", "top_page_url": SOURCE}
         for i in range(33)],
    ):
        with pytest.raises(ValueError):
            validate_native_resource_manifest(_manifest() | {"resources": resources})


def test_resource_review_preserves_navigation_and_requires_signed_digest(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    manifest = _manifest(snapshot.required_basis_marker)
    token = native_resource_manifest_digest(manifest)
    envelope = _envelope(snapshot, token=token)
    assert snapshot.allows_native_resource(RESOURCE)
    assert not snapshot.admit(envelope).allows(RESOURCE)
    assert snapshot.admit(envelope).allows(SOURCE)
    assert authorize_native_resource_manifest(manifest, snapshot, envelope) == manifest
    with pytest.raises(ValueError, match="not_authorized"):
        authorize_native_resource_manifest(manifest, snapshot, _envelope(snapshot))
    changed = copy.deepcopy(manifest)
    changed["resources"][0]["url"] = RESOURCE + "2"
    with pytest.raises(ValueError, match="not_authorized"):
        authorize_native_resource_manifest(changed, snapshot, envelope)


@pytest.mark.parametrize("denied,eligible", [
    ([H1ScopeElement("https://static.example.test/application.js", "URL", False, "Excluded")], True),
    ([], False),
])
def test_resource_scope_keeps_exclusions_and_bounty_eligibility(monkeypatch, denied, eligible):
    snapshot = _snapshot(monkeypatch, denied=denied, eligible=eligible)
    with pytest.raises(ValueError, match="outside_scope"):
        review_native_resource_manifest(_manifest(snapshot.required_basis_marker), snapshot)


def test_manifest_policy_program_and_origin_drift_are_rejected(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    manifest = _manifest(snapshot.required_basis_marker)
    for change in (
        {"h1_review_marker": "h1_active_review_sha256:" + "0" * 64},
        {"h1_program_handle": "other_program"},
        {"target_origin": "https://other.example.test"},
    ):
        with pytest.raises(ValueError, match="binding_invalid"):
            review_native_resource_manifest(manifest | change, snapshot)
