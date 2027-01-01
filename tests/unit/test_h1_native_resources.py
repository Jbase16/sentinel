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
    MAX_NATIVE_RESOURCES, authorize_native_resource_manifest, exact_native_resource_url,
    exact_native_page_url, native_page_scope_url,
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


def _dependency_manifest(marker="h1_active_review_sha256:" + "a" * 64):
    manifest = _manifest(marker)
    manifest["schema_version"] = 2
    manifest["resources"][0]["permission_basis"] = "h1_scope"
    manifest["resources"].append({
        "url": "https://cdn.vendor.com/runtime.js", "resource_type": "script",
        "top_page_url": SOURCE, "permission_basis": "observed_page_dependency",
    })
    return manifest


def _context_manifest(marker="h1_active_review_sha256:" + "a" * 64):
    manifest = _manifest(marker)
    manifest["schema_version"] = 3
    manifest["resources"][0]["permission_basis"] = "h1_scope"
    manifest["page_contexts"] = [
        {"source_url": SOURCE, "document_sha256": manifest["document_sha256"]},
        {"source_url": SOURCE + "?email=owned+test@example.test#name_and_password", "document_sha256": "c" * 64},
    ]
    return manifest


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
         for i in range(MAX_NATIVE_RESOURCES + 1)],
    ):
        with pytest.raises(ValueError):
            validate_native_resource_manifest(_manifest() | {"resources": resources})


def test_large_exact_module_manifest_keeps_count_and_serialized_byte_bounds():
    resources = [
        {"url": f"https://static.example.test/chunk-{i}.js", "resource_type": "script", "top_page_url": SOURCE}
        for i in range(MAX_NATIVE_RESOURCES)
    ]
    manifest = _manifest() | {"resources": resources}
    assert len(validate_native_resource_manifest(manifest)["resources"]) == 2048
    for item in resources:
        item["url"] += "?version=" + "a" * 400
    with pytest.raises(ValueError, match="too_large"):
        validate_native_resource_manifest(manifest)


def test_large_manifest_exact_byte_boundary_and_signed_last_resource(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    manifest = _manifest(snapshot.required_basis_marker)
    manifest["resources"] = [
        {"url": f"https://static.example.test/chunk-{i}.js", "resource_type": "script", "top_page_url": SOURCE}
        for i in range(MAX_NATIVE_RESOURCES)
    ]
    def encoded():
        return json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    remaining = 1024 * 1024 - len(encoded())
    for item in manifest["resources"]:
        padding = min(remaining, 1024)
        item["url"] += "a" * padding
        remaining -= padding
    assert remaining == 0 and len(encoded()) == 1024 * 1024
    digest = native_resource_manifest_digest(manifest)
    envelope = _envelope(snapshot, token=digest)
    assert authorize_native_resource_manifest(manifest, snapshot, envelope) == manifest
    assert not snapshot.admit(envelope).allows(manifest["resources"][-1]["url"])

    changed = copy.deepcopy(manifest)
    changed["resources"][-1]["url"] = changed["resources"][-1]["url"].replace(".js", ".ts")
    with pytest.raises(ValueError, match="not_authorized"):
        authorize_native_resource_manifest(changed, snapshot, envelope)
    manifest["resources"][0]["url"] += "a"
    assert len(encoded()) == 1024 * 1024 + 1
    with pytest.raises(ValueError, match="too_large"):
        validate_native_resource_manifest(manifest)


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


def test_page_dependency_requires_exact_signed_basis_and_never_grants_target_scope(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    manifest = _dependency_manifest(snapshot.required_basis_marker)
    token = native_resource_manifest_digest(manifest)
    envelope = _envelope(snapshot, token=token)
    resource = manifest["resources"][1]
    assert not snapshot.allows_native_resource(resource["url"])
    assert authorize_native_resource_manifest(manifest, snapshot, envelope) == manifest
    assert not snapshot.admit(envelope).allows(resource["url"])
    assert envelope.authorized_origins == [ORIGIN]
    assert snapshot.admit(envelope).allows(SOURCE)
    with pytest.raises(ValueError, match="not_authorized"):
        authorize_native_resource_manifest(manifest, snapshot, _envelope(snapshot))
    changed = copy.deepcopy(manifest)
    changed["resources"][1]["url"] += "?v=2"
    with pytest.raises(ValueError, match="not_authorized"):
        authorize_native_resource_manifest(changed, snapshot, envelope)
    changed = copy.deepcopy(manifest)
    changed["resources"][0]["permission_basis"] = "observed_page_dependency"
    changed["resources"][0]["url"] = "https://cdn.other.com/styles.css"
    with pytest.raises(ValueError, match="not_authorized"):
        authorize_native_resource_manifest(changed, snapshot, envelope)


def test_page_dependency_does_not_relax_scope_for_source_or_other_resources(monkeypatch):
    snapshot = _snapshot(monkeypatch, eligible=False)
    manifest = _dependency_manifest(snapshot.required_basis_marker)
    with pytest.raises(ValueError, match="outside_scope"):
        review_native_resource_manifest(manifest, snapshot)
    snapshot = _snapshot(monkeypatch)
    scope_allows = snapshot.allows_native_resource
    monkeypatch.setattr(type(snapshot), "allows_native_resource", lambda _self, url:
        url != SOURCE and scope_allows(url))
    manifest = _dependency_manifest(snapshot.required_basis_marker)
    with pytest.raises(ValueError, match="outside_scope"):
        review_native_resource_manifest(manifest, snapshot)


@pytest.mark.parametrize("url", [
    "https://localhost/runtime.js", "https://local/runtime.js",
    "https://127.0.0.1/runtime.js", "https://192.168.1.5/runtime.js",
    "https://8.8.8.8/runtime.js", "https://[::1]/runtime.js",
    "https://cdn.vendor.test/runtime.js", "https://cdn.vendor.local/runtime.js",
    "https://cdn.vendor.internal/runtime.js", "https://cdn.vendor.onion/runtime.js",
    "https://cdn.vendor.invalid/runtime.js", "https://cdn.vendor.example/runtime.js",
    "https://cdn.vendor.com:8443/runtime.js", "https://cdn.123/runtime.js",
])
def test_page_dependency_requires_public_dns_name(url):
    manifest = _dependency_manifest()
    manifest["resources"][1]["url"] = url
    with pytest.raises(ValueError, match="dependency_not_public"):
        validate_native_resource_manifest(manifest)


@pytest.mark.parametrize("change", [
    {"permission_basis": "page_declared"}, {"permission_basis": True},
    {"permission_basis": None}, {"permission_basis": []}, {"extra": "value"},
])
def test_page_dependency_basis_and_shape_are_strict(change):
    manifest = _dependency_manifest()
    manifest["resources"][1].update(change)
    with pytest.raises(ValueError, match="manifest_invalid"):
        validate_native_resource_manifest(manifest)


def test_v2_requires_an_explicit_dependency_and_v1_rejects_permission_fields():
    manifest = _dependency_manifest()
    manifest["resources"][1]["permission_basis"] = "h1_scope"
    with pytest.raises(ValueError, match="manifest_invalid"):
        validate_native_resource_manifest(manifest)
    manifest = _manifest()
    manifest["resources"][0]["permission_basis"] = "observed_page_dependency"
    with pytest.raises(ValueError, match="manifest_invalid"):
        validate_native_resource_manifest(manifest)


def test_page_dependency_rejects_scope_marker_drift(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    manifest = _dependency_manifest(snapshot.required_basis_marker)
    manifest["h1_review_marker"] = "h1_active_review_sha256:" + "0" * 64
    with pytest.raises(ValueError, match="binding_invalid"):
        review_native_resource_manifest(manifest, snapshot)


def test_v3_exact_page_contexts_are_signed_without_expanding_resource_urls(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    manifest = _context_manifest(snapshot.required_basis_marker)
    envelope = _envelope(snapshot, token=native_resource_manifest_digest(manifest))
    assert authorize_native_resource_manifest(manifest, snapshot, envelope) == manifest
    for field, value in (
        ("source_url", SOURCE + "?email=other@example.test#name_and_password"),
        ("document_sha256", "d" * 64),
    ):
        changed = copy.deepcopy(manifest)
        changed["page_contexts"][1][field] = value
        with pytest.raises(ValueError, match="not_authorized"):
            authorize_native_resource_manifest(changed, snapshot, envelope)
    changed = copy.deepcopy(manifest)
    changed["resources"][0]["url"] += "#name_and_password"
    with pytest.raises(ValueError, match="resource_url_invalid"):
        validate_native_resource_manifest(changed)
    assert exact_native_page_url(manifest["page_contexts"][1]["source_url"]).endswith("#name_and_password")
    assert native_page_scope_url(manifest["page_contexts"][1]["source_url"]) == SOURCE + "?email=owned+test@example.test"


@pytest.mark.parametrize("mutation", ["missing_primary", "wrong_primary_hash", "duplicate", "different_origin", "too_many", "missing_basis", "extra_key"])
def test_v3_context_shape_and_primary_binding_are_strict(mutation):
    manifest = _context_manifest()
    if mutation == "missing_primary":
        manifest["page_contexts"].reverse()
    elif mutation == "wrong_primary_hash":
        manifest["page_contexts"][0]["document_sha256"] = "e" * 64
    elif mutation == "duplicate":
        manifest["page_contexts"][1]["source_url"] = SOURCE
    elif mutation == "different_origin":
        manifest["page_contexts"][1]["source_url"] = "https://static.example.test/signup#next"
    elif mutation == "too_many":
        manifest["page_contexts"] += [{"source_url": SOURCE + f"#step{i}", "document_sha256": "f" * 64} for i in range(7)]
    elif mutation == "missing_basis":
        del manifest["resources"][0]["permission_basis"]
    else:
        manifest["page_contexts"][1]["allow_all_queries"] = True
    with pytest.raises(ValueError):
        validate_native_resource_manifest(manifest)


@pytest.mark.parametrize("page", [SOURCE + "#", SOURCE + "#next#other", SOURCE + "#next space", SOURCE + "#next%20step"])
def test_exact_page_context_rejects_ambiguous_or_unmodeled_forms(page):
    with pytest.raises(ValueError, match="page_url_invalid"):
        exact_native_page_url(page)


def test_v3_contexts_keep_current_http_path_and_query_scope(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    manifest = _context_manifest(snapshot.required_basis_marker)
    denied = native_page_scope_url(manifest["page_contexts"][1]["source_url"])
    allows = snapshot.allows_native_resource
    seen = []

    def current_scope(_self, url):
        seen.append(url)
        return url != denied and allows(url)

    monkeypatch.setattr(type(snapshot), "allows_native_resource", current_scope)
    with pytest.raises(ValueError, match="outside_scope"):
        review_native_resource_manifest(manifest, snapshot)
    assert denied in seen
    assert all("#" not in url for url in seen)


def test_page_query_encoded_plus_remains_exact_and_distinct_from_literal_plus(monkeypatch):
    page = SOURCE + "?email=owned%2Btest@example.test#name_and_password"
    assert exact_native_page_url(page) == page
    assert native_page_scope_url(page) == SOURCE + "?email=owned%2Btest@example.test"
    snapshot = _snapshot(monkeypatch)
    manifest = _context_manifest(snapshot.required_basis_marker)
    literal_digest = native_resource_manifest_digest(manifest)
    manifest["page_contexts"][1]["source_url"] = page
    assert native_resource_manifest_digest(manifest) != literal_digest
    envelope = _envelope(snapshot, token=native_resource_manifest_digest(manifest))
    assert authorize_native_resource_manifest(manifest, snapshot, envelope) == manifest
    with pytest.raises(ValueError, match="resource_url_invalid"):
        exact_native_resource_url(page.partition("#")[0])
    for version in (1, 2):
        old = _manifest() if version == 1 else _dependency_manifest()
        old["source_url"] = page.partition("#")[0]
        with pytest.raises(ValueError, match="resource_url_invalid"):
            validate_native_resource_manifest(old)


@pytest.mark.parametrize("query", [
    "email=owned%2Btest%40example.test", "name=Owned%20Test",
    "value=path%2Fpart%26key%3Dvalue%23fragment", "name=%C3%A9", "value=%FF",
    "value=%5Bitem%5D",
])
def test_page_query_canonical_escapes_remain_exact(query):
    page = SOURCE + "?" + query + "#next"
    assert exact_native_page_url(page) == page
    assert native_page_scope_url(page) == SOURCE + "?" + query
    with pytest.raises(ValueError, match="resource_url_invalid"):
        exact_native_resource_url(page.partition("#")[0])


@pytest.mark.parametrize("page", [
    SOURCE + "?email=owned%2btest@example.test#next",
    SOURCE + "?email=owned%252Btest@example.test#next",
    SOURCE + "?value=%25#next", SOURCE + "?value=%00#next",
    SOURCE + "?value=%0A#next", SOURCE + "?value=%7F#next",
    SOURCE + "?value=%#next", SOURCE + "?value=%2#next",
    SOURCE + "?value=%GG#next", SOURCE + "?value=%c3%A9#next",
    SOURCE + "?value=raw space#next", SOURCE + "?value=é#next",
    SOURCE + "?value=[", SOURCE + "?value=]",
    SOURCE + "?value=[#next", SOURCE + "?value=]#next",
    SOURCE + "?#next",
    SOURCE + "%2B?email=owned@example.test#next", SOURCE + "?email=owned@example.test#name%2Bpassword",
    "https://app%2B.example.test/signup#next",
])
def test_page_query_escapes_reject_ambiguous_forms_and_other_url_components(page):
    with pytest.raises(ValueError, match="page_url_invalid"):
        exact_native_page_url(page)
