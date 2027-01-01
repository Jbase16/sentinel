"""Authenticated URL discovery is complete, exact, and never target authority."""

from __future__ import annotations

import httpx
import pytest

from core.bounty.h1_client import (
    H1ProgramCatalogEntry,
    H1ProgramSnapshot,
    H1ScopeDTO,
    H1ScopeElement,
    H1ScopeExclusionsSnapshot,
    HackerOneClient,
)
from core.bounty.h1_target_resolution import (
    H1TargetResolutionError,
    resolve_h1_program_handle,
)


def _client():
    return HackerOneClient(api_username="synthetic-user", api_token="synthetic-token")


def _program(handle="unrelated-brand", *, state="open", identifier="1"):
    return {"id": identifier, "type": "program", "attributes": {
        "handle": handle, "submission_state": state,
    }}


def _asset(identifier="app.example.test", kind="Domain", *, bounty=True):
    return H1ScopeElement(identifier, kind, bounty, None)


def _scope(handle="unrelated-brand", *, allowed=None, denied=()):
    return H1ScopeDTO(
        handle, list(allowed) if allowed is not None else [_asset()], list(denied),
    )


def _transport(monkeypatch, handler):
    seen = []

    def request(req):
        seen.append(req)
        assert req.url.host == "api.hackerone.com"
        assert req.headers["authorization"].startswith("Basic ")
        return handler(req)

    monkeypatch.setattr(
        "core.bounty.h1_client.create_sync_client",
        lambda **_kwargs: httpx.Client(transport=httpx.MockTransport(request)),
    )
    return seen


def _resolver_client(monkeypatch, *scopes, states=None):
    client = _client()
    catalog = tuple(H1ProgramCatalogEntry(
        scope.handle, (states or {}).get(scope.handle, "open"),
    ) for scope in scopes)
    by_handle = {scope.handle: scope for scope in scopes}
    calls = []
    monkeypatch.setattr(client, "fetch_program_catalog_via_api", lambda: catalog)

    def fetch(handle, *, minimum_request_interval):
        assert minimum_request_interval >= 1.2
        calls.append(handle)
        return by_handle[handle]

    monkeypatch.setattr(client, "fetch_via_api", fetch)
    return client, calls


def _fake_time(monkeypatch):
    now, sleeps = [0.0], []

    def sleep(duration):
        sleeps.append(duration)
        now[0] += duration

    monkeypatch.setattr("core.bounty.h1_client.time.monotonic", lambda: now[0])
    monkeypatch.setattr("core.bounty.h1_client.time.sleep", sleep)
    return sleeps


def test_catalog_collects_short_unlinked_pages_through_empty_terminal_page(monkeypatch):
    pages = [[_program()], [_program("second", identifier="2")], []]
    seen = _transport(monkeypatch, lambda req: httpx.Response(200, json={
        "data": pages[int(req.url.params["page[number]"]) - 1], "links": {},
    }))

    assert _client().fetch_program_catalog_via_api() == (
        H1ProgramCatalogEntry("unrelated-brand", "open"),
        H1ProgramCatalogEntry("second", "open"),
    )
    assert len(seen) == 3
    assert all(req.url.path == "/v1/hackers/programs" for req in seen)
    assert all(req.url.params["page[size]"] == "100" for req in seen)


def test_catalog_follows_validated_pagination_without_following_arbitrary_links(monkeypatch):
    seen = _transport(monkeypatch, lambda req: httpx.Response(200, json={
        "data": [_program(identifier=req.url.params["page[number]"],
                          handle="first" if req.url.params["page[number]"] == "1" else "second")],
        "links": {"last": "?page[number]=2&page[size]=100",
                  "next": "?page[number]=2&page[size]=100"
                  if req.url.params["page[number]"] == "1" else None},
    }))

    assert len(_client().fetch_program_catalog_via_api()) == 2
    assert len(seen) == 2


@pytest.mark.parametrize("body", [
    {"data": [], "links": None},
    {"data": []},
    {"data": "wrong", "links": {}},
    {"data": [_program(), _program(identifier="2")], "links": {}},
    {"data": [_program(), _program("other")], "links": {}},
    {"data": [_program("../other")], "links": {}},
    {"data": [_program(state=None)], "links": {}},
    {"data": [_program(identifier=True)], "links": {}},
    {"data": [], "links": {"last": "https://other.test/v1/hackers/programs?page[number]=1"}},
    {"data": [], "links": {"last": "https://api.hackerone.com/v1/hackers/other?page[number]=1"}},
    {"data": [], "links": {"last": "?page[number]=1&filter[state]=open"}},
    {"data": [], "links": {"last": "?page[number]=1", "next": "?page[number]=2"}},
    {"data": [_program()], "links": {"last": "?page[number]=3", "next": "?page[number]=3"}},
])
def test_catalog_refuses_invalid_or_incomplete_pages(monkeypatch, body):
    seen = _transport(monkeypatch, lambda _req: httpx.Response(200, json=body))
    with pytest.raises(ValueError):
        _client().fetch_program_catalog_via_api()
    assert len(seen) == 1


def test_catalog_does_not_return_partial_result_after_later_page_failure(monkeypatch):
    _transport(monkeypatch, lambda req: httpx.Response(
        200 if req.url.params["page[number]"] == "1" else 429,
        json={"data": [_program()], "links": {}},
    ))
    with pytest.raises(ValueError, match="HTTP 429"):
        _client().fetch_program_catalog_via_api()


def test_catalog_duplicate_on_later_page_is_not_terminal_success(monkeypatch):
    seen = _transport(monkeypatch, lambda _req: httpx.Response(
        200, json={"data": [_program()], "links": {}},
    ))
    with pytest.raises(ValueError, match="incomplete"):
        _client().fetch_program_catalog_via_api()
    assert len(seen) == 2


def test_catalog_bound_never_treats_a_nonempty_last_budget_page_as_complete(monkeypatch):
    monkeypatch.setattr("core.bounty.h1_client._H1_CATALOG_MAX_PAGES", 1)
    _transport(monkeypatch, lambda _req: httpx.Response(
        200, json={"data": [_program()], "links": {}},
    ))
    with pytest.raises(ValueError, match="bounded page limit"):
        _client().fetch_program_catalog_via_api()


def test_catalog_response_size_bound(monkeypatch):
    monkeypatch.setattr("core.bounty.h1_client._H1_CATALOG_MAX_RESPONSE_BYTES", 1)
    _transport(monkeypatch, lambda _req: httpx.Response(200, json={"data": [], "links": {}}))
    with pytest.raises(ValueError, match="size limit"):
        _client().fetch_program_catalog_via_api()


def test_url_uses_scope_even_when_program_handle_is_unrelated_to_hostname(monkeypatch):
    client, calls = _resolver_client(monkeypatch, _scope(), _scope(
        "unrelated-second", allowed=[_asset("other.test")],
    ))
    assert resolve_h1_program_handle(client, target_url="https://app.example.test/home") == "unrelated-brand"
    assert calls == ["unrelated-brand", "unrelated-second"]


@pytest.mark.parametrize("target,allowed", [
    ("https://a.example.test/home", True),
    ("https://nested.a.example.test/home", True),
    ("https://example.test/home", False),
    ("https://a.example.test.evil.test/home", False),
])
def test_wildcard_resolution_preserves_exact_host_boundary(monkeypatch, target, allowed):
    client, _ = _resolver_client(monkeypatch, _scope(allowed=[_asset("*.example.test", "Wildcard")]))
    if allowed:
        assert resolve_h1_program_handle(client, target_url=target) == "unrelated-brand"
    else:
        with pytest.raises(H1TargetResolutionError, match="out_of_scope"):
            resolve_h1_program_handle(client, target_url=target)


@pytest.mark.parametrize("target,allowed", [
    ("https://app.example.test/research/owned", True),
    ("https://app.example.test/research/private/item", False),
    ("https://app.example.test/research-other/item", False),
    ("http://app.example.test/research/owned", False),
])
def test_directory_scope_and_exclusion_are_applied_before_selection(monkeypatch, target, allowed):
    client, _ = _resolver_client(monkeypatch, _scope(
        allowed=[_asset("https://app.example.test/research/", "Url")],
        denied=[_asset("https://app.example.test/research/private/", "Url", bounty=False)],
    ))
    if allowed:
        assert resolve_h1_program_handle(client, target_url=target) == "unrelated-brand"
    else:
        with pytest.raises(H1TargetResolutionError, match="out_of_scope"):
            resolve_h1_program_handle(client, target_url=target)


def test_ambiguous_programs_require_explicit_selection(monkeypatch):
    client, _ = _resolver_client(monkeypatch, _scope(), _scope("second"))
    with pytest.raises(H1TargetResolutionError, match="program_ambiguous"):
        resolve_h1_program_handle(client, target_url="https://app.example.test/")


def test_closed_program_is_not_selected(monkeypatch):
    client, _ = _resolver_client(monkeypatch, _scope(), states={"unrelated-brand": "closed"})
    with pytest.raises(H1TargetResolutionError, match="program_closed"):
        resolve_h1_program_handle(client, target_url="https://app.example.test/")


def test_closed_overlap_does_not_make_one_open_program_ambiguous(monkeypatch):
    client, _ = _resolver_client(monkeypatch, _scope(), _scope("second"), states={"second": "closed"})
    assert resolve_h1_program_handle(client, target_url="https://app.example.test/") == "unrelated-brand"


def test_submission_eligible_but_non_bounty_asset_is_not_selected(monkeypatch):
    client, _ = _resolver_client(monkeypatch, _scope(allowed=[_asset(bounty=False)]))
    with pytest.raises(H1TargetResolutionError, match="out_of_scope"):
        resolve_h1_program_handle(client, target_url="https://app.example.test/")


def test_more_specific_non_bounty_asset_overrides_broad_bounty_allowance(monkeypatch):
    client, _ = _resolver_client(monkeypatch, _scope(allowed=[
        _asset("*.example.test", "Wildcard"), _asset(bounty=False),
    ]))
    with pytest.raises(H1TargetResolutionError, match="out_of_scope"):
        resolve_h1_program_handle(client, target_url="https://app.example.test/")


@pytest.mark.parametrize("target", [
    "ftp://app.example.test/", "https://user:password@app.example.test/",
    "https://app.example.test/%2e%2e/private", "https://app.example.test/#fragment",
])
def test_invalid_url_is_rejected_before_hackerone_api(monkeypatch, target):
    client = _client()
    monkeypatch.setattr(client, "fetch_program_catalog_via_api", lambda: pytest.fail("unexpected API call"))
    with pytest.raises(H1TargetResolutionError, match="url_invalid"):
        resolve_h1_program_handle(client, target_url=target)


def test_partial_scope_failure_cannot_leave_false_unique_match(monkeypatch):
    client, _ = _resolver_client(monkeypatch, _scope(), _scope("second"))

    def fetch(handle, **_kwargs):
        if handle == "second":
            raise ValueError("HTTP 429")
        return _scope()

    monkeypatch.setattr(client, "fetch_via_api", fetch)
    with pytest.raises(H1TargetResolutionError, match="scope_unavailable"):
        resolve_h1_program_handle(client, target_url="https://app.example.test/")


def test_unknown_exclusion_in_unrelated_program_does_not_poison_matching_program(monkeypatch):
    client, _ = _resolver_client(monkeypatch, _scope(), _scope(
        "second", allowed=[_asset("other.test")], denied=[_asset("Unknown area", "OTHER")],
    ))
    assert resolve_h1_program_handle(client, target_url="https://app.example.test/") == "unrelated-brand"


def test_unknown_exclusion_on_matching_program_remains_rejected(monkeypatch):
    client, _ = _resolver_client(monkeypatch, _scope(denied=[_asset("Unknown area", "OTHER")]))
    monkeypatch.setattr(client, "fetch_program_via_api", lambda _handle: H1ProgramSnapshot(
        "unrelated-brand", "Owned accounts only", "open", "a" * 64,
    ))
    monkeypatch.setattr(client, "fetch_via_api", lambda *_args, **_kwargs: _scope(
        denied=[_asset("Unknown area", "OTHER")],
    ))
    monkeypatch.setattr(client, "fetch_scope_exclusions_via_api", lambda _handle: H1ScopeExclusionsSnapshot(
        "unrelated-brand", (), "b" * 64,
    ))
    with pytest.raises(H1TargetResolutionError, match="scope_unavailable"):
        resolve_h1_program_handle(client, target_url="https://app.example.test/")


def test_reviewed_native_app_exclusion_uses_existing_active_admission(monkeypatch):
    scope = _scope("airtable", allowed=[_asset("staging.airtable.com")], denied=[
        H1ScopeElement("Airtable macOS app", "OTHER", False,
                       "The Airtable macOS app is available for download at: "
                       "https://staging.airtable.com/downloads"),
    ])
    client, _ = _resolver_client(monkeypatch, scope)
    monkeypatch.setattr(client, "fetch_via_api", lambda *_args, **_kwargs: scope)
    monkeypatch.setattr(client, "fetch_program_via_api", lambda _handle: H1ProgramSnapshot(
        "airtable", "Owned accounts only", "open", "a" * 64,
    ))
    monkeypatch.setattr(client, "fetch_scope_exclusions_via_api", lambda _handle: H1ScopeExclusionsSnapshot(
        "airtable", (), "b" * 64,
    ))
    assert resolve_h1_program_handle(client, target_url="https://staging.airtable.com/") == "airtable"


def test_real_client_path_discovers_without_requesting_target_or_embedded_scope(monkeypatch):
    sleeps = _fake_time(monkeypatch)

    def handle(req):
        if req.url.params["page[number]"] == "2":
            return httpx.Response(200, json={"data": [], "links": {}})
        if req.url.path == "/v1/hackers/programs":
            record = _program()
            record["relationships"] = {"structured_scopes": {"data": []}}
            return httpx.Response(200, json={"data": [record], "links": {}})
        assert req.url.path == "/v1/hackers/programs/unrelated-brand/structured_scopes"
        return httpx.Response(200, json={"data": [{
            "id": "scope-1", "type": "structured-scope", "attributes": {
                "asset_identifier": "app.example.test", "asset_type": "Domain",
                "eligible_for_submission": True, "eligible_for_bounty": True,
                "instruction": None,
            },
        }], "links": {}})

    seen = _transport(monkeypatch, handle)
    assert resolve_h1_program_handle(_client(), target_url="https://app.example.test/") == "unrelated-brand"
    assert len(seen) == 4
    assert sleeps == [1.3]


def test_discovery_pacing_spans_programs_but_existing_explicit_fetch_is_unchanged(monkeypatch):
    sleeps = _fake_time(monkeypatch)
    _transport(monkeypatch, lambda _req: httpx.Response(200, json={"data": [], "links": {}}))
    client = _client()
    client.fetch_via_api("one", minimum_request_interval=1.3)
    client.fetch_via_api("two", minimum_request_interval=1.3)
    assert sleeps == [1.3]
    client.fetch_via_api("explicit")
    assert sleeps == [1.3]
