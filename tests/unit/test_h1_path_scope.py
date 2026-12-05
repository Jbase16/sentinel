"""Strict HackerOne URL and directory admission, without scanner traffic."""

from __future__ import annotations

import pytest

from core.base.scope import ScopeDecision
from core.bounty.h1_client import H1ScopeDTO, H1ScopeElement
from core.bounty.h1_path_scope import (
    H1PathScope, H1PathScopeError, host_only_url_origin,
)


def _asset(identifier: str, kind: str = "Url") -> H1ScopeElement:
    return H1ScopeElement(identifier, kind, False, None)


def _scope(*, allowed=(), denied=()) -> H1PathScope:
    return H1PathScope(H1ScopeDTO(
        handle="example-program",
        in_scope=list(allowed),
        out_of_scope=list(denied),
    ))


def test_exact_url_binds_scheme_host_port_path_and_query():
    scope = _scope(allowed=[_asset("https://Example.TEST:8443/app?view=one")])

    admitted = scope.resolve("https://example.test:8443/app?view=one")
    assert admitted.verdict is ScopeDecision.ALLOW
    assert admitted.reason_code == "MATCH_ALLOW"
    assert admitted.matched_asset_index == 0
    for url in (
        "http://example.test:8443/app?view=one",
        "https://example.test/app?view=one",
        "https://other.test:8443/app?view=one",
        "https://example.test:8443/app?view=two",
        "https://example.test:8443/app",
        "https://example.test:8443/app/child?view=one",
        "https://example.test:8443/application?view=one",
    ):
        assert not scope.resolve(url).allowed, url


def test_trailing_slash_directory_is_segment_bounded():
    scope = _scope(allowed=[_asset("https://example.test/app/")])

    for url in (
        "https://example.test/app/",
        "https://example.test/app/child",
        "https://example.test/app/child?view=one",
    ):
        assert scope.resolve(url).allowed, url
    for url in (
        "https://example.test/app",
        "https://example.test/application/child",
        "https://other.test/app/child",
    ):
        assert not scope.resolve(url).allowed, url


def test_bare_host_is_https_root_only():
    scope = _scope(allowed=[_asset("example.test")])

    assert scope.resolve("https://example.test/").allowed
    assert not scope.resolve("http://example.test/").allowed
    assert not scope.resolve("https://example.test/child").allowed


def test_native_host_only_url_mode_is_exact_https_origin_and_deny_precedes_allow():
    dto = H1ScopeDTO(
        handle="example-program",
        in_scope=[_asset("example.test")],
        out_of_scope=[_asset("production.test")],
    )
    native = H1PathScope(dto, native_origin_urls=True)

    assert native.resolve("https://example.test/child?view=mine").allowed
    assert not native.resolve("http://example.test/child").allowed
    assert not native.resolve("https://example.test.evil.test/child").allowed
    dto.in_scope.append(_asset("*.test", "Wildcard"))
    assert H1PathScope(dto, native_origin_urls=True).resolve(
        "https://production.test/child"
    ).reason_code == "MATCH_DENY"
    assert host_only_url_origin("example.test") == "https://example.test"
    assert host_only_url_origin("https://example.test:8443") == "https://example.test:8443"
    assert host_only_url_origin("https://example.test:8443/") == "https://example.test:8443"
    assert host_only_url_origin("example.test/") == "https://example.test"
    assert host_only_url_origin("https://example.test/private") is None
    assert host_only_url_origin("https://example.test/?view=one") is None
    assert host_only_url_origin("https://example.test?") is None


def test_explicit_root_directory_covers_same_origin_paths_and_query():
    scope = _scope(allowed=[_asset("https://console-stage.example.test/")])

    assert scope.resolve("https://console-stage.example.test/").allowed
    assert scope.resolve("https://console-stage.example.test/?invite=example").allowed
    assert scope.resolve("https://console-stage.example.test/auth?redirect_uri=https%3A%2F%2Fconsole-stage.example.test%2F").allowed
    assert scope.resolve("https://console-stage.example.test/projects/owned").allowed
    assert not scope.resolve("https://other.example.test/projects/owned").allowed
    assert not scope.resolve("http://console-stage.example.test/projects/owned").allowed


def test_host_path_without_scheme_is_https_only_and_exact_without_slash():
    scope = _scope(allowed=[_asset("example.test/app1")])

    assert scope.resolve("https://example.test/app1").allowed
    assert not scope.resolve("https://example.test/app1/child").allowed
    assert not scope.resolve("http://example.test/app1").allowed


def test_exclusion_beats_broader_and_more_specific_allowances():
    scope = _scope(
        allowed=[_asset("example.test", "Domain"), _asset("https://example.test/private")],
        denied=[_asset("https://example.test/private"), _asset("blocked.test", "Domain")],
    )

    decision = scope.resolve("https://example.test/private?extra=1")
    assert decision.verdict is ScopeDecision.DENY
    assert decision.reason_code == "MATCH_DENY"
    assert decision.matched_asset_index == 2
    assert scope.resolve("https://example.test/public").allowed


def test_directory_exclusion_is_bound_to_host():
    scope = _scope(
        allowed=[_asset("example.test", "Domain"), _asset("other.test", "Domain")],
        denied=[_asset("https://example.test/private/")],
    )

    assert not scope.resolve("https://example.test/private/item").allowed
    assert scope.resolve("https://other.test/private/item").allowed


def test_redirect_destinations_are_checked_independently():
    scope = _scope(allowed=[_asset("https://example.test/app/")])
    first = scope.resolve("https://example.test/app/start")
    redirected = scope.resolve("https://example.test/private/next")

    assert first.allowed
    assert redirected.verdict is ScopeDecision.DENY
    assert redirected.reason_code == "NO_MATCH"


@pytest.mark.parametrize("url", [
    "https://example.test/app/%2e%2e/private",
    "https://example.test/app/../private",
    "https://example.test/app/./private",
    "https://example.test/app//private",
    "https://example.test/app;path=private",
    "https://example.test/app/child?next=%GG",
    "https://example.test/app/child?next=%00",
    "https://example.test/app/child?next=%252fprivate",
    "https://example.test/app/café",
    "https://example.test/app/child?q=café",
    "https://example.test/app/child#fragment",
    "https://example.test:0/app/child",
    "https://researcher@example.test/app/child",
    "https://example.test/app\\private",
])
def test_ambiguous_or_noncanonical_target_is_denied(url):
    scope = _scope(allowed=[_asset("example.test", "Domain")])

    assert scope.resolve(url).verdict is ScopeDecision.DENY


@pytest.mark.parametrize("identifier", [
    "https://example.test/app/%2fprivate",
    "https://example.test/app/../private",
    "https://example.test/app//private",
    "https://example.test/app/café",
    "https://example.test:0/app",
])
def test_ambiguous_scope_asset_fails_compilation(identifier):
    with pytest.raises(H1PathScopeError):
        _scope(allowed=[_asset(identifier)])


def test_non_web_allowance_does_not_grant_http_and_unknown_exclusion_fails_closed():
    scope = _scope(allowed=[_asset("example.test", "IosIpa")])
    assert not scope.resolve("https://example.test/").allowed
    with pytest.raises(H1PathScopeError, match="unmodeled_exclusion"):
        _scope(
            allowed=[_asset("example.test", "Domain")],
            denied=[_asset("https://example.test/private", "Api")],
        )


def test_known_non_web_exclusion_does_not_revoke_web_domain():
    scope = _scope(
        allowed=[_asset("example.test", "Domain")],
        denied=[_asset("com.example.app", "IosIpa")],
    )

    assert scope.resolve("https://example.test/app").allowed


def test_wildcard_and_cidr_do_not_match_unrelated_hosts():
    scope = _scope(allowed=[
        _asset("*.example.test", "Wildcard"),
        _asset("192.0.2.0/24", "Cidr"),
    ])

    assert scope.resolve("https://sub.example.test/").allowed
    assert not scope.resolve("https://example.test/").allowed
    assert scope.resolve("https://192.0.2.4/").allowed
    assert not scope.resolve("https://192.0.3.4/").allowed


def test_denied_host_glob_overdenies_ambiguous_depth_and_normalizes_hosts():
    scope = _scope(
        allowed=[_asset("*.krisp.ai", "Wildcard")],
        denied=[_asset("*DeV*.KRISP.AI.", "Wildcard")],
    )

    assert scope.resolve("https://stage.app.krisp.ai/meetings/owned").allowed
    for url in (
        "https://dev.krisp.ai/",
        "https://fooDEVbar.krisp.ai/meetings/owned",
        "https://stage.dev.krisp.ai/",
        "https://dev.stage.krisp.ai/",
    ):
        decision = scope.resolve(url)
        assert decision.reason_code == "MATCH_DENY", url
        assert decision.matched_asset_index == 1
    assert not scope.resolve("https://dev.krisp.ai.evil.test/").allowed


def test_denied_host_glob_normalizes_idna_suffix():
    scope = _scope(
        allowed=[_asset("*.xn--exmple-cua.com", "Wildcard")],
        denied=[_asset("*DEV*.Exämple.COM", "Wildcard")],
    )

    assert not scope.resolve("https://sub-dev.xn--exmple-cua.com/").allowed
    assert scope.resolve("https://stage.xn--exmple-cua.com/").allowed


@pytest.mark.parametrize("identifier", [
    "*dev*.*.krisp.ai",
    "*dev*.krisp.ai/path",
    "*dev*.krisp.ai:443",
    "*dev*.krisp.ai?query=1",
    "*dev**.krisp.ai",
    "**dev*.krisp.ai",
    "*dev*.127.0.0.1",
    "*dev*.krisp.ai..",
    "*dev*",
    "?dev*.krisp.ai",
    "*dev*.krisp.ai\\other",
])
def test_unknown_or_ambiguous_denied_host_glob_fails_compilation(identifier):
    with pytest.raises(H1PathScopeError):
        _scope(
            allowed=[_asset("*.krisp.ai", "Wildcard")],
            denied=[_asset(identifier, "Wildcard")],
        )


def test_host_glob_cannot_grant_http_scope():
    with pytest.raises(H1PathScopeError, match="invalid_wildcard"):
        _scope(allowed=[_asset("*dev*.krisp.ai", "Wildcard")])


def test_asset_index_counts_unmodeled_allowances():
    scope = _scope(allowed=[
        _asset("com.example.app", "IosIpa"),
        _asset("https://example.test/app"),
    ])

    assert scope.resolve("https://example.test/app").matched_asset_index == 1


def test_malformed_scope_elements_are_rejected():
    with pytest.raises(H1PathScopeError, match="invalid_asset"):
        H1PathScope(H1ScopeDTO(handle="example-program", in_scope=[{"asset_type": "Url"}]))
