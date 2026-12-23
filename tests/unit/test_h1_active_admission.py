"""Current H1 active admission is a reviewed, exact-origin contract."""

from __future__ import annotations

import hashlib
import json

import httpx
import pytest

from core.bounty.h1_active_admission import (
    H1ActiveAdmissionError,
    H1ReportProhibition,
    fetch_h1_active_snapshot,
    recheck_h1_active_snapshot,
)
from core.bounty.h1_client import (
    H1ProgramSnapshot,
    H1ScopeDTO,
    H1ScopeElement,
    H1ScopeExclusion,
    H1ScopeExclusionsSnapshot,
    HackerOneClient,
)
from core.foundry.authorization import AuthorizationEnvelope


HANDLE = "pilot"
TARGET = "https://app.example.test/dashboard"
ORIGIN = "https://app.example.test"


def _digest(material: dict) -> str:
    return hashlib.sha256(json.dumps(
        material, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()


def _program(*, policy="Owned accounts only", state="open") -> H1ProgramSnapshot:
    return H1ProgramSnapshot(
        HANDLE, policy, state,
        _digest({"handle": HANDLE, "policy": policy, "submission_state": state}),
    )


def _exclusions(*items: H1ScopeExclusion) -> H1ScopeExclusionsSnapshot:
    return H1ScopeExclusionsSnapshot(
        HANDLE, items,
        _digest({"handle": HANDLE, "exclusions": [item.__dict__ for item in items]}),
    )


def _scope(*, bounty=True, extra=(), denied=()) -> H1ScopeDTO:
    return H1ScopeDTO(
        handle=HANDLE,
        in_scope=[H1ScopeElement("app.example.test", "Domain", bounty, "Owned accounts")]
        + list(extra),
        out_of_scope=list(denied),
    )


def _client(monkeypatch, *, scope=None, program=None, exclusions=None):
    client = HackerOneClient(api_token="synthetic-token", api_username="synthetic-user")
    monkeypatch.setattr(client, "fetch_via_api", lambda _handle: scope or _scope())
    monkeypatch.setattr(
        client, "fetch_program_via_api", lambda _handle: program or _program()
    )
    monkeypatch.setattr(
        client, "fetch_scope_exclusions_via_api",
        lambda _handle: exclusions or _exclusions(),
    )
    return client


def _envelope(marker: str) -> AuthorizationEnvelope:
    envelope = AuthorizationEnvelope(
        envelope_id="a" * 32,
        researcher_identity="owned researcher",
        target_handle=HANDLE,
        authorized_origins=[ORIGIN],
        authorization_basis=f"Reviewed current policy and scope {marker}",
        disclosure_attestation=True,
        allowed_workflows=["derived_artifact_revocation_v1"],
    )
    envelope.sign()
    return envelope


def test_scope_exclusions_api_parses_and_digests_complete_report_categories(monkeypatch):
    seen = []

    def handle(request):
        seen.append(request)
        return httpx.Response(200, json={"data": [
            {"id": "2", "type": "scope-exclusion", "attributes": {
                "category": "export links", "details": "Excluded from rewards",
                "created_at": "2026-04-14T00:00:00Z", "updated_at": None,
            }},
            {"id": "1", "type": "scope-exclusion", "attributes": {
                "category": "mobile", "details": None,
            }},
        ]})

    monkeypatch.setattr(
        "core.bounty.h1_client.create_sync_client",
        lambda **_kwargs: httpx.Client(transport=httpx.MockTransport(handle)),
    )
    client = HackerOneClient(api_token="synthetic-token", api_username="synthetic-user")
    first = client.fetch_scope_exclusions_via_api("team/name")
    second = client.fetch_scope_exclusions_via_api("team/name")

    assert len(seen) == 2
    assert all("/team%2Fname/scope_exclusions" in str(item.url) for item in seen)
    assert all(item.headers["Accept"] == "application/json" for item in seen)
    assert first.handle == "team/name"
    assert [item.exclusion_id for item in first.exclusions] == ["1", "2"]
    assert first.digest == second.digest
    assert len(first.digest) == 64


@pytest.mark.parametrize("body", [
    {"data": [{"id": "1", "type": "scope-exclusion", "attributes": {}},
              {"id": "1", "type": "scope-exclusion", "attributes": {}}]},
    {"data": [{"id": "1", "type": "other", "attributes": {}}]},
    {"data": [], "links": {"next": "https://api.hackerone.com/next"}},
    {"data": [], "meta": {"total": 2}},
    {"data": "not-a-list"},
])
def test_scope_exclusions_api_refuses_incomplete_or_paginated_response(monkeypatch, body):
    monkeypatch.setattr(
        "core.bounty.h1_client.create_sync_client",
        lambda **_kwargs: httpx.Client(
            transport=httpx.MockTransport(lambda _request: httpx.Response(200, json=body))
        ),
    )
    with pytest.raises(ValueError, match="incomplete"):
        HackerOneClient(
            api_token="synthetic-token", api_username="synthetic-user"
        ).fetch_scope_exclusions_via_api(HANDLE)


def test_reviewed_active_snapshot_admits_exact_bounty_origin_and_detects_drift(monkeypatch):
    client = _client(monkeypatch)
    preview = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    envelope = _envelope(preview.required_basis_marker)
    admission = preview.admit(envelope, expected_review_digest=preview.review_digest)

    assert admission.handle == HANDLE
    assert admission.target_origin == ORIGIN
    assert preview.report_prohibitions == ()
    assert preview.report_category_exclusions == ()
    assert preview.report_hold is False
    assert preview.automatic_report_eligible is False
    assert preview.automatic_submission_eligible is False
    assert admission.allows(TARGET)
    assert admission.allows(ORIGIN + "/api/owned?view=mine")
    for url in (
        "https://other.example.test/dashboard",
        "http://app.example.test/dashboard",
        "https://app.example.test.evil.invalid/dashboard",
        "https://app.example.test/%2e%2e/admin",
    ):
        assert not admission.allows(url), url
    with pytest.raises(H1ActiveAdmissionError, match="review_drift"):
        preview.admit(envelope, expected_review_digest="0" * 64)
    envelope.authorization_basis = "changed after signing"
    assert not admission.allows(TARGET)


def test_typed_report_category_exclusion_holds_reports_but_preserves_http_scope(monkeypatch):
    exclusion = H1ScopeExclusion(
        "1332", "Subscription model bypass", "Not eligible for bounty", None, None,
    )
    client = _client(monkeypatch, exclusions=_exclusions(exclusion))
    preview = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    admission = preview.admit(_envelope(preview.required_basis_marker))

    assert [item.to_dict() for item in preview.report_category_exclusions] == [{
        "exclusion_id": "1332", "category": "Subscription model bypass",
        "details": "Not eligible for bounty",
    }]
    assert preview.report_prohibitions == ()
    assert preview.report_prohibitions_count == 1
    assert preview.report_hold is True
    assert admission.exclusions_digest == preview.exclusions.digest
    assert admission.allows(TARGET)
    assert admission.allows(ORIGIN + "/api/owned")
    assert not admission.allows("https://outside.example.test/api/owned")

    monkeypatch.setattr(
        client, "fetch_scope_exclusions_via_api",
        lambda _handle: _exclusions(H1ScopeExclusion(
            "1332", "Subscription model bypass", "Changed review text", None, None,
        )),
    )
    with pytest.raises(H1ActiveAdmissionError, match="review_drift"):
        recheck_h1_active_snapshot(client, preview)


def test_report_category_exclusion_preserves_host_only_url_and_report_hold(monkeypatch):
    client = _client(
        monkeypatch,
        scope=H1ScopeDTO(handle=HANDLE, in_scope=[
            H1ScopeElement("app.example.test", "URL", True, None),
        ], out_of_scope=[
            H1ScopeElement("production.example.test", "URL", False, None),
        ]),
        exclusions=_exclusions(H1ScopeExclusion(
            "1332", "Subscription model bypass", "Not bounty eligible", None, None,
        )),
    )
    preview = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    admission = preview.admit(_envelope(preview.required_basis_marker))

    assert preview.report_hold
    assert not preview.scope.has_path_specific_assets
    assert admission.allows(TARGET)
    assert admission.allows(ORIGIN + "/api/owned?view=mine")
    assert not admission.allows("https://production.example.test/api/owned")
    assert not admission.allows("http://app.example.test/api/owned")
    assert not admission.allows("https://app.example.test.evil.test/api/owned")


def test_host_only_url_review_drift_refuses_reuse(monkeypatch):
    scope = H1ScopeDTO(handle=HANDLE, in_scope=[
        H1ScopeElement("app.example.test", "URL", True, None),
    ])
    client = _client(monkeypatch, scope=scope)
    reviewed = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)

    scope.in_scope[0] = H1ScopeElement("https://app.example.test", "URL", True, None)
    with pytest.raises(H1ActiveAdmissionError, match="review_drift"):
        recheck_h1_active_snapshot(client, reviewed)


def test_explicit_root_url_admits_only_its_reviewed_native_origin(monkeypatch):
    scope = H1ScopeDTO(handle=HANDLE, in_scope=[
        H1ScopeElement(ORIGIN + "/", "Url", True, "Owned test accounts"),
    ])
    client = _client(monkeypatch, scope=scope)

    preview = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    admission = preview.admit(_envelope(preview.required_basis_marker))

    assert not preview.scope.has_path_specific_assets
    assert admission.allows(TARGET)
    assert admission.allows(ORIGIN + "/api/owned?view=mine")
    assert not admission.allows("http://app.example.test/api/owned")
    assert not admission.allows("https://other.example.test/api/owned")
    assert not admission.allows("https://app.example.test.evil.test/api/owned")
    assert recheck_h1_active_snapshot(client, preview).review_digest == preview.review_digest


def test_explicit_root_url_refuses_same_origin_path_exclusion(monkeypatch):
    scope = H1ScopeDTO(
        handle=HANDLE,
        in_scope=[H1ScopeElement(ORIGIN + "/", "Url", True, None)],
        out_of_scope=[H1ScopeElement(ORIGIN + "/private", "Url", False, None)],
    )
    client = _client(monkeypatch, scope=scope)

    with pytest.raises(H1ActiveAdmissionError, match="native_path_scope_unsupported"):
        fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)


@pytest.mark.parametrize("same_origin_asset", [
    H1ScopeElement("https://app.example.test/private", "URL", False, None),
    H1ScopeElement("https://app.example.test/private", "URL", True, None),
    H1ScopeElement("app.example.test", "URL", False, None),
])
def test_host_only_url_refuses_same_origin_narrowing_before_traffic(
    monkeypatch, same_origin_asset,
):
    scope = H1ScopeDTO(handle=HANDLE, in_scope=[
        H1ScopeElement("app.example.test", "URL", True, None),
    ])
    if same_origin_asset.eligible_for_bounty:
        scope.in_scope.append(same_origin_asset)
    else:
        scope.out_of_scope.append(same_origin_asset)
    client = _client(monkeypatch, scope=scope)

    with pytest.raises(H1ActiveAdmissionError, match="native_path_scope_unsupported"):
        fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)


def test_unrelated_url_exclusion_does_not_narrow_reviewed_origin(monkeypatch):
    client = _client(monkeypatch, scope=_scope(denied=[
        H1ScopeElement("help.example.test", "Url", False, None),
    ]))
    preview = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    admission = preview.admit(_envelope(preview.required_basis_marker))

    assert admission.allows(ORIGIN + "/api/owned")
    assert not admission.allows("https://help.example.test/article")


def test_reviewed_denied_host_glob_preserves_other_wildcard_origin(monkeypatch):
    scope = H1ScopeDTO(
        handle=HANDLE,
        in_scope=[H1ScopeElement("*.example.test", "WILDCARD", True, None)],
        out_of_scope=[H1ScopeElement("*dev*.example.test", "WILDCARD", False, None)],
    )
    client = _client(monkeypatch, scope=scope)
    preview = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    admission = preview.admit(_envelope(preview.required_basis_marker))

    assert preview.scope.has_unmodeled_exclusions
    assert admission.allows(TARGET)
    assert admission.allows(ORIGIN + "/meetings/owned")
    with pytest.raises(H1ActiveAdmissionError, match="target_not_bounty_eligible"):
        fetch_h1_active_snapshot(
            client, handle=HANDLE, target_url="https://stage.dev.example.test/",
        )

    scope.out_of_scope[0] = H1ScopeElement(
        "*qa*.example.test", "WILDCARD", False, None,
    )
    with pytest.raises(H1ActiveAdmissionError, match="review_drift"):
        recheck_h1_active_snapshot(client, preview)


def test_active_snapshot_refuses_unknown_denied_host_glob(monkeypatch):
    client = _client(monkeypatch, scope=H1ScopeDTO(
        handle=HANDLE,
        in_scope=[H1ScopeElement("*.example.test", "WILDCARD", True, None)],
        out_of_scope=[H1ScopeElement("*dev*.*.example.test", "WILDCARD", False, None)],
    ))
    with pytest.raises(H1ActiveAdmissionError, match="h1_active_http_scope_invalid"):
        fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)


def test_reviewed_non_addressable_exclusion_remains_report_prohibition(monkeypatch):
    handle = "flickr"
    origin = "https://www.flickr.com"
    prohibition = H1ScopeElement(
        "Zero Day Vulnerabilities/Security Upgrades", "OTHER", False, None,
    )
    scope = H1ScopeDTO(
        handle=handle,
        in_scope=[H1ScopeElement("*.flickr.com", "WILDCARD", True, "Owned content")],
        out_of_scope=[
            H1ScopeElement("help.flickr.com", "URL", False, None),
            prohibition,
        ],
    )
    client = _client(monkeypatch)
    monkeypatch.setattr(client, "fetch_via_api", lambda _handle: scope)
    monkeypatch.setattr(
        client, "fetch_program_via_api",
        lambda _handle: H1ProgramSnapshot(handle, "Owned accounts only", "open", "a" * 64),
    )
    monkeypatch.setattr(
        client, "fetch_scope_exclusions_via_api",
        lambda _handle: H1ScopeExclusionsSnapshot(handle, (), "b" * 64),
    )

    preview = fetch_h1_active_snapshot(
        client, handle=handle, target_url=origin + "/photos/owned",
    )
    assert [item.to_dict() for item in preview.report_prohibitions] == [{
        "source_asset_type": "OTHER",
        "asset_identifier": "Zero Day Vulnerabilities/Security Upgrades",
        "instruction": None,
    }]
    assert preview.dto == scope
    assert preview.dto is not scope
    assert preview.automatic_report_eligible is False
    assert preview.automatic_submission_eligible is False
    envelope = AuthorizationEnvelope(
        envelope_id="b" * 32,
        researcher_identity="owned researcher",
        target_handle=handle,
        authorized_origins=[origin],
        authorization_basis=f"Reviewed current policy and scope {preview.required_basis_marker}",
        disclosure_attestation=True,
        allowed_workflows=["derived_artifact_revocation_v1"],
    )
    envelope.sign()
    admission = preview.admit(envelope)
    assert admission.allows(origin + "/photos/owned")
    assert not admission.allows("https://help.flickr.com/article")

    reviewed_digest = preview.review_digest
    source_copy = preview.dto
    source_copy.out_of_scope.clear()
    assert len(preview.dto.out_of_scope) == 2
    assert preview.review_digest == reviewed_digest
    assert admission.allows(origin + "/photos/owned")

    scope.out_of_scope.append(
        H1ScopeElement("https://www.flickr.com/private", "URL", False, None)
    )
    assert len(preview.dto.out_of_scope) == 2
    with pytest.raises(H1ActiveAdmissionError, match="native_path_scope_unsupported"):
        fetch_h1_active_snapshot(client, handle=handle, target_url=origin + "/photos/owned")
    scope.out_of_scope.pop()
    scope.out_of_scope[-1] = H1ScopeElement(
        prohibition.asset_identifier, "OTHER", False, "New instructions need review",
    )
    with pytest.raises(H1ActiveAdmissionError, match="unmodeled_scope_exclusion"):
        fetch_h1_active_snapshot(client, handle=handle, target_url=origin + "/photos/owned")
    scope.out_of_scope[-1] = H1ScopeElement(
        prohibition.asset_identifier, "OTHER", False, "",
    )
    with pytest.raises(H1ActiveAdmissionError, match="unmodeled_scope_exclusion"):
        fetch_h1_active_snapshot(client, handle=handle, target_url=origin + "/photos/owned")


def test_faraday_reviewed_non_addressable_exclusions_admit_app_and_api(monkeypatch):
    handle = "faraday_inc"
    bucket = H1ScopeElement("s3://faraday-uploads", "OTHER", False, "No longer used.")
    support = H1ScopeElement(
        "Support Live Chat", "OTHER", False,
        "Support Live Chat is provided by Hubspot. If you have any security "
        "issues to report, use https://hackerone.com/hubspot",
    )
    scope = H1ScopeDTO(
        handle=handle,
        in_scope=[
            H1ScopeElement("app.faraday.ai", "URL", True, None),
            H1ScopeElement("api.faraday.ai", "URL", True, None),
        ],
        out_of_scope=[
            bucket, support,
            H1ScopeElement("faraday.ai", "URL", False, "Marketing site"),
            H1ScopeElement("faraday.atlassian.net", "URL", False, None),
        ],
    )
    client = _client(monkeypatch)
    monkeypatch.setattr(client, "fetch_via_api", lambda _handle: scope)
    monkeypatch.setattr(
        client, "fetch_program_via_api",
        lambda _handle: H1ProgramSnapshot(handle, "Owned accounts only", "open", "a" * 64),
    )
    monkeypatch.setattr(
        client, "fetch_scope_exclusions_via_api",
        lambda _handle: H1ScopeExclusionsSnapshot(handle, (), "b" * 64),
    )

    for origin in ("https://app.faraday.ai", "https://api.faraday.ai"):
        preview = fetch_h1_active_snapshot(
            client, handle=handle, target_url=origin + "/",
        )
        assert preview.report_prohibitions == (
            H1ReportProhibition("OTHER", bucket.asset_identifier, bucket.instruction),
            H1ReportProhibition("OTHER", support.asset_identifier, support.instruction),
        )
        assert preview.dto == scope
        assert preview.report_hold is True
        assert preview.automatic_report_eligible is False
        assert preview.automatic_submission_eligible is False
        assert not preview._path_scope.resolve("https://faraday.ai/").allowed
        assert not preview._path_scope.resolve("https://faraday.atlassian.net/").allowed

        envelope = AuthorizationEnvelope(
            envelope_id="c" * 32,
            researcher_identity="owned researcher",
            target_handle=handle,
            authorized_origins=[origin],
            authorization_basis=f"Reviewed current policy and scope {preview.required_basis_marker}",
            disclosure_attestation=True,
            allowed_workflows=["derived_artifact_revocation_v1"],
        )
        envelope.sign()
        admission = preview.admit(envelope)
        assert admission.allows(origin + "/owned")
        assert not admission.allows("https://faraday.ai/")
        assert not admission.allows("https://faraday.atlassian.net/")

    for index, changed in (
        (0, H1ScopeElement(bucket.asset_identifier, "OTHER", False, "Changed instruction")),
        (0, H1ScopeElement("s3://different-bucket", "OTHER", False, bucket.instruction)),
        (1, H1ScopeElement(support.asset_identifier, "OTHER", False, "Changed instruction")),
        (1, H1ScopeElement("Support Live Chats", "OTHER", False, support.instruction)),
    ):
        original = scope.out_of_scope[index]
        scope.out_of_scope[index] = changed
        with pytest.raises(H1ActiveAdmissionError, match="unmodeled_scope_exclusion"):
            fetch_h1_active_snapshot(
                client, handle=handle, target_url="https://app.faraday.ai/",
            )
        scope.out_of_scope[index] = original

    scope.out_of_scope.append(H1ScopeElement(
        "https://api.faraday.ai/private", "OTHER", False, None,
    ))
    with pytest.raises(H1ActiveAdmissionError, match="unmodeled_scope_exclusion"):
        fetch_h1_active_snapshot(client, handle=handle, target_url="https://app.faraday.ai/")
    scope.out_of_scope.pop()

    scope.out_of_scope.append(H1ScopeElement(
        bucket.asset_identifier, bucket.asset_type, True, bucket.instruction,
    ))
    with pytest.raises(H1ActiveAdmissionError, match="unmodeled_scope_exclusion"):
        fetch_h1_active_snapshot(client, handle=handle, target_url="https://app.faraday.ai/")


def test_doppler_reviewed_disjoint_other_url_preserves_scope_and_admits_web(monkeypatch):
    handle = "doppler"
    excluded = H1ScopeElement(
        "https://github.com/DopplerHQ/awesome-bots", "OTHER", False,
        "This is a public collection of resources maintained by the community.",
    )
    scope = H1ScopeDTO(
        handle=handle,
        in_scope=[
            H1ScopeElement(host, "URL", True, None)
            for host in (
                "dashboard.doppler.com", "api.doppler.com", "share.doppler.com",
            )
        ],
        out_of_scope=[excluded],
    )
    client = _client(monkeypatch, scope=scope)
    monkeypatch.setattr(
        client, "fetch_program_via_api",
        lambda _handle: H1ProgramSnapshot(handle, "Three owned accounts", "open", "a" * 64),
    )
    monkeypatch.setattr(
        client, "fetch_scope_exclusions_via_api",
        lambda _handle: H1ScopeExclusionsSnapshot(handle, (), "b" * 64),
    )

    for host in ("dashboard.doppler.com", "api.doppler.com", "share.doppler.com"):
        origin = "https://" + host
        preview = fetch_h1_active_snapshot(
            client, handle=handle, target_url=origin + "/",
        )
        assert preview.dto == scope
        assert preview.scope.has_unmodeled_exclusions
        assert preview.report_prohibitions == ()
        assert preview._path_scope.resolve(excluded.asset_identifier).allowed is False
        old_marker = "h1_active_review_sha256:" + _digest({
            "schema_version": 4,
            "native_host_only_url_interpretation": "pathless_url_to_exact_http_origin",
            "handle": handle,
            "target_origin": origin,
            "scope_digest": preview.scope.digest,
            "program_digest": preview.program.digest,
            "exclusions_digest": preview.exclusions.digest,
            "report_prohibitions": [],
            "report_category_exclusions": [],
            "automatic_report_eligible": False,
            "automatic_submission_eligible": False,
        })
        assert old_marker != preview.required_basis_marker
        envelope = AuthorizationEnvelope(
            envelope_id="d" * 32,
            researcher_identity="owned researcher",
            target_handle=handle,
            authorized_origins=[origin],
            authorization_basis=f"Reviewed current policy and scope {preview.required_basis_marker}",
            disclosure_attestation=True,
            allowed_workflows=["derived_artifact_one_use_v1"],
        )
        envelope.sign()
        admission = preview.admit(envelope)
        assert admission.allows(origin + "/owned")
        assert not admission.allows(excluded.asset_identifier)
        envelope.authorization_basis = f"Reviewed previous compiler {old_marker}"
        envelope.sign()
        with pytest.raises(H1ActiveAdmissionError, match="review_not_authorized"):
            preview.admit(envelope)

    for changed in (
        H1ScopeElement(excluded.asset_identifier, "OTHER", False, "Changed instruction"),
        H1ScopeElement(excluded.asset_identifier, "OTHER", False,
                       "Excludes dashboard.doppler.com too"),
        H1ScopeElement(excluded.asset_identifier + "/", "OTHER", False,
                       excluded.instruction),
        H1ScopeElement("https://dashboard.doppler.com/private", "OTHER", False,
                       excluded.instruction),
        H1ScopeElement(excluded.asset_identifier, "OTHER", True,
                       excluded.instruction),
    ):
        scope.out_of_scope[0] = changed
        with pytest.raises(H1ActiveAdmissionError, match="unmodeled_scope_exclusion"):
            fetch_h1_active_snapshot(
                client, handle=handle, target_url="https://dashboard.doppler.com/",
            )
    scope.out_of_scope[0] = excluded

    for overlapping_grant in (
        H1ScopeElement("github.com", "URL", True, None),
        H1ScopeElement("*.github.com", "WILDCARD", True, None),
        H1ScopeElement("192.0.2.0/24", "CIDR", True, None),
    ):
        scope.in_scope.append(overlapping_grant)
        with pytest.raises(H1ActiveAdmissionError, match="unmodeled_scope_exclusion"):
            fetch_h1_active_snapshot(
                client, handle=handle, target_url="https://dashboard.doppler.com/",
            )
        scope.in_scope.pop()


def _airtable_web_client(monkeypatch, *, handle="airtable"):
    scope = H1ScopeDTO(
        handle=handle,
        in_scope=[
            H1ScopeElement("staging.airtable.com", "URL", True, None),
            H1ScopeElement("*.staging.airtable.com", "WILDCARD", True, None),
            H1ScopeElement("api-staging.airtable.com", "URL", True, None),
        ],
        out_of_scope=[
            H1ScopeElement(
                f"Airtable {platform} app", "OTHER", False,
                f"The Airtable {platform} app is available for download at: "
                "https://staging.airtable.com/downloads",
            )
            for platform in ("macOS", "Windows")
        ] + [
            H1ScopeElement(host, "URL", False, "")
            for host in (
                "airtable.com", "dl.airtable.com", "dl.getforma.com",
                "blog.airtable.com", "support.airtable.com",
                "guide.airtable.com", "community.airtable.com",
            )
        ],
    )
    client = _client(
        monkeypatch, scope=scope,
        program=H1ProgramSnapshot(handle, "Staging web only; no desktop apps", "open", "a" * 64),
        exclusions=H1ScopeExclusionsSnapshot(handle, (), "b" * 64),
    )
    return client, scope


def test_airtable_exact_desktop_exclusions_preserve_web_and_native_boundaries(monkeypatch):
    from core.bounty.h1_active_admission import _review_digest

    client, scope = _airtable_web_client(monkeypatch)
    origin = "https://staging.airtable.com"
    preview = fetch_h1_active_snapshot(client, handle="airtable", target_url=origin + "/")
    assert preview.dto == scope
    assert preview.scope.has_unmodeled_exclusions
    assert [item.source_asset_type for item in preview.scope.assets if " app" in item.asset_identifier] == [
        "OTHER", "OTHER",
    ]
    assert preview.report_prohibitions == ()
    assert not preview.report_hold
    assert not preview.automatic_report_eligible
    assert not preview.automatic_submission_eligible
    old_marker = "h1_active_review_sha256:" + _review_digest(
        origin=origin, scope=preview.scope, program=preview.program,
        exclusions=preview.exclusions, report_prohibitions=(),
        report_category_exclusions=(),
    )
    assert old_marker != preview.required_basis_marker
    envelope = AuthorizationEnvelope(
        envelope_id="e" * 32, researcher_identity="owned researcher",
        target_handle="airtable", authorized_origins=[origin],
        authorization_basis=f"Reviewed staging web {preview.required_basis_marker}",
        disclosure_attestation=True, allowed_workflows=["derived_artifact_revocation_v1"],
    )
    envelope.sign()
    admission = preview.admit(envelope)
    assert admission.allows(origin + "/owned-base/owned-interface")
    for host in (
        "airtable.com", "dl.airtable.com", "dl.getforma.com",
        "blog.airtable.com", "support.airtable.com", "guide.airtable.com",
        "community.airtable.com",
    ):
        assert not admission.allows(f"https://{host}/owned")
        assert not preview._path_scope.resolve(f"https://{host}/owned").allowed
    for url in (
        "airtable://owned", "file:///Applications/Airtable.app",
        "http://staging.airtable.com/", "https://staging.airtable.com:8443/",
        "https://third-party.staging.airtable.com/", "https://api-staging.airtable.com/",
    ):
        assert not admission.allows(url), url
    envelope.authorization_basis = f"Reviewed previous compiler {old_marker}"
    envelope.sign()
    with pytest.raises(H1ActiveAdmissionError, match="review_not_authorized"):
        preview.admit(envelope)


@pytest.mark.parametrize("index,field,value", [
    (0, "asset_identifier", "Airtable macOS application"),
    (1, "asset_identifier", "Airtable Windows app and staging API"),
    (0, "instruction", "The staging /downloads web path is excluded"),
    (1, "instruction", "The staging /private web path is excluded"),
    (0, "instruction", None),
    (1, "instruction", "Changed instruction"),
    (0, "asset_type", "API"),
    (1, "eligible_for_bounty", True),
])
def test_airtable_native_app_interpretation_rejects_record_drift(monkeypatch, index, field, value):
    client, scope = _airtable_web_client(monkeypatch)
    reviewed = fetch_h1_active_snapshot(
        client, handle="airtable", target_url="https://staging.airtable.com/",
    )
    setattr(scope.out_of_scope[index], field, value)
    with pytest.raises(H1ActiveAdmissionError, match="unmodeled_scope_exclusion"):
        recheck_h1_active_snapshot(client, reviewed)


@pytest.mark.parametrize("target", [
    "https://api-staging.airtable.com/", "https://other.staging.airtable.com/",
    "http://staging.airtable.com/", "https://staging.airtable.com:8443/",
])
def test_airtable_native_app_interpretation_is_exact_origin_only(monkeypatch, target):
    client, _ = _airtable_web_client(monkeypatch)
    with pytest.raises(H1ActiveAdmissionError, match="unmodeled_scope_exclusion"):
        fetch_h1_active_snapshot(client, handle="airtable", target_url=target)


@pytest.mark.parametrize("extra,reason", [
    (H1ScopeElement("Unknown service", "OTHER", False, None), "unmodeled_scope_exclusion"),
    (H1ScopeElement("https://staging.airtable.com/downloads", "URL", False, None),
     "native_path_scope_unsupported"),
])
def test_airtable_app_classification_does_not_drop_other_exclusions(monkeypatch, extra, reason):
    client, scope = _airtable_web_client(monkeypatch)
    scope.out_of_scope.append(extra)
    with pytest.raises(H1ActiveAdmissionError, match=reason):
        fetch_h1_active_snapshot(client, handle="airtable", target_url="https://staging.airtable.com/")


def test_airtable_app_classification_requires_matching_program_and_current_policy(monkeypatch):
    client, _ = _airtable_web_client(monkeypatch, handle="other-program")
    with pytest.raises(H1ActiveAdmissionError, match="unmodeled_scope_exclusion"):
        fetch_h1_active_snapshot(client, handle="other-program", target_url="https://staging.airtable.com/")
    client, _ = _airtable_web_client(monkeypatch)
    reviewed = fetch_h1_active_snapshot(
        client, handle="airtable", target_url="https://staging.airtable.com/",
    )
    monkeypatch.setattr(client, "fetch_program_via_api", lambda _handle: H1ProgramSnapshot(
        "airtable", "Changed policy", "open", "c" * 64,
    ))
    with pytest.raises(H1ActiveAdmissionError, match="review_drift"):
        recheck_h1_active_snapshot(client, reviewed)


def test_review_marker_binds_policy_scope_exclusions_and_origin(monkeypatch):
    client = _client(monkeypatch)
    first = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    envelope = _envelope(first.required_basis_marker)

    monkeypatch.setattr(client, "fetch_program_via_api", lambda _handle: _program(policy="Changed"))
    changed = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    assert first.review_digest != changed.review_digest
    with pytest.raises(H1ActiveAdmissionError, match="review_drift"):
        changed.admit(_envelope(changed.required_basis_marker),
                      expected_review_digest=first.review_digest)
    with pytest.raises(H1ActiveAdmissionError, match="not_authorized"):
        changed.admit(envelope)
    assert fetch_h1_active_snapshot(
        client, handle=HANDLE, target_url=ORIGIN + "/other"
    ).review_digest == changed.review_digest
    assert fetch_h1_active_snapshot(
        client, handle=HANDLE, target_url="https://app.example.test:8443/dashboard"
    ).review_digest != changed.review_digest


@pytest.mark.parametrize("change", ["policy", "scope", "exclusions"])
def test_active_phase_recheck_refuses_changed_review(monkeypatch, change):
    client = _client(monkeypatch)
    reviewed = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    assert recheck_h1_active_snapshot(client, reviewed).review_digest == reviewed.review_digest

    if change == "policy":
        monkeypatch.setattr(
            client, "fetch_program_via_api",
            lambda _handle: _program(policy="Changed conduct"),
        )
    elif change == "scope":
        monkeypatch.setattr(
            client, "fetch_via_api",
            lambda _handle: _scope(extra=[
                H1ScopeElement("other.example.test", "Domain", True, None),
            ]),
        )
    else:
        monkeypatch.setattr(
            client, "fetch_scope_exclusions_via_api",
            lambda _handle: H1ScopeExclusionsSnapshot(
                HANDLE, (), "f" * 64,
            ),
        )
    with pytest.raises(H1ActiveAdmissionError, match="h1_active_review_drift"):
        recheck_h1_active_snapshot(client, reviewed)


def test_active_phase_recheck_refuses_api_failure(monkeypatch):
    client = _client(monkeypatch)
    reviewed = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)

    def unavailable(_handle):
        raise ValueError("synthetic API failure")

    monkeypatch.setattr(client, "fetch_scope_exclusions_via_api", unavailable)
    with pytest.raises(H1ActiveAdmissionError, match="h1_active_snapshot_unavailable"):
        recheck_h1_active_snapshot(client, reviewed)


@pytest.mark.parametrize("scope,program,exclusions,reason", [
    (_scope(bounty=False), None, None, "not_bounty_eligible"),
    (H1ScopeDTO(handle=HANDLE, in_scope=[
        H1ScopeElement("app.example.test", "Url", False, "Application asset")
    ]), None, None, "native_path_scope_unsupported"),
    (_scope(extra=[H1ScopeElement("https://app.example.test/private", "Url", True, None)]),
     None, None, "native_path_scope_unsupported"),
    (_scope(denied=[H1ScopeElement("https://app.example.test/private", "Url", False, None)]),
     None, None, "native_path_scope_unsupported"),
    (_scope(denied=[H1ScopeElement("opaque-api", "Api", False, None)]),
     None, None, "unmodeled_scope_exclusion"),
    (None, _program(state="closed"), None, "program_closed"),
    (None, None, _exclusions(H1ScopeExclusion("1", None, "Out of bounty", None, None)),
     "report_category_exclusion_invalid"),
    (None, None, _exclusions(H1ScopeExclusion("1", " ", "Out of bounty", None, None)),
     "report_category_exclusion_invalid"),
    (None, None, _exclusions(H1ScopeExclusion("1", "export", None, None, None),
                             H1ScopeExclusion("1", "billing", None, None, None)),
     "report_category_exclusion_invalid"),
])
def test_active_snapshot_refuses_unsupported_authority_before_target_traffic(
    monkeypatch, scope, program, exclusions, reason
):
    client = _client(monkeypatch, scope=scope, program=program, exclusions=exclusions)
    with pytest.raises(H1ActiveAdmissionError, match=reason):
        fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)


def test_active_review_rejects_missing_marker_wrong_program_and_unsigned(monkeypatch):
    preview = fetch_h1_active_snapshot(_client(monkeypatch), handle=HANDLE, target_url=TARGET)
    envelope = _envelope("unrelated-marker")
    with pytest.raises(H1ActiveAdmissionError, match="not_authorized"):
        preview.admit(envelope)
    envelope = _envelope(preview.required_basis_marker)
    envelope.target_handle = "other"
    envelope.sign()
    with pytest.raises(H1ActiveAdmissionError, match="not_authorized"):
        preview.admit(envelope)
    envelope = _envelope(preview.required_basis_marker)
    envelope.attestation_signature = ""
    with pytest.raises(H1ActiveAdmissionError, match="not_authorized"):
        preview.admit(envelope)
