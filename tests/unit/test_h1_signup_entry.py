"""Current H1 policy and a signed envelope precede bounded entry reads."""

from __future__ import annotations

import hashlib

import pytest
from fastapi import HTTPException

from core.behavior.normalize import stable_hash
from core.bounty.h1_client import (
    H1ProgramSnapshot, H1ScopeDTO, H1ScopeElement,
    H1ScopeExclusionsSnapshot, HackerOneClient,
)
from core.foundry.authorization import create_envelope, save_envelope
from core.server.routers import h1_signup_entry as entry


URL = "https://entry.example.test/"
HANDLE = "entry_pilot"
USERNAME = "owned_researcher"
POLICY = (
    f"Staging Access: Sign up at {URL} with your HackerOne alias.\n"
    "Use a unique header (X-Bug-Bounty:HackerOne-username) in requests."
)
ROOT_POLICY = (
    "# ** Register all test accounts using your "
    "`<username>+x@wearehackerone.com` address. **\n"
    "* Register all accounts using your "
    "`<username>+x@wearehackerone.com` address.\n"
    "* Please keep account creation for this program to no more than 3 accounts."
)


@pytest.fixture(autouse=True)
def _isolated_authorizations(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authz"))
    entry._PACERS.clear()
    entry._OBSERVATIONS.clear()


def _h1(
    monkeypatch, *, policy: str = POLICY, scope: bool = True,
    scope_domain: str = "entry.example.test", scope_asset_type: str = "Domain",
    scope_instruction: str = "", out_of_scope: list[H1ScopeElement] | None = None,
):
    monkeypatch.setattr(
        HackerOneClient, "credential_username", lambda _self: USERNAME,
    )
    monkeypatch.setattr(
        HackerOneClient, "fetch_program_via_api",
        lambda _self, _handle: H1ProgramSnapshot(
            HANDLE, policy, "open", hashlib.sha256(policy.encode()).hexdigest(),
        ),
    )
    monkeypatch.setattr(
        HackerOneClient, "fetch_via_api",
        lambda _self, _handle: H1ScopeDTO(
            HANDLE,
            in_scope=(
                [H1ScopeElement(scope_domain, scope_asset_type, True, scope_instruction)]
                if scope else []
            ),
            out_of_scope=out_of_scope or [],
        ),
    )
    monkeypatch.setattr(
        HackerOneClient, "fetch_scope_exclusions_via_api",
        lambda _self, _handle: H1ScopeExclusionsSnapshot(
            HANDLE, (), "b" * 64,
        ),
    )


def _envelope(review: dict, *, max_accounts: int = 2):
    return create_envelope(
        researcher_identity=USERNAME, target_handle=HANDLE,
        authorized_origins=[URL.rstrip("/")],
        authorization_basis=f"{review['review_marker']} {review['review_ref']}",
        allowed_workflows=[review["workflow"]],
        disclosure_attestation=True, max_accounts_per_service=max_accounts,
    )


class _Response:
    def __init__(self, status=200, *, html=b"", location=None):
        self.status_code = status
        self.headers = {"content-type": "text/html"}
        if location is not None:
            self.headers["location"] = location
        self.html = html

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def iter_bytes(self, *, chunk_size):
        for at in range(0, len(self.html), chunk_size):
            yield self.html[at:at + chunk_size]


class _Transport:
    def __init__(self, *responses):
        self.responses = iter(responses)
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def stream(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return next(self.responses)


@pytest.mark.asyncio
async def test_review_and_observe_send_one_attributed_get(monkeypatch):
    _h1(monkeypatch)
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL,
        ), _=True,
    )
    assert review["attribution_header"] == "X-Bug-Bounty"
    assert review["review_mode"] == "policy_named_signup_url"
    assert review["review_ref"] == stable_hash("h1_signup_entry_review", {
        "handle": HANDLE,
        "target_url": URL,
        "review_digest": review["review_marker"].rsplit(":", 1)[1],
        "researcher_identity": USERNAME,
        "attribution_header": "X-Bug-Bounty",
        "attribution_value": f"HackerOne-{USERNAME}",
    })
    assert review["researcher_identity"] == USERNAME
    assert review["native_signup_supported"] is False
    assert review["native_signup_unavailable_reason"] == "per_request_header_required"
    envelope = _envelope(review)
    transport = _Transport(_Response(html=(
        b'<a href="/signup?invite=secret">join</a>'
        b'<form action="/register"><input name="password"></form>'
        b'<a href="https://evil.test/signup">leave</a>'
    )))
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    observed = await entry.observe_h1_signup_entry_endpoint(
        entry.SignupEntryObserveRequest(
            h1_program_handle=HANDLE, target_url=URL,
            envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
        ), _=True,
    )
    assert observed["target_requests_sent"] == 1
    assert observed["response_status"] == 200
    assert observed["observation_status"] == "html_entry_observed"
    assert observed["candidate_urls"] == [
        {"source": "link", "url": URL + "signup", "query_or_fragment_removed": True},
        {"source": "form", "url": URL + "register", "query_or_fragment_removed": False},
    ]
    assert len(transport.calls) == 1
    method, url, kwargs = transport.calls[0]
    assert method == "GET" and url == URL
    assert kwargs["follow_redirects"] is False
    assert kwargs["headers"]["X-Bug-Bounty"] == f"HackerOne-{USERNAME}"
    assert "secret" not in repr(observed)


@pytest.mark.asyncio
async def test_review_refuses_policy_url_or_header_format_drift(monkeypatch):
    for policy in (
        "Sign up at https://other.example.test/",
        f"Sign up at {URL}. X-Bug-Bounty: unknown-format",
    ):
        _h1(monkeypatch, policy=policy)
        with pytest.raises(HTTPException) as refused:
            await entry.review_h1_signup_entry_endpoint(
                entry.SignupEntryReviewRequest(
                    h1_program_handle=HANDLE, target_url=URL,
                ), _=True,
            )
        assert refused.value.status_code == 409


@pytest.mark.asyncio
async def test_accountless_entry_observation_rejects_persona_recipe_authority(
    monkeypatch,
):
    _h1(monkeypatch)
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL,
        ), _=True,
    )
    envelope = _envelope(review)
    envelope.signup_recipe_ids_by_origin_and_persona = {
        URL.rstrip("/"): {"a" * 32: "b" * 32},
    }
    save_envelope(envelope)
    transport = _Transport(_Response(html=b"<a href='/signup'>join</a>"))
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    with pytest.raises(HTTPException, match="h1_signup_entry_envelope_invalid"):
        await entry.observe_h1_signup_entry_endpoint(
            entry.SignupEntryObserveRequest(
                h1_program_handle=HANDLE, target_url=URL,
                envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
            ), _=True,
        )
    assert transport.calls == []


@pytest.mark.asyncio
async def test_scope_admitted_root_observes_registration_candidate_without_post(monkeypatch):
    _h1(
        monkeypatch, policy=ROOT_POLICY, scope_domain="entry.example.test",
        scope_asset_type="URL",
    )
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL,
        ), _=True,
    )
    assert review["review_mode"] == "scope_admitted_origin_root"
    assert review["target_url"] == URL
    assert review["attribution_header"] == "X-HackerOne-Research"
    assert review["review_ref"] == stable_hash("h1_signup_entry_review", {
        "handle": HANDLE,
        "target_url": URL,
        "review_digest": review["review_marker"].rsplit(":", 1)[1],
        "researcher_identity": USERNAME,
        "attribution_header": "X-HackerOne-Research",
        "attribution_value": USERNAME,
        "review_mode": "scope_admitted_origin_root",
    })
    envelope = _envelope(review)
    transport = _Transport(_Response(html=b'<a href="/signup">Register</a>'))
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    observed = await entry.observe_h1_signup_entry_endpoint(
        entry.SignupEntryObserveRequest(
            h1_program_handle=HANDLE, target_url=URL,
            envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
        ), _=True,
    )
    assert observed["review_mode"] == "scope_admitted_origin_root"
    assert observed["target_requests_sent"] == 1
    assert observed["candidate_urls"] == [{
        "source": "link", "url": URL + "signup",
        "query_or_fragment_removed": False,
    }]
    assert len(transport.calls) == 1
    assert transport.calls[0][0:2] == ("GET", URL)
    assert transport.calls[0][2]["headers"]["X-HackerOne-Research"] == USERNAME


@pytest.mark.asyncio
@pytest.mark.parametrize(("policy", "target_url", "scope"), [
    ("Register accounts using your own email. No more than 3 accounts.", URL, True),
    (ROOT_POLICY.replace("no more than 3", "no more than 4"), URL, True),
    (ROOT_POLICY, URL + "signup", True),
    (ROOT_POLICY, URL.rstrip("/"), True),
    (ROOT_POLICY, "http://entry.example.test/", True),
    (ROOT_POLICY, URL + "?next=signup", True),
    (ROOT_POLICY, URL, False),
    (
        ROOT_POLICY + "\nSign up at https://signup.other.test/.",
        URL, True,
    ),
])
async def test_scope_root_refuses_missing_policy_or_scope_basis(
    monkeypatch, policy, target_url, scope,
):
    _h1(
        monkeypatch, policy=policy, scope=scope,
        scope_asset_type="URL",
    )
    with pytest.raises(HTTPException) as refused:
        await entry.review_h1_signup_entry_endpoint(
            entry.SignupEntryReviewRequest(
                h1_program_handle=HANDLE, target_url=target_url,
            ), _=True,
        )
    assert refused.value.status_code == 409


@pytest.mark.asyncio
async def test_scope_root_observe_refuses_policy_drift_before_get(monkeypatch):
    _h1(
        monkeypatch, policy=ROOT_POLICY,
        scope_asset_type="URL",
    )
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL,
        ), _=True,
    )
    envelope = _envelope(review)
    transport = _Transport(_Response())
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    _h1(
        monkeypatch,
        policy=ROOT_POLICY.replace("no more than 3", "no more than 4"),
        scope_asset_type="URL",
    )
    with pytest.raises(HTTPException) as refused:
        await entry.observe_h1_signup_entry_endpoint(
            entry.SignupEntryObserveRequest(
                h1_program_handle=HANDLE, target_url=URL,
                envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
            ), _=True,
        )
    assert refused.value.status_code == 409
    assert transport.calls == []


@pytest.mark.asyncio
async def test_observe_refuses_changed_review_and_scope_before_target(monkeypatch):
    _h1(monkeypatch)
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL,
        ), _=True,
    )
    envelope = _envelope(review)
    transport = _Transport(_Response())
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    _h1(monkeypatch, policy=POLICY + " Policy updated.")
    with pytest.raises(HTTPException) as refused:
        await entry.observe_h1_signup_entry_endpoint(
            entry.SignupEntryObserveRequest(
                h1_program_handle=HANDLE, target_url=URL,
                envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
            ), _=True,
        )
    assert refused.value.status_code == 409
    assert not transport.calls
    _h1(monkeypatch, scope=False)
    with pytest.raises(HTTPException) as out_scope:
        await entry.review_h1_signup_entry_endpoint(
            entry.SignupEntryReviewRequest(
                h1_program_handle=HANDLE, target_url=URL,
            ), _=True,
        )
    assert out_scope.value.status_code == 409


@pytest.mark.asyncio
async def test_no_required_bug_bounty_header_uses_existing_research_header(monkeypatch):
    _h1(monkeypatch, policy=f"Sign up at {URL} with your owned alias.")
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL,
        ), _=True,
    )
    assert review["attribution_header"] == "X-HackerOne-Research"
    assert review["native_signup_supported"] is True
    assert review["native_signup_unavailable_reason"] is None


@pytest.mark.asyncio
async def test_advisory_header_does_not_block_native_signup(monkeypatch):
    _h1(monkeypatch, policy=(
        f"Sign up at {URL}. You may use "
        "X-Bug-Bounty:HackerOne-username in requests."
    ))
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL,
        ), _=True,
    )
    assert review["attribution_header"] == "X-Bug-Bounty"
    assert review["native_signup_supported"] is True
    assert review["native_signup_unavailable_reason"] is None


@pytest.mark.asyncio
async def test_production_only_header_does_not_block_uat_native_signup(monkeypatch):
    uat_url = "https://uat.entry.example.test/"
    _h1(
        monkeypatch,
        policy=(
            f"Sign up at {uat_url}. For production requests, use "
            "X-Bug-Bounty:HackerOne-username."
        ),
        scope_domain="uat.entry.example.test",
    )
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=uat_url,
        ), _=True,
    )
    assert review["attribution_header"] == "X-Bug-Bounty"
    assert review["native_signup_supported"] is True
    assert review["native_signup_unavailable_reason"] is None


@pytest.mark.asyncio
async def test_same_origin_redirect_is_attributed_and_query_is_not_returned(monkeypatch):
    _h1(monkeypatch)
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL,
        ), _=True,
    )
    envelope = _envelope(review)
    transport = _Transport(
        _Response(status=302, location="/dashboard/ABCD1234?token=private"),
        _Response(html=b'<form action="/signup?invite=secret"></form>'),
    )
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    sleeps = []
    monkeypatch.setattr(entry.time, "sleep", sleeps.append)
    result = await entry.observe_h1_signup_entry_endpoint(
        entry.SignupEntryObserveRequest(
            h1_program_handle=HANDLE, target_url=URL,
            envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
        ), _=True,
    )
    assert result["candidate_urls"] == [{
        "source": "form", "url": URL + "signup",
        "query_or_fragment_removed": True,
    }]
    assert result["observation_status"] == "html_entry_observed"
    assert result["entry_response_status"] == 302
    assert result["response_status"] == 200
    assert result["redirects_followed"] == 1
    assert result["target_requests_sent"] == 2
    assert [call[1] for call in transport.calls] == [
        URL, URL + "dashboard/ABCD1234?token=private",
    ]
    assert all(
        call[0] == "GET" and call[2]["follow_redirects"] is False
        and call[2]["headers"]["X-Bug-Bounty"] == f"HackerOne-{USERNAME}"
        for call in transport.calls
    )
    assert sleeps == [1.0]
    assert not any(secret in repr(result) for secret in ("secret", "private", "ABCD1234"))


@pytest.mark.asyncio
async def test_redirect_rejection_classifies_without_exposing_destination(monkeypatch):
    _h1(monkeypatch)
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL,
        ), _=True,
    )
    envelope = _envelope(review)
    for location, disposition in (
        ("https://other.example.test/signup?token=private", "other_origin"),
        ("", "invalid_location"),
    ):
        transport = _Transport(_Response(status=302, location=location))
        monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
        result = await entry.observe_h1_signup_entry_endpoint(
            entry.SignupEntryObserveRequest(
                h1_program_handle=HANDLE, target_url=URL,
                envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
            ), _=True,
        )
        assert result["redirect_disposition"] == disposition
        assert result["observation_status"] == "redirect_refused"
        assert result["target_requests_sent"] == 1
        assert result["redirects_followed"] == 0
        assert result["candidate_urls"] == []
        assert "private" not in repr(result)
        assert len(transport.calls) == 1


@pytest.mark.asyncio
async def test_same_origin_redirect_outside_current_admission_is_not_followed(monkeypatch):
    _h1(monkeypatch)
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL,
        ), _=True,
    )
    envelope = _envelope(review)
    transport = _Transport(_Response(
        status=302, location="/dashboard/ABCD1234?invite=private",
    ))
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    monkeypatch.setattr(
        entry.H1ActiveAdmission, "allows", lambda _self, url: url == URL,
    )
    result = await entry.observe_h1_signup_entry_endpoint(
        entry.SignupEntryObserveRequest(
            h1_program_handle=HANDLE, target_url=URL,
            envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
        ), _=True,
    )
    assert result["candidate_urls"] == []
    assert result["redirect_disposition"] == "outside_admitted_scope"
    assert result["observation_status"] == "redirect_refused"
    assert result["target_requests_sent"] == 1
    assert "private" not in repr(result)
    assert len(transport.calls) == 1


@pytest.mark.asyncio
async def test_redirect_hop_cap_sends_only_three_requests(monkeypatch):
    _h1(monkeypatch)
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL,
        ), _=True,
    )
    envelope = _envelope(review)
    transport = _Transport(
        _Response(status=302, location="/step-one"),
        _Response(status=302, location="/step-two"),
        _Response(status=302, location="/step-three?token=private"),
    )
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    sleeps = []
    monkeypatch.setattr(entry.time, "sleep", sleeps.append)
    result = await entry.observe_h1_signup_entry_endpoint(
        entry.SignupEntryObserveRequest(
            h1_program_handle=HANDLE, target_url=URL,
            envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
        ), _=True,
    )
    assert result["observation_status"] == "redirect_limit_reached"
    assert result["redirect_disposition"] == "hop_limit"
    assert result["target_requests_sent"] == 3
    assert result["redirects_followed"] == 2
    assert [call[1] for call in transport.calls] == [
        URL, URL + "step-one", URL + "step-two",
    ]
    assert all(
        call[2]["headers"]["X-Bug-Bounty"] == f"HackerOne-{USERNAME}"
        and call[2]["follow_redirects"] is False
        for call in transport.calls
    )
    assert sleeps == [1.0, 1.0]
    assert "private" not in repr(result)


@pytest.mark.asyncio
async def test_large_server_rendered_entry_retains_signup_link(monkeypatch):
    _h1(monkeypatch)
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL,
        ), _=True,
    )
    envelope = _envelope(review)
    html = b'<script type="application/json">' + b" " * (256 * 1024)
    html += b'</script><a href="/signup">Create account</a>'
    transport = _Transport(_Response(html=html))
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    result = await entry.observe_h1_signup_entry_endpoint(
        entry.SignupEntryObserveRequest(
            h1_program_handle=HANDLE, target_url=URL,
            envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
        ), _=True,
    )
    assert result["observation_status"] == "html_entry_observed"
    assert result["eligible_signup_urls"] == [URL + "signup"]
    assert result["document_bytes"] == len(html)
    assert result["document_sha256"] == hashlib.sha256(html).hexdigest()
    assert result["account_creation_authority"] is False
    assert len(transport.calls) == 1


@pytest.mark.asyncio
async def test_over_limit_body_is_refused_without_parsing(monkeypatch):
    _h1(monkeypatch)
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL,
        ), _=True,
    )
    envelope = _envelope(review)
    transport = _Transport(_Response(
        html=b'<a href="/signup">start</a>' + b"x" * entry._BODY_LIMIT,
    ))
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    result = await entry.observe_h1_signup_entry_endpoint(
        entry.SignupEntryObserveRequest(
            h1_program_handle=HANDLE, target_url=URL,
            envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
        ), _=True,
    )
    assert result["observation_status"] == "body_limit_refused"
    assert result["candidate_urls"] == []
    assert len(transport.calls) == 1


def test_routes_are_mounted():
    from core.server.api import app

    paths = app.openapi()["paths"]
    assert "/v1/foundry/h1-signup-entry/review" in paths
    assert "/v1/foundry/h1-signup-entry/observe" in paths
    assert "/v1/foundry/h1-signup-entry/resources/review" in paths
    assert "/v1/foundry/h1-signup-entry/resources/observe-modules" in paths


async def _root_discovery(monkeypatch, *, policy="Test only the in-scope staging service.", html=None):
    _h1(monkeypatch, policy=policy)
    request = entry.SignupEntryReviewRequest(
        h1_program_handle=HANDLE, target_url=URL, discovery_only=True,
    )
    review = await entry.review_h1_signup_entry_endpoint(request, _=True)
    envelope = _envelope(review, max_accounts=0)
    transport = _Transport(_Response(html=html or b'<a href="/signup">Create an account</a>'))
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    observed = await entry.observe_h1_signup_entry_endpoint(
        entry.SignupEntryObserveRequest(
            **request.model_dump(), envelope_id=envelope.envelope_id,
            review_ref=review["review_ref"],
        ), _=True,
    )
    return review, envelope, observed, transport


async def _resource_observation(monkeypatch, *, html=None, denied=()):
    _h1(monkeypatch, scope_domain="*.example.test", scope_asset_type="Wildcard", out_of_scope=list(denied))
    review = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(h1_program_handle=HANDLE, target_url=URL), _=True,
    )
    envelope = _envelope(review, max_accounts=0)
    transport = _Transport(_Response(html=html or (
        b'<script src="https://static.example.test/app.js?v=1"></script>'
        b'<script src="https://external.test/vendor.js"></script>'
    )))
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    observed = await entry.observe_h1_signup_entry_endpoint(
        entry.SignupEntryObserveRequest(
            h1_program_handle=HANDLE, target_url=URL,
            envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
        ), _=True,
    )
    return review, observed, transport


def _resource_request(observed, resources=None):
    return entry.SignupResourceReviewRequest(
        h1_program_handle=HANDLE, source_observation_ref=observed["observation_ref"],
        resources=resources or [{
            key: value for key, value in observed["resource_candidates"][0].items()
            if key != "scope_eligible"
        }],
    )


@pytest.mark.asyncio
async def test_resource_declarations_require_current_scope_review_without_target_reads(monkeypatch):
    review, observed, transport = await _resource_observation(monkeypatch)
    assert observed["source_url"] == URL
    assert [item["scope_eligible"] for item in observed["resource_candidates"]] == [True, False]
    result = await entry.review_h1_signup_resources_endpoint(_resource_request(observed), _=True)
    manifest = result["native_resource_manifest"]
    assert manifest["source_url"] == URL
    assert manifest["h1_review_marker"] == review["review_marker"]
    assert manifest["document_sha256"] == observed["document_sha256"]
    assert result["native_resource_manifest_digest"].startswith("h1_native_resource_sha256:")
    assert result["account_creation_authority"] is False
    assert len(transport.calls) == 1
    external = observed["resource_candidates"][1].copy()
    external.pop("scope_eligible")
    with pytest.raises(HTTPException, match="outside_scope"):
        await entry.review_h1_signup_resources_endpoint(_resource_request(observed, [external]), _=True)
    external["permission_basis"] = "observed_page_dependency"
    with pytest.raises(HTTPException, match="dependency_requires_native_observation"):
        await entry.review_h1_signup_resources_endpoint(_resource_request(observed, [external]), _=True)
    assert len(transport.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("change", [
    {"url": "https://static.example.test/guessed.js"},
    {"url": "https://static.example.test/app.js?v=2"},
    {"resource_type": "image"}, {"top_page_url": URL + "signup"},
])
async def test_resource_review_rejects_unobserved_url_type_or_page(monkeypatch, change):
    _, observed, transport = await _resource_observation(monkeypatch)
    request = _resource_request(observed)
    request.resources[0] = entry.NativeResourceSelection(**(request.resources[0].model_dump() | change))
    with pytest.raises(HTTPException, match="observation_unavailable"):
        await entry.review_h1_signup_resources_endpoint(request, _=True)
    assert len(transport.calls) == 1


@pytest.mark.asyncio
async def test_resource_review_rechecks_researcher_policy_and_expiry(monkeypatch):
    _, observed, transport = await _resource_observation(monkeypatch)
    request = _resource_request(observed)
    monkeypatch.setattr(HackerOneClient, "credential_username", lambda _: "other")
    with pytest.raises(HTTPException, match="observation_unavailable"):
        await entry.review_h1_signup_resources_endpoint(request, _=True)
    _h1(monkeypatch, policy=POLICY + " Updated", scope_domain="*.example.test", scope_asset_type="Wildcard")
    with pytest.raises(HTTPException, match="observation_unavailable"):
        await entry.review_h1_signup_resources_endpoint(request, _=True)
    _h1(monkeypatch, scope_domain="*.example.test", scope_asset_type="Wildcard")
    record = entry._OBSERVATIONS[observed["observation_ref"]]
    monkeypatch.setattr(entry.time, "monotonic", lambda: record.observed_at + entry._OBSERVATION_TTL)
    with pytest.raises(HTTPException, match="observation_unavailable"):
        await entry.review_h1_signup_resources_endpoint(request, _=True)
    assert len(transport.calls) == 1


@pytest.mark.asyncio
async def test_resource_parser_resolves_base_and_ignores_nonstatic_or_ambiguous_declarations(monkeypatch):
    _, observed, _ = await _resource_observation(monkeypatch, html=(
        b'<script src="module.js"></script><base href="https://static.example.test/assets/">'
        b'<link rel="stylesheet" href="main.css"><link rel="preload" as="font" href="font.woff2">'
        b'<img src="logo.png"><iframe src="frame.html"></iframe>'
        b'<link rel="preload" as="fetch" href="raw.json">'
        b'<script src="a.js" src="b.js"></script>'
        b'<script src="https://entry.example.test/same.js"></script>'
        b'<script src="https://static.example.test/bad%2f.js"></script>'
    ))
    assert [(item["url"], item["resource_type"]) for item in observed["resource_candidates"]] == [
        ("https://static.example.test/assets/module.js", "script"),
        ("https://static.example.test/assets/main.css", "style-sheet"),
        ("https://static.example.test/assets/font.woff2", "font"),
        ("https://static.example.test/assets/logo.png", "image"),
    ]


@pytest.mark.asyncio
async def test_undocumented_login_resource_observation_never_grants_signup_authority(monkeypatch):
    _h1(monkeypatch, policy="Owned accounts only", scope_domain="*.example.test", scope_asset_type="Wildcard")
    body = {
        "h1_program_handle": HANDLE, "target_url": URL + "login",
        "resource_discovery_only": True,
    }
    review = await entry.review_h1_signup_entry_endpoint(entry.SignupEntryReviewRequest(**body), _=True)
    assert review["review_mode"] == "scope_resource_discovery_only"
    assert review["recipe_authoring_supported"] is False
    assert review["native_signup_supported"] is False
    envelope = _envelope(review, max_accounts=0)
    transport = _Transport(_Response(html=(
        b'<script src="https://static.example.test/login.js"></script>'
        b'<a href="/signup">Sign up</a>'
    )))
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    observed = await entry.observe_h1_signup_entry_endpoint(entry.SignupEntryObserveRequest(
        **body, envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
    ), _=True)
    assert observed["account_creation_authority"] is False
    assert observed["eligible_signup_urls"] == []
    assert entry._OBSERVATIONS[observed["observation_ref"]].eligible_signup_urls == ()
    assert observed["source_url"] == URL + "login"
    resource_review = await entry.review_h1_signup_resources_endpoint(_resource_request(observed), _=True)
    assert resource_review["native_resource_manifest"]["source_url"] == URL + "login"
    with pytest.raises(HTTPException, match="observed_candidate_unavailable"):
        await entry.review_h1_signup_entry_endpoint(entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL + "signup",
            source_observation_ref=observed["observation_ref"],
        ), _=True)
    assert len(transport.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("extra", [
    {"discovery_only": True},
    {"source_observation_ref": "h1_signup_entry_observation:" + "a" * 64},
    {"target_url": "https://outside.test/login"},
])
async def test_resource_only_discovery_rejects_mixed_modes_and_outside_scope(monkeypatch, extra):
    _h1(monkeypatch, policy="Owned accounts only")
    with pytest.raises(HTTPException):
        await entry.review_h1_signup_entry_endpoint(entry.SignupEntryReviewRequest(**({
            "h1_program_handle": HANDLE, "target_url": URL + "login",
            "resource_discovery_only": True,
        } | extra)), _=True)


@pytest.mark.asyncio
async def test_resource_only_observation_requires_zero_account_envelope(monkeypatch):
    _h1(monkeypatch, policy="Owned accounts only")
    body = {"h1_program_handle": HANDLE, "target_url": URL + "login", "resource_discovery_only": True}
    review = await entry.review_h1_signup_entry_endpoint(entry.SignupEntryReviewRequest(**body), _=True)
    envelope = _envelope(review, max_accounts=1)
    transport = _Transport(_Response(html=b"<body>Login</body>"))
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    with pytest.raises(HTTPException, match="envelope_invalid"):
        await entry.observe_h1_signup_entry_endpoint(entry.SignupEntryObserveRequest(
            **body, envelope_id=envelope.envelope_id, review_ref=review["review_ref"],
        ), _=True)
    assert transport.calls == []


def test_resource_discovery_flag_is_strict_boolean():
    with pytest.raises(ValueError):
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL + "login", resource_discovery_only=1,
        )


@pytest.mark.asyncio
async def test_explicit_root_discovery_retains_exact_links_without_signup_authority(monkeypatch):
    review, envelope, observed, transport = await _root_discovery(monkeypatch, html=(
        b'<a href="/signup">Join</a>'
        b'<a href="/register?invite=secret">Invite</a>'
        b'<a href="/login">Login</a><a href="/auth">Auth</a>'
        b'<form action="/registration"></form>'
        b'<a href="https://elsewhere.test/signup">External</a>'
    ))
    assert review["review_mode"] == "scope_root_discovery_only"
    assert review["recipe_authoring_supported"] is False
    assert review["native_signup_supported"] is False
    assert review["native_signup_unavailable_reason"] == "entry_discovery_only"
    assert envelope.allowed_workflows == [review["workflow"]]
    assert envelope.max_accounts_per_service == 0
    assert envelope.signup_persona_ids_by_origin == {}
    assert observed["account_creation_authority"] is False
    assert observed["eligible_signup_urls"] == [URL + "signup"]
    assert observed["observation_ref"].startswith("h1_signup_entry_observation:")
    assert observed["observation_expires_in_seconds"] == 900
    assert len(observed["document_sha256"]) == 64
    assert "secret" not in repr(observed)
    assert [(call[0], call[1]) for call in transport.calls] == [("GET", URL)]

    selected = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL + "signup",
            source_observation_ref=observed["observation_ref"],
        ), _=True,
    )
    assert selected["review_mode"] == "observed_signup_candidate"
    assert selected["recipe_authoring_supported"] is True
    assert selected["native_signup_supported"] is True
    assert selected["source_observation_ref"] == observed["observation_ref"]
    assert selected["review_marker"] == review["review_marker"]
    assert selected["review_ref"] != review["review_ref"]
    assert len(transport.calls) == 1  # Candidate review sends no target request.
    with pytest.raises(HTTPException, match="h1_signup_entry_policy_url_unavailable"):
        await entry.review_h1_signup_entry_endpoint(
            entry.SignupEntryReviewRequest(
                h1_program_handle=HANDLE, target_url=URL + "signup",
            ), _=True,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("target", [URL.rstrip("/"), URL + "signup", URL + "?next=signup"])
async def test_explicit_discovery_is_exact_origin_root_only(monkeypatch, target):
    _h1(monkeypatch, policy="Use only staging.")
    with pytest.raises(HTTPException):
        await entry.review_h1_signup_entry_endpoint(
            entry.SignupEntryReviewRequest(
                h1_program_handle=HANDLE, target_url=target, discovery_only=True,
            ), _=True,
        )


@pytest.mark.asyncio
async def test_observed_signup_requires_live_matching_server_receipt(monkeypatch):
    _, _, observed, transport = await _root_discovery(monkeypatch)
    ref = observed["observation_ref"]
    base = dict(h1_program_handle=HANDLE, target_url=URL + "signup", source_observation_ref=ref)
    for changes in (
        {"target_url": URL + "register"},
        {"target_url": URL + "login"},
        {"source_observation_ref": "h1_signup_entry_observation:" + "0" * 64},
        {"discovery_only": True},
    ):
        with pytest.raises(HTTPException):
            await entry.review_h1_signup_entry_endpoint(
                entry.SignupEntryReviewRequest(**(base | changes)), _=True,
            )
    _h1(monkeypatch, policy="Test only the in-scope staging service. Policy changed.")
    with pytest.raises(HTTPException, match="h1_signup_entry_observed_candidate_unavailable"):
        await entry.review_h1_signup_entry_endpoint(entry.SignupEntryReviewRequest(**base), _=True)
    _h1(monkeypatch, policy="Test only the in-scope staging service.")
    monkeypatch.setattr(HackerOneClient, "credential_username", lambda _self: "different_researcher")
    with pytest.raises(HTTPException, match="h1_signup_entry_observed_candidate_unavailable"):
        await entry.review_h1_signup_entry_endpoint(entry.SignupEntryReviewRequest(**base), _=True)
    monkeypatch.setattr(HackerOneClient, "credential_username", lambda _self: USERNAME)
    retained = entry._OBSERVATIONS[ref]
    monkeypatch.setattr(entry.time, "monotonic", lambda: retained.observed_at + entry._OBSERVATION_TTL)
    with pytest.raises(HTTPException, match="h1_signup_entry_observed_candidate_unavailable"):
        await entry.review_h1_signup_entry_endpoint(entry.SignupEntryReviewRequest(**base), _=True)
    assert len(transport.calls) == 1


@pytest.mark.asyncio
async def test_observed_link_does_not_override_policy_named_signup(monkeypatch):
    _, _, observed, transport = await _root_discovery(
        monkeypatch, policy="Sign up at https://entry.example.test/register.",
    )
    with pytest.raises(HTTPException, match="h1_signup_entry_observed_candidate_unavailable"):
        await entry.review_h1_signup_entry_endpoint(
            entry.SignupEntryReviewRequest(
                h1_program_handle=HANDLE, target_url=URL + "signup",
                source_observation_ref=observed["observation_ref"],
            ), _=True,
        )
    assert len(transport.calls) == 1


@pytest.mark.asyncio
async def test_discovery_observation_rechecks_scope_and_marker_before_get(monkeypatch):
    _h1(monkeypatch, policy="Test only the in-scope staging service.")
    request = entry.SignupEntryReviewRequest(
        h1_program_handle=HANDLE, target_url=URL, discovery_only=True,
    )
    review = await entry.review_h1_signup_entry_endpoint(request, _=True)
    envelope = _envelope(review)
    transport = _Transport(_Response(html=b'<a href="/signup">Join</a>'))
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    for policy, scope in (("Updated policy.", True), ("Test only the in-scope staging service.", False)):
        _h1(monkeypatch, policy=policy, scope=scope)
        with pytest.raises(HTTPException):
            await entry.observe_h1_signup_entry_endpoint(
                entry.SignupEntryObserveRequest(
                    **request.model_dump(), envelope_id=envelope.envelope_id,
                    review_ref=review["review_ref"],
                ), _=True,
            )
    assert transport.calls == []
    assert entry._OBSERVATIONS == {}


@pytest.mark.asyncio
async def test_observed_signup_continues_through_existing_exact_recipe_review(monkeypatch, tmp_path):
    from core.foundry.h1_staged_signup import is_reviewed_h1_signup_recipe
    from core.foundry.recipe import SignupRecipe
    from core.foundry.recipe_store import save_recipe
    from core.foundry.vault import ResearchPersona
    from core.server.routers.h1_signup_verification import (
        H1SignupRecipeReviewRequest, review_h1_signup_recipe_endpoint,
    )

    monkeypatch.setenv("SENTINELFORGE_RECIPE_STORE", str(tmp_path / "recipes"))
    _, observation_envelope, observed, transport = await _root_discovery(monkeypatch)
    selected = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL + "signup",
            source_observation_ref=observed["observation_ref"],
        ), _=True,
    )
    recipe = SignupRecipe.from_dict({
        "service_handle": "entry_owned_signup", "name": "Observed signup",
        "origin": URL.rstrip("/"), "source": "hand-written",
        "provenance": {
            "h1_review_marker": selected["review_marker"],
            "h1_researcher_username": selected["researcher_identity"],
            "reviewed_url": selected["target_url"],
            "source_observation_ref": selected["source_observation_ref"],
        },
        "steps": [
            {"kind": "navigate", "url": selected["target_url"]},
            {"kind": "fill", "selector": {"by": "css", "value": "input[type=email]"},
             "value_binding": "persona:email", "semantic_key": "email"},
            {"kind": "click", "selector": {"by": "css", "value": "button[type=submit]"},
             "metadata": {"account_creation_submit": True}},
        ],
    })
    save_recipe(recipe)
    reviewed = await review_h1_signup_recipe_endpoint(
        recipe.recipe_id, H1SignupRecipeReviewRequest(target_handle=HANDLE), _=True,
    )
    persona = ResearchPersona("a" * 32, "owned", USERNAME + "+entry@wearehackerone.com")
    assert not is_reviewed_h1_signup_recipe(
        recipe, persona, observation_envelope, selected["review_marker"], credential_username=USERNAME,
    )
    signup_envelope = create_envelope(
        researcher_identity=USERNAME, target_handle=HANDLE,
        authorized_origins=[recipe.origin],
        authorization_basis=f"{reviewed['review_marker']} {reviewed['recipe_token']}",
        allowed_workflows=[recipe.service_handle],
        signup_persona_ids_by_origin={recipe.origin: [persona.persona_id]},
        signup_recipe_ids_by_origin={recipe.origin: recipe.recipe_id},
        disclosure_attestation=True, max_accounts_per_service=1,
    )
    assert is_reviewed_h1_signup_recipe(
        recipe, persona, signup_envelope, selected["review_marker"], credential_username=USERNAME,
    )
    recipe.provenance["source_observation_ref"] = "h1_signup_entry_observation:" + "0" * 64
    assert not is_reviewed_h1_signup_recipe(
        recipe, persona, signup_envelope, selected["review_marker"], credential_username=USERNAME,
    )
    assert len(transport.calls) == 1  # Recipe storage/review does not submit an account.


@pytest.mark.asyncio
async def test_exact_signup_link_survives_navigation_and_ineligible_duplicates(monkeypatch):
    html = (
        b'<form action="/signup"></form>'
        b'<a href="/signup?invite=secret">Private invite</a>'
        + b''.join(f'<a href="/navigation-{index}">Navigation</a>'.encode() for index in range(80))
        + b'<a href="/signup">Create an account</a>'
    )
    _, _, observed, _ = await _root_discovery(monkeypatch, html=html)
    assert observed["candidate_urls"] == [{
        "source": "form", "url": URL + "signup", "query_or_fragment_removed": False,
    }]
    assert observed["eligible_signup_urls"] == [URL + "signup"]
    selected = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL + "signup",
            source_observation_ref=observed["observation_ref"],
        ), _=True,
    )
    assert selected["review_mode"] == "observed_signup_candidate"
    assert "secret" not in repr(observed)


@pytest.mark.asyncio
@pytest.mark.parametrize("document_source", ["policy", "eligible_scope_instruction"])
async def test_documented_entry_discovery_uses_exact_current_url(monkeypatch, document_source):
    target = URL + "account"
    documented = f"Account settings entry: {target}."
    policy = documented if document_source == "policy" else "Test only staging."
    instruction = documented if document_source == "eligible_scope_instruction" else ""
    _h1(monkeypatch, policy=policy, scope_instruction=instruction)
    request = entry.SignupEntryReviewRequest(
        h1_program_handle=HANDLE, target_url=target, discovery_only=True,
    )
    reviewed = await entry.review_h1_signup_entry_endpoint(request, _=True)
    assert reviewed["review_mode"] == "scope_documented_entry_discovery_only"
    assert reviewed["target_url"] == target
    assert reviewed["native_signup_supported"] is False
    assert reviewed["recipe_authoring_supported"] is False
    assert reviewed["native_signup_unavailable_reason"] == "entry_discovery_only"
    envelope = _envelope(reviewed, max_accounts=0)
    transport = _Transport(_Response(html=b'<a href="/signup">Create an account</a>'))
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    observed = await entry.observe_h1_signup_entry_endpoint(
        entry.SignupEntryObserveRequest(
            **request.model_dump(), envelope_id=envelope.envelope_id,
            review_ref=reviewed["review_ref"],
        ), _=True,
    )
    assert [(call[0], call[1]) for call in transport.calls] == [("GET", target)]
    assert observed["account_creation_authority"] is False
    assert observed["eligible_signup_urls"] == [URL + "signup"]
    candidate = await entry.review_h1_signup_entry_endpoint(
        entry.SignupEntryReviewRequest(
            h1_program_handle=HANDLE, target_url=URL + "signup",
            source_observation_ref=observed["observation_ref"],
        ), _=True,
    )
    assert candidate["review_mode"] == "observed_signup_candidate"
    assert candidate["source_observation_ref"] == observed["observation_ref"]
    assert len(transport.calls) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("target", [
    URL + "account/", URL + "accounts", URL + "account?section=signup",
    URL + "account.evil", "https://foreign.example.test/account",
])
async def test_documented_entry_refuses_unknown_mutated_or_foreign_url(monkeypatch, target):
    _h1(monkeypatch, policy=(
        f"Account settings: {URL}account. "
        "External docs: https://foreign.example.test/account"
    ))
    with pytest.raises(HTTPException):
        await entry.review_h1_signup_entry_endpoint(
            entry.SignupEntryReviewRequest(
                h1_program_handle=HANDLE, target_url=target, discovery_only=True,
            ), _=True,
        )


@pytest.mark.asyncio
async def test_excluded_asset_instruction_cannot_supply_discovery_entry(monkeypatch):
    target = URL + "account"
    _h1(monkeypatch, policy="Test only staging.", out_of_scope=[
        H1ScopeElement("excluded app", "DOWNLOADABLE_EXECUTABLES", False, f"See {target}"),
    ])
    with pytest.raises(HTTPException, match="h1_signup_entry_discovery_entry_invalid"):
        await entry.review_h1_signup_entry_endpoint(
            entry.SignupEntryReviewRequest(
                h1_program_handle=HANDLE, target_url=target, discovery_only=True,
            ), _=True,
        )


@pytest.mark.asyncio
async def test_documented_entry_rechecks_scope_instruction_before_get(monkeypatch):
    target = URL + "account"
    _h1(monkeypatch, policy="Test only staging.", scope_instruction=f"Visit {target}")
    request = entry.SignupEntryReviewRequest(
        h1_program_handle=HANDLE, target_url=target, discovery_only=True,
    )
    review = await entry.review_h1_signup_entry_endpoint(request, _=True)
    envelope = _envelope(review, max_accounts=0)
    transport = _Transport(_Response(html=b'<a href="/signup">Join</a>'))
    monkeypatch.setattr(entry, "create_sync_client", lambda **_kw: transport)
    for changed in (f"Visit {target} for updated settings.", "Entry URL removed."):
        _h1(monkeypatch, policy="Test only staging.", scope_instruction=changed)
        with pytest.raises(HTTPException):
            await entry.observe_h1_signup_entry_endpoint(
                entry.SignupEntryObserveRequest(
                    **request.model_dump(), envelope_id=envelope.envelope_id,
                    review_ref=review["review_ref"],
                ), _=True,
            )
    assert transport.calls == []
    assert entry._OBSERVATIONS == {}
