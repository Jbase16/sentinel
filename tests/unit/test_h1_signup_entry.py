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


def _h1(
    monkeypatch, *, policy: str = POLICY, scope: bool = True,
    scope_domain: str = "entry.example.test", scope_asset_type: str = "Domain",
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
                [H1ScopeElement(scope_domain, scope_asset_type, True, "")]
                if scope else []
            ),
        ),
    )
    monkeypatch.setattr(
        HackerOneClient, "fetch_scope_exclusions_via_api",
        lambda _self, _handle: H1ScopeExclusionsSnapshot(
            HANDLE, (), "b" * 64,
        ),
    )


def _envelope(review: dict):
    return create_envelope(
        researcher_identity=USERNAME, target_handle=HANDLE,
        authorized_origins=[URL.rstrip("/")],
        authorization_basis=f"{review['review_marker']} {review['review_ref']}",
        allowed_workflows=[review["workflow"]],
        disclosure_attestation=True, max_accounts_per_service=2,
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
