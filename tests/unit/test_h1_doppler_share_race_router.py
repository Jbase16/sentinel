"""Transport-injected paired first reads of one owned Doppler Share."""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from fastapi import HTTPException

from core.behavior.doppler_share_crypto import build_private_share_link
from core.safety.action_classifier import PRIVILEGE_MUTATION
from core.safety.proof_budget import ProofBudget
from core.server.api import app
from core.server.routers import h1_doppler_share_discovery as discovery
from core.server.routers import h1_doppler_share_effect as effect
from core.server.routers import h1_doppler_share_trial as trial
from tests.unit import test_h1_doppler_share_effect_router as fixtures
from tests.unit import test_h1_doppler_share_html_denial as denial_pages


class _PairedTarget:
    def __init__(self, mode: str):
        self.mode = mode
        self.requests: list[httpx.Request] = []
        self.post_arrivals = 0
        self.both_posts_ready = asyncio.Event()

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert str(request.url) == fixtures._LINK
        assert request.url.fragment == ""
        if request.method == "GET":
            assert self.post_arrivals == 0
            index = sum(item.method == "GET" for item in self.requests)
            assert index in (1, 2)
            csrf = fixtures._PAGE_CSRF if index == 1 else fixtures._PAGE_B_CSRF
            cookie = fixtures._COOKIE if index == 1 else fixtures._COOKIE_B
            return httpx.Response(
                200, content=fixtures._receive_page(csrf),
                headers={
                    "content-type": "text/html; charset=utf-8",
                    "set-cookie": cookie + "; Path=/; Secure; HttpOnly",
                },
            )
        assert request.method == "POST"
        assert request.headers.get("referer") == fixtures._LINK
        assert request.headers.get("content-type") == "application/json; charset=utf-8"
        body = json.loads(request.content)
        assert set(body) == {"hashed_password", "_csrf"}
        assert body["hashed_password"] == fixtures._PAYLOAD.hashed_password
        assert (body["_csrf"], request.headers.get("cookie")) in {
            (fixtures._PAGE_CSRF, fixtures._COOKIE),
            (fixtures._PAGE_B_CSRF, fixtures._COOKIE_B),
        }
        self.post_arrivals += 1
        if self.post_arrivals == 2:
            self.both_posts_ready.set()
        await asyncio.wait_for(self.both_posts_ready.wait(), timeout=2.0)
        if body["_csrf"] == fixtures._PAGE_B_CSRF and self.mode == "html-not-found":
            return httpx.Response(
                400, content=denial_pages._NOT_FOUND_PAGE,
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if body["_csrf"] == fixtures._PAGE_B_CSRF and self.mode != "double":
            return httpx.Response(403, json={
                "csrf": "synthetic-denial-csrf",
                "messages": [
                    "Invalid CSRF token" if self.mode == "ambiguous"
                    else "This share has expired"
                ],
            })
        return httpx.Response(200, json={
            "encrypted_secret": fixtures._PAYLOAD.encrypted_secret,
            "encryption_kdf": "pbkdf2",
            "encryption_salt_rounds": 1_000_000,
            "views_left": (
                0 if body["_csrf"] == fixtures._PAGE_B_CSRF and self.mode == "double"
                else "This link has now expired."
            ),
            "success": True,
        })


def _setup(monkeypatch, tmp_path, *, mode: str):
    base = fixtures._setup(monkeypatch, tmp_path, replay="owned")
    create_envelope = fixtures._envelope("e" * 32, trial._CREATE_WORKFLOW_V4)
    race_envelope = fixtures._envelope("f" * 32, effect._RACE_WORKFLOW)
    created = base.receipts.reserve(
        trial._CREATE_FINGERPRINT_V4, context=fixtures._context(create_envelope),
    )
    assert created.created and created.reservation_token is not None
    capture = base.private.save(
        receipt_id=created.receipt.receipt_id,
        envelope_id=create_envelope.envelope_id,
        reviewed_form_ref=discovery._FORM_REF,
        h1_review_ref=fixtures._REVIEW,
        payload=fixtures._PAYLOAD,
        link=build_private_share_link(fixtures._LINK, fixtures._PAYLOAD),
    )
    base.receipts.complete(
        trial._CREATE_FINGERPRINT_V4,
        reservation_token=created.reservation_token,
        outcome={
            "kind": "h1_doppler_share_trial_create",
            "schema_version": 1,
            "status": "created_link_observed",
            "target_ref": trial._TARGET_REF,
            "reviewed_trial_ref": trial._PROFILE_REF_V4,
            "reviewed_form_ref": discovery._FORM_REF,
            "h1_review_ref": fixtures._REVIEW,
            "page_ref": "h1_doppler_share_page:" + "b" * 64,
            "create_response_ref": "h1_doppler_share_response:" + "b" * 64,
            "private_capture_ref": capture.capture_ref,
            "pending_payload_ref": "h1_doppler_share_pending_payload:" + "b" * 64,
            "private_response_ref": "h1_doppler_share_diagnostic:" + "b" * 64,
            "application_request_count": 2,
            "mutation_request_count": 1,
            "one_view_requested": True,
            "one_day_requested": True,
            "expiry_verified": False,
            "cleanup_verified": False,
            "orphaned_owned_state_possible": True,
            "finding_authority": False,
            "promotion_authority": False,
        },
    )
    envelopes = {
        item.envelope_id: item
        for item in (*base.envelopes, create_envelope, race_envelope)
    }
    monkeypatch.setattr(effect, "get_envelope", envelopes.get)
    monkeypatch.setattr(trial, "get_envelope", envelopes.get)

    async def no_wait(_updated_at):
        return None

    monkeypatch.setattr(trial, "_pace_after_create", no_wait)
    target = _PairedTarget(mode)
    monkeypatch.setattr(
        effect, "create_async_client",
        lambda **_kwargs: httpx.AsyncClient(
            transport=httpx.MockTransport(target), follow_redirects=False,
            trust_env=False,
        ),
    )
    request = effect.RaceEffectRequest(
        envelope_id=race_envelope.envelope_id,
        reviewed_effect_ref=effect._RACE_REF,
        private_capture_ref=capture.capture_ref,
    )
    return SimpleNamespace(
        receipts=base.receipts, capture=capture, request=request,
        target=target, create_envelope=create_envelope,
        race_envelope=race_envelope,
    )


def _run(setup):
    return asyncio.run(effect.run_doppler_share_race_effect(setup.request, True))


def test_race_profile_is_mounted_and_nonauthoritative():
    paths = app.openapi()["paths"]
    assert "/v1/foundry/h1-doppler-share-effect/race-profile" in paths
    assert "/v1/foundry/h1-doppler-share-effect/race-run" in paths
    profile = asyncio.run(effect.doppler_share_race_profile(True))
    assert profile["source_trial_ref"] == trial._PROFILE_REF_V4
    assert profile["reviewed_effect_ref"] == effect._RACE_REF
    assert profile["workflow"] == effect._RACE_WORKFLOW
    assert profile["maximum_application_requests"] == 4
    assert profile["server_overlap_verified"] is False
    assert profile["finding_authority"] is False
    assert profile["promotion_authority"] is False


@pytest.mark.parametrize("mode,expected,owned,denied", [
    ("double", "concurrent_double_read_candidate_cleanup_unverified", [True, True], [False, False]),
    ("denied", "paired_read_denied_observed", [True, False], [False, True]),
    ("html-not-found", "paired_read_denied_observed", [True, False], [False, True]),
])
def test_paired_effect_settles_two_posts_and_spends_receipt(
    monkeypatch, tmp_path, mode, expected, owned, denied,
):
    setup = _setup(monkeypatch, tmp_path, mode=mode)
    outcome = _run(setup)
    assert outcome["kind"] == "h1_doppler_share_race_effect"
    assert outcome["status"] == expected
    assert outcome["application_request_count"] == 4
    assert [outcome[f"post_{label}_owned_canary_verified"] for label in ("a", "b")] == owned
    assert [outcome[f"post_{label}_denial_observed"] for label in ("a", "b")] == denied
    assert outcome["server_overlap_verified"] is False
    assert outcome["cleanup_verified"] is False
    assert outcome["finding_authority"] is False
    assert outcome["promotion_authority"] is False
    assert setup.target.post_arrivals == 2
    assert [request.method for request in setup.target.requests] == ["GET", "GET", "POST", "POST"]
    spent = setup.receipts.load(effect._race_fingerprint(setup.capture.capture_ref))
    assert spent.state == "completed"
    public = json.dumps(outcome) + "".join(
        path.read_text() for path in (tmp_path / "receipts").glob("*.json")
    )
    for secret in (
        fixtures._LINK, fixtures._PAYLOAD.canary, fixtures._PAYLOAD.passphrase,
        fixtures._PAYLOAD.encrypted_secret, fixtures._PAGE_CSRF,
        fixtures._PAGE_B_CSRF, fixtures._COOKIE, fixtures._COOKIE_B,
    ):
        assert secret not in public
    with pytest.raises(HTTPException) as denied_again:
        _run(setup)
    assert denied_again.value.status_code == 409
    assert len(setup.target.requests) == 4


def test_ambiguous_paired_response_aborts_with_independent_post_refs(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, mode="ambiguous")
    with pytest.raises(HTTPException) as denied:
        _run(setup)
    assert denied.value.status_code == 409
    spent = setup.receipts.load(effect._race_fingerprint(setup.capture.capture_ref))
    assert spent.state == "aborted"
    terminal = spent.terminal_evidence
    assert terminal["post_a_dispatched"] is True
    assert terminal["post_b_dispatched"] is True
    assert terminal["private_post_a_ref"] is not None
    assert terminal["private_post_b_ref"] is not None
    assert terminal["finding_authority"] is False
    assert terminal["promotion_authority"] is False


def test_changed_researcher_binding_refuses_before_effect_receipt_or_target(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, mode="double")
    setup.create_envelope.researcher_identity = "different-researcher"
    setup.create_envelope.sign()
    with pytest.raises(HTTPException) as denied:
        _run(setup)
    assert denied.value.status_code == 409
    assert setup.receipts.load(effect._race_fingerprint(setup.capture.capture_ref)) is None
    assert setup.target.requests == []


def test_changed_profile_and_missing_workflow_refuse_before_target(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, mode="double")
    changed = setup.request.model_copy(update={
        "reviewed_effect_ref": "h1_doppler_share_race_effect:" + "0" * 64,
    })
    with pytest.raises(HTTPException) as wrong_profile:
        asyncio.run(effect.run_doppler_share_race_effect(changed, True))
    assert wrong_profile.value.status_code == 409
    assert setup.receipts.load(effect._race_fingerprint(setup.capture.capture_ref)) is None
    assert setup.target.requests == []

    setup.race_envelope.allowed_workflows = []
    setup.race_envelope.sign()
    with pytest.raises(HTTPException) as no_workflow:
        _run(setup)
    assert no_workflow.value.status_code == 409
    assert setup.receipts.load(effect._race_fingerprint(setup.capture.capture_ref)) is None
    assert setup.target.requests == []


def _assert_aborted_before_pair(setup):
    spent = setup.receipts.load(effect._race_fingerprint(setup.capture.capture_ref))
    assert spent.state == "aborted"
    assert spent.terminal_evidence["get_a_dispatched"] is True
    assert spent.terminal_evidence["get_b_dispatched"] is True
    assert spent.terminal_evidence["post_a_dispatched"] is False
    assert spent.terminal_evidence["post_b_dispatched"] is False
    assert spent.terminal_evidence["private_post_a_ref"] is None
    assert spent.terminal_evidence["private_post_b_ref"] is None
    assert [request.method for request in setup.target.requests] == ["GET", "GET"]


def test_h1_review_drift_before_pair_refuses_both_posts(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, mode="double")
    calls = 0

    def fetch(_client, *, handle, target_url):
        nonlocal calls
        assert handle == "doppler" and target_url == fixtures._LINK
        calls += 1
        return fixtures._Snapshot(denied=calls >= 4)

    monkeypatch.setattr(effect, "fetch_h1_active_snapshot", fetch)
    with pytest.raises(HTTPException) as denied:
        _run(setup)
    assert denied.value.status_code == 409
    assert calls == 5
    _assert_aborted_before_pair(setup)


def test_built_cookie_mismatch_refuses_pair_before_dispatch(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, mode="double")
    original = discovery._build_request
    b_post_builds = 0

    def changed_cookie(client, *, method, url, body=None, post_referer=discovery.HOME):
        nonlocal b_post_builds
        request = original(
            client, method=method, url=url, body=body, post_referer=post_referer,
        )
        if method == "POST" and body is not None and fixtures._PAGE_B_CSRF.encode() in body:
            b_post_builds += 1
            if b_post_builds == 2:
                request.headers["cookie"] = "session=changed"
        return request

    monkeypatch.setattr(discovery, "_build_request", changed_cookie)
    with pytest.raises(HTTPException) as denied:
        _run(setup)
    assert denied.value.status_code == 409
    assert b_post_builds == 2
    _assert_aborted_before_pair(setup)


def test_one_post_preparation_failure_times_out_peer_without_send(monkeypatch, tmp_path):
    setup = _setup(monkeypatch, tmp_path, mode="double")
    original = discovery._bounded_request

    async def fail_b(client, **kwargs):
        if kwargs["method"] == "POST" and fixtures._PAGE_B_CSRF.encode() in kwargs["body"]:
            raise discovery.DopplerDiscoveryDenied("synthetic_post_preparation_failure")
        return await original(client, **kwargs)

    monkeypatch.setattr(discovery, "_bounded_request", fail_b)
    with pytest.raises(HTTPException) as denied:
        _run(setup)
    assert denied.value.status_code == 409
    _assert_aborted_before_pair(setup)


def test_bounded_request_rechecks_admission_after_dispatch_barrier():
    sends = []
    authorization = {"allowed": True}
    budget = ProofBudget(
        max_total_requests=1, max_requests_per_endpoint=1,
        max_privilege_mutations=1,
    )

    async def before_dispatch():
        authorization["allowed"] = False

    async def request():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda outgoing: sends.append(outgoing) or httpx.Response(200)),
            follow_redirects=False, trust_env=False,
        ) as client:
            return await discovery._bounded_request(
                client, method="POST", url=fixtures._LINK,
                authorize=lambda _url: authorization["allowed"],
                limit=1024, pacer=fixtures._NoWaitPacer(minimum_interval_seconds=1.0),
                budget=budget, action_class=PRIVILEGE_MUTATION,
                body=b"{}", before_dispatch=before_dispatch,
            )

    with pytest.raises(discovery.DopplerDiscoveryDenied):
        asyncio.run(request())
    assert sends == []
    assert budget.snapshot()["total_requests"] == 0
    assert budget.allows(PRIVILEGE_MUTATION, fixtures._LINK)[0] is True
