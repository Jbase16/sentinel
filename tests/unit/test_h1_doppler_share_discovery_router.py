"""Exact, no-network Doppler one-share discovery route contracts."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, replace
from types import SimpleNamespace

import httpx
import pytest
from fastapi import HTTPException

from core.behavior.doppler_share_crypto import _encrypt_synthetic_canary
from core.behavior.doppler_share_private_store import (
    DopplerPrivateResponseStore,
    DopplerPrivateShareStore,
    DopplerPrivateStoreError,
)
from core.behavior.receipts import BehavioralReceiptStore, ReceiptStoreError, redacted_outcome
from core.bounty.h1_active_admission import H1ActiveAdmissionError
from core.cortex.execution_policy import CandidateAction, ExecutionPolicy
from core.foundry.authorization import AuthorizationEnvelope
from core.safety.action_classifier import MESSAGING, OWNED_CREATE
from core.server.api import app
from core.server.routers import auth
from core.server.routers import h1_doppler_share_discovery as route


_CSRF = "synthetic-csrf-value"
_LINK = "https://share.doppler.com/s/owned_123"
_LEGAL_ANCHOR = (
    '<a href="https://www.doppler.com/legal/website-terms" tabindex="-1">Legal</a>'
)
_PAYLOAD = _encrypt_synthetic_canary(
    "sentinel-owned-share-0123456789abcdef0123456789abcdef",
    "A" * 64, bytes(range(16)), bytes(range(16, 28)),
)


def _homepage(*, csrf: str = _CSRF, extra_control: str = "", script_override: str = "") -> bytes:
    config = json.dumps({
        "host": "share.doppler.com", "title": "Share", "name": "Share",
        "delimeter": "-", "media": "", "csrf": csrf,
        "page_analytics": False,
    })
    global_src = script_override or route._GLOBAL
    controls = "".join(
        f'<input type="hidden" name="{name}" value="">'
        for name in sorted(route._HIDDEN)
    )
    views = "".join(
        f'<option value="{value}">{value}</option>' for value in route._VIEW_OPTIONS
    )
    days = "".join(
        f'<option value="{value}">{value}</option>' for value in route._DAY_OPTIONS
    )
    return (
        f'<html><script>  window.config = {config};  </script>'
        '<script src="/ext/jquery/dist/jquery.min.js?v=0123456789abcdef0123456789abcdef"></script>'
        f'<script src="{global_src}"></script>'
        f'<script src="{route._TOOLTIP}"></script>'
        f'<script src="{route._SEND_JS}"></script>'
        f'<script src="{route._CRYPTO}"></script>'
        f'<script src="{route._ANALYTICS}"></script>'
        '<form method="POST" action="/send" class="ignore share-send" data-callback="callback">'
        '<textarea class="raw-secret" placeholder="Enter sensitive data to securely share..." autofocus required></textarea>'
        f'{controls}{extra_control}'
        f'<select name="expire_views">{views}</select>'
        f'<select name="expire_days">{days}</select>'
        '</form></html>'
    ).encode()


@dataclass
class _Admission:
    review: str
    authorization: AuthorizationEnvelope

    def allows(self, url: str) -> bool:
        return (
            self.authorization.is_approved()
            and self.review in self.authorization.authorization_basis.split()
            and url.startswith(route.ORIGIN + "/")
        )


@dataclass
class _Snapshot:
    required_basis_marker: str
    target_origin: str = route.ORIGIN

    @property
    def review_digest(self) -> str:
        return self.required_basis_marker.removeprefix("h1_active_review_sha256:")

    def admit(self, authorization, *, expected_review_digest=None):
        if (
            expected_review_digest is not None
            and expected_review_digest != self.review_digest
        ):
            raise H1ActiveAdmissionError("h1_active_review_drift")
        if self.required_basis_marker not in authorization.authorization_basis.split():
            raise H1ActiveAdmissionError("h1_active_review_not_authorized")
        return _Admission(self.required_basis_marker, authorization)


class _NoWaitPacer:
    def __init__(self, *, minimum_interval_seconds: float) -> None:
        assert minimum_interval_seconds == 1.0

    async def before_request(self) -> None:
        return None


class _FakeH1Client:
    def credential_username(self) -> str:
        return "owned-h1-alias"


class _Target:
    def __init__(self) -> None:
        self.requests: list[httpx.Request] = []
        self.homepage = _homepage()
        self.post_response: httpx.Response | None = None
        self.post_error: BaseException | None = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert request.url.host == "share.doppler.com"
        if request.method == "GET":
            assert request.url.path == "/"
            return httpx.Response(
                200, content=self.homepage,
                headers={
                    "content-type": "text/html; charset=utf-8",
                    "set-cookie": "session=synthetic-cookie; Path=/; Secure; HttpOnly",
                },
            )
        assert request.method == "POST" and request.url.path == "/send"
        assert request.headers.get("cookie") == "session=synthetic-cookie"
        assert request.headers["content-type"] == "application/json; charset=utf-8"
        values = json.loads(request.content)
        assert set(values) == {
            "encrypted_secret", "hashed_password", "encryption_kdf",
            "encryption_salt_rounds", "expire_views", "expire_days", "_csrf",
        }
        assert all(type(value) is str for value in values.values())
        assert values["_csrf"] == _CSRF
        assert values["expire_views"] == values["expire_days"] == "1"
        assert values["encryption_salt_rounds"] == "1000000"
        assert _PAYLOAD.canary not in request.content.decode()
        assert _PAYLOAD.passphrase not in request.content.decode()
        if self.post_error is not None:
            raise self.post_error
        return self.post_response or httpx.Response(200, json={"link": _LINK})


def _setup(monkeypatch, tmp_path, target: _Target):
    review = "h1_active_review_sha256:" + "a" * 64
    envelope = AuthorizationEnvelope(
        envelope_id="b" * 32,
        researcher_identity="owned-h1-alias",
        target_handle="doppler",
        authorized_origins=[route.ORIGIN],
        authorization_basis=f"reviewed owned share discovery {review}",
        disclosure_attestation=True,
        allowed_workflows=[f"{route.WORKFLOW}:{route._FORM_REF}"],
    )
    envelope.sign()
    receipt_store = BehavioralReceiptStore(tmp_path / "receipts")
    private_store = DopplerPrivateShareStore(tmp_path / "private")
    response_store = DopplerPrivateResponseStore(tmp_path / "diagnostics")
    target.response_store = response_store
    monkeypatch.setattr(route, "get_envelope", lambda identifier: envelope if identifier == envelope.envelope_id else None)
    monkeypatch.setattr(route, "HackerOneClient", _FakeH1Client)
    monkeypatch.setattr(route, "BehavioralReceiptStore", lambda: receipt_store)
    monkeypatch.setattr(route, "DopplerPrivateShareStore", lambda: private_store)
    monkeypatch.setattr(route, "DopplerPrivateResponseStore", lambda: response_store)
    monkeypatch.setattr(route, "H1RequestPacer", _NoWaitPacer)
    monkeypatch.setattr(route, "create_synthetic_share", lambda: _PAYLOAD)
    monkeypatch.setattr(
        route, "create_async_client",
        lambda **_kwargs: httpx.AsyncClient(
            transport=httpx.MockTransport(target), follow_redirects=False,
            trust_env=False,
        ),
    )
    snapshots = [_Snapshot(review), _Snapshot(review)]
    calls = []

    def snapshot(_client, *, handle, target_url):
        calls.append((handle, target_url))
        return snapshots[0 if target_url == route.HOME else 1]

    monkeypatch.setattr(route, "fetch_h1_active_snapshot", snapshot)
    req = route.DiscoverDopplerShareRequest(
        envelope_id=envelope.envelope_id, reviewed_form_ref=route._FORM_REF,
    )
    return req, envelope, receipt_store, private_store, snapshots, calls


def test_route_is_mounted_and_profile_is_nonpromoting():
    paths = app.openapi()["paths"]
    assert "/v1/foundry/h1-doppler-share-discovery/run" in paths
    assert "/v1/foundry/h1-doppler-share-discovery/profile" in paths
    profile = asyncio.run(route.doppler_share_discovery_profile(_=True))
    assert profile["reviewed_form_ref"] == route._FORM_REF
    assert profile["maximum_mutations"] == 1
    assert profile["finding_authority"] is False


def test_mounted_profile_and_run_require_sensitive_bearer(monkeypatch):
    monkeypatch.setattr(
        auth, "get_config",
        lambda: SimpleNamespace(
            api_host="0.0.0.0",
            security=SimpleNamespace(require_auth=True, api_token="unit-test-token"),
        ),
    )

    async def request():
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
            base_url="http://sentinel.test",
        ) as client:
            results = []
            for path, method in (
                ("/v1/foundry/h1-doppler-share-discovery/profile", "GET"),
                ("/v1/foundry/h1-doppler-share-discovery/run", "POST"),
            ):
                for headers in ({}, {"Authorization": "Bearer wrong-token"}):
                    results.append(await client.request(
                        method, path, headers=headers,
                        json={"envelope_id": "b" * 32, "reviewed_form_ref": route._FORM_REF}
                        if method == "POST" else None,
                    ))
            return results

    results = asyncio.run(request())
    assert [response.status_code for response in results] == [401, 401, 401, 401]


def test_generic_bounty_policy_denies_send_but_exact_synthetic_gate_accepts():
    body = {
        **_PAYLOAD.form_fields(), "expire_views": "1", "expire_days": "1", "_csrf": _CSRF,
    }
    decision = ExecutionPolicy("bounty_safe").evaluate_action(
        CandidateAction("POST", route.SEND, body, hint=OWNED_CREATE)
    )
    assert decision.allowed is False and decision.action_class == MESSAGING
    assert route._synthetic_share_create_allowed(
        body=body, payload=_PAYLOAD, csrf=_CSRF,
    ) is True
    for altered in (
        {**body, "expire_views": "-1"},
        {**body, "expire_days": 1},
        {**body, "recipient": "someone@example.test"},
        {**body, "callback": "https://other.example/"},
        {**body, "_csrf": "changed"},
    ):
        assert route._synthetic_share_create_allowed(
            body=altered, payload=_PAYLOAD, csrf=_CSRF,
        ) is False


def test_success_spends_receipt_and_privately_stores_link_without_csrf(monkeypatch, tmp_path):
    target = _Target()
    req, _, receipt_store, private_store, _, calls = _setup(monkeypatch, tmp_path, target)
    output = asyncio.run(route.discover_doppler_share(req, _=True))
    assert calls == [("doppler", route.HOME), ("doppler", route.SEND)]
    assert [item.method for item in target.requests] == ["GET", "POST"]
    assert output["status"] == "created_link_observed"
    assert output["application_request_count"] == 2
    assert output["mutation_request_count"] == 1
    assert output["one_view_requested"] is True
    assert output["one_day_requested"] is True
    assert output["expiry_verified"] is False
    assert output["cleanup_verified"] is False
    assert output["orphaned_owned_state_possible"] is True
    assert output["finding_authority"] is False
    redacted = {key: value for key, value in output.items() if key != "receipt_id"}
    assert redacted_outcome(redacted) == redacted
    capture = private_store.load(output["private_capture_ref"])
    assert capture.envelope_id == req.envelope_id
    assert capture.payload == _PAYLOAD
    assert capture.link.full_url == _LINK + "#" + _PAYLOAD.passphrase
    diagnostics = list((tmp_path / "diagnostics").glob("h1_doppler_share_diagnostic:*.json"))
    assert len(diagnostics) == 1
    diagnostic = target.response_store.load_response(diagnostics[0].stem)
    assert diagnostic.status == 200
    assert json.loads(diagnostic.body)["link"] == _LINK
    assert "REDACTED" in repr(diagnostic)
    serialized = json.dumps(output)
    receipt_text = next((tmp_path / "receipts").glob("*.json")).read_text()
    private_text = next((tmp_path / "private").glob("*.json")).read_text()
    for secret in (_CSRF, _PAYLOAD.canary, _PAYLOAD.passphrase, _LINK, _PAYLOAD.encrypted_secret):
        assert secret not in serialized and secret not in receipt_text
    assert _CSRF not in private_text
    assert _PAYLOAD.passphrase in private_text
    assert receipt_store.load(output["receipt_id"].removeprefix("behavioral-")).state == "completed"

    with pytest.raises(HTTPException) as repeated:
        asyncio.run(route.discover_doppler_share(req, _=True))
    assert repeated.value.detail == "doppler_one_use_receipt_spent"
    assert [item.method for item in target.requests] == ["GET", "POST"]


def test_passive_legal_anchor_outside_send_form_does_not_block_create(monkeypatch, tmp_path):
    target = _Target()
    target.homepage = _homepage().replace(
        b"</form></html>",
        ("</form><footer>" + _LEGAL_ANCHOR + "</footer></html>").encode(),
    )
    req, _, receipts, _, _, _ = _setup(monkeypatch, tmp_path, target)

    result = asyncio.run(route.discover_doppler_share(req, _=True))

    assert result["status"] == "created_link_observed"
    assert [item.method for item in target.requests] == ["GET", "POST"]
    assert receipts.load(result["receipt_id"].removeprefix("behavioral-")).state == "completed"


@pytest.mark.parametrize("change", [
    "duplicate_name", "changed_global", "changed_send", "changed_crypto",
    "extra_inline", "missing_csrf", "changed_textarea_class", "disabled_one_view",
    "terms_notice", "agree_notice", "captcha_marker", "legal_anchor_inside_form",
    "actionable_consent_outside_form",
])
def test_changed_page_refuses_before_mutation(monkeypatch, tmp_path, change):
    target = _Target()
    if change == "duplicate_name":
        target.homepage = _homepage(extra_control='<input type="hidden" name="hashed_password">')
    elif change == "changed_global":
        target.homepage = _homepage(script_override="/js/min/changed/global.js")
    elif change == "changed_send":
        target.homepage = _homepage().replace(route._SEND_JS.encode(), b"/js/min/changed/send.js")
    elif change == "changed_crypto":
        target.homepage = _homepage().replace(route._CRYPTO.encode(), b"/js/min/changed/shared-crypto.js")
    elif change == "extra_inline":
        target.homepage = _homepage().replace(b"</html>", b"<script>window.config = {};</script></html>")
    elif change == "changed_textarea_class":
        target.homepage = _homepage().replace(b'class="raw-secret"', b'class="changed"')
    elif change == "disabled_one_view":
        target.homepage = _homepage().replace(b'<option value="1">', b'<option value="1" disabled>', 1)
    elif change == "terms_notice":
        target.homepage = _homepage().replace(b"</form>", b"</form><p>Agree to new Terms of Use.</p>")
    elif change == "agree_notice":
        target.homepage = _homepage().replace(b"</form>", b"</form><p>By continuing you agree.</p>")
    elif change == "captcha_marker":
        target.homepage = _homepage().replace(b"</form>", b"</form><div class='g-recaptcha'></div>")
    elif change == "legal_anchor_inside_form":
        target.homepage = _homepage(extra_control=_LEGAL_ANCHOR)
    elif change == "actionable_consent_outside_form":
        target.homepage = _homepage().replace(
            b"</form>",
            b'</form><button type="button" id="accept-terms">Accept terms</button>',
        )
    else:
        target.homepage = _homepage().replace(b'"csrf": "synthetic-csrf-value", ', b"")
    req, _, _, _, _, calls = _setup(monkeypatch, tmp_path, target)
    with pytest.raises(HTTPException) as denied:
        asyncio.run(route.discover_doppler_share(req, _=True))
    assert denied.value.status_code == 409
    assert [item.method for item in target.requests] == ["GET"]
    assert calls == [("doppler", route.HOME)]


def test_h1_review_change_after_get_refuses_before_post(monkeypatch, tmp_path):
    target = _Target()
    req, _, _, _, snapshots, calls = _setup(monkeypatch, tmp_path, target)
    snapshots[1] = _Snapshot("h1_active_review_sha256:" + "c" * 64)
    with pytest.raises(HTTPException) as denied:
        asyncio.run(route.discover_doppler_share(req, _=True))
    assert denied.value.status_code == 409
    assert [item.method for item in target.requests] == ["GET"]
    assert calls == [("doppler", route.HOME), ("doppler", route.SEND)]


@pytest.mark.parametrize("post_result", [
    "timeout", "redirect", "malformed", "duplicate_link", "off_origin", "relative",
    "query", "fragment", "next", "html_media_type",
])
def test_post_uncertainty_is_spent_with_residue_and_no_retry(monkeypatch, tmp_path, post_result):
    target = _Target()
    if post_result == "timeout":
        target.post_error = httpx.ReadTimeout("synthetic timeout")
    elif post_result == "redirect":
        target.post_response = httpx.Response(302, headers={"Location": "https://other.example/"})
    elif post_result == "malformed":
        target.post_response = httpx.Response(200, content=b"not json")
    elif post_result == "duplicate_link":
        target.post_response = httpx.Response(200, content=(
            b'{"link":"' + _LINK.encode() + b'","link":"' + _LINK.encode() + b'"}'
        ))
    elif post_result == "off_origin":
        target.post_response = httpx.Response(200, json={"link": "https://other.example/s/owned"})
    elif post_result == "relative":
        target.post_response = httpx.Response(200, json={"link": "/s/owned_123"})
    elif post_result == "query":
        target.post_response = httpx.Response(200, json={"link": _LINK + "?x=1"})
    elif post_result == "fragment":
        target.post_response = httpx.Response(200, json={"link": _LINK + "#x"})
    elif post_result == "html_media_type":
        target.post_response = httpx.Response(
            200, content=json.dumps({"link": _LINK}).encode(),
            headers={"content-type": "text/html"},
        )
    else:
        target.post_response = httpx.Response(200, json={"link": _LINK, "next": "/other"})
    req, _, receipt_store, _, _, _ = _setup(monkeypatch, tmp_path, target)
    with pytest.raises(HTTPException) as denied:
        asyncio.run(route.discover_doppler_share(req, _=True))
    assert denied.value.status_code == 409
    assert [item.method for item in target.requests] == ["GET", "POST"]
    receipt = next((tmp_path / "receipts").glob("*.json"))
    saved = json.loads(receipt.read_text())
    assert saved["state"] == "aborted"
    assert saved["terminal_evidence"]["post_dispatched"] is True
    assert saved["terminal_evidence"]["schema_version"] == 2
    diagnostic_ref = saved["terminal_evidence"]["private_response_ref"]
    if post_result == "timeout":
        assert diagnostic_ref is None
    else:
        diagnostic = target.response_store.load_response(diagnostic_ref)
        assert diagnostic.status in {200, 302}
        if post_result == "malformed":
            assert diagnostic.body == b"not json"
        assert _LINK not in receipt.read_text()
        assert _CSRF not in receipt.read_text()
    assert saved["terminal_evidence"]["orphaned_owned_state_possible"] is True
    assert saved["terminal_evidence"]["one_day_requested"] is True
    assert receipt_store.load(saved["fingerprint"]).state == "aborted"
    with pytest.raises(HTTPException):
        asyncio.run(route.discover_doppler_share(req, _=True))
    assert [item.method for item in target.requests] == ["GET", "POST"]


def test_create_link_accepts_bounded_extra_metadata_without_public_leak(monkeypatch, tmp_path):
    target = _Target()
    target.post_response = httpx.Response(200, json={
        "link": _LINK, "success": True, "meta": {"state": "created"},
    })
    req, _, _, _, _, _ = _setup(monkeypatch, tmp_path, target)
    output = asyncio.run(route.discover_doppler_share(req, _=True))
    assert output["status"] == "created_link_observed"
    assert "success" not in output and "meta" not in output
    assert _LINK not in json.dumps(output)


def test_diagnostic_preflight_refuses_before_get(monkeypatch, tmp_path):
    target = _Target()
    req, _, _, _, _, _ = _setup(monkeypatch, tmp_path, target)
    monkeypatch.setattr(
        target.response_store, "preflight",
        lambda: (_ for _ in ()).throw(DopplerPrivateStoreError("synthetic_diagnostic_full")),
    )
    with pytest.raises(HTTPException):
        asyncio.run(route.discover_doppler_share(req, _=True))
    assert target.requests == []


def test_diagnostic_write_failure_after_post_keeps_spent_residue(monkeypatch, tmp_path):
    target = _Target()
    req, _, _, _, _, _ = _setup(monkeypatch, tmp_path, target)
    monkeypatch.setattr(
        target.response_store, "save_response",
        lambda **_kwargs: (_ for _ in ()).throw(
            DopplerPrivateStoreError("synthetic_diagnostic_write_failure")
        ),
    )
    with pytest.raises(HTTPException):
        asyncio.run(route.discover_doppler_share(req, _=True))
    assert [item.method for item in target.requests] == ["GET", "POST"]
    saved = json.loads(next((tmp_path / "receipts").glob("*.json")).read_text())
    assert saved["state"] == "aborted"
    assert saved["terminal_evidence"]["post_dispatched"] is True
    assert saved["terminal_evidence"]["private_response_ref"] is None


def test_oversized_post_headers_keep_bounded_private_body(monkeypatch, tmp_path):
    target = _Target()
    target.post_response = httpx.Response(
        200, content=b"not json",
        headers={
            "content-type": "application/json" + "x" * 5000,
            "set-cookie": "private-cookie=" + "y" * 10000,
        },
    )
    req, _, _, _, _, _ = _setup(monkeypatch, tmp_path, target)
    with pytest.raises(HTTPException):
        asyncio.run(route.discover_doppler_share(req, _=True))
    saved = json.loads(next((tmp_path / "receipts").glob("*.json")).read_text())
    ref = saved["terminal_evidence"]["private_response_ref"]
    diagnostic = target.response_store.load_response(ref)
    assert diagnostic.body == b"not json"
    assert diagnostic.headers_filtered is True
    assert diagnostic.headers_truncated is True
    assert "private-cookie" not in json.dumps(saved)
    assert [item.method for item in target.requests] == ["GET", "POST"]


def test_distinct_signed_envelope_cannot_repeat_same_reviewed_share(monkeypatch, tmp_path):
    target = _Target()
    req, envelope, _, _, _, _ = _setup(monkeypatch, tmp_path, target)
    asyncio.run(route.discover_doppler_share(req, _=True))
    other = replace(envelope, envelope_id="c" * 32)
    other.sign()
    monkeypatch.setattr(
        route, "get_envelope",
        lambda identifier: other if identifier == other.envelope_id else envelope,
    )
    with pytest.raises(HTTPException) as denied:
        asyncio.run(route.discover_doppler_share(
            route.DiscoverDopplerShareRequest(
                envelope_id=other.envelope_id, reviewed_form_ref=route._FORM_REF,
            ), _=True,
        ))
    assert denied.value.detail == "doppler_one_use_receipt_spent"
    assert [item.method for item in target.requests] == ["GET", "POST"]


def test_private_store_preflight_failure_refuses_before_target_request(monkeypatch, tmp_path):
    target = _Target()
    req, _, _, private_store, _, calls = _setup(monkeypatch, tmp_path, target)
    monkeypatch.setattr(
        private_store, "preflight",
        lambda: (_ for _ in ()).throw(DopplerPrivateStoreError("synthetic_store_full")),
    )
    with pytest.raises(HTTPException):
        asyncio.run(route.discover_doppler_share(req, _=True))
    assert target.requests == []
    assert calls == []


def test_cancellation_before_get_aborts_without_residue(monkeypatch, tmp_path):
    target = _Target()
    req, _, _, _, _, _ = _setup(monkeypatch, tmp_path, target)

    class _CancelPacer(_NoWaitPacer):
        async def before_request(self):
            raise asyncio.CancelledError()

    monkeypatch.setattr(route, "H1RequestPacer", _CancelPacer)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(route.discover_doppler_share(req, _=True))
    assert target.requests == []
    saved = json.loads(next((tmp_path / "receipts").glob("*.json")).read_text())
    assert saved["state"] == "aborted"
    assert saved["terminal_evidence"]["post_dispatched"] is False
    assert saved["terminal_evidence"]["orphaned_owned_state_possible"] is False


def test_cancellation_during_post_aborts_with_residue_and_no_retry(monkeypatch, tmp_path):
    target = _Target()
    target.post_error = asyncio.CancelledError()
    req, _, _, _, _, _ = _setup(monkeypatch, tmp_path, target)
    with pytest.raises(asyncio.CancelledError):
        asyncio.run(route.discover_doppler_share(req, _=True))
    assert [item.method for item in target.requests] == ["GET", "POST"]
    saved = json.loads(next((tmp_path / "receipts").glob("*.json")).read_text())
    assert saved["state"] == "aborted"
    assert saved["terminal_evidence"]["post_dispatched"] is True
    assert saved["terminal_evidence"]["orphaned_owned_state_possible"] is True


@pytest.mark.parametrize("failure", ["capture", "completion"])
def test_post_create_durable_failure_keeps_spent_residue(monkeypatch, tmp_path, failure):
    target = _Target()
    req, _, receipt_store, private_store, _, _ = _setup(monkeypatch, tmp_path, target)
    if failure == "capture":
        monkeypatch.setattr(
            private_store, "save",
            lambda **_kwargs: (_ for _ in ()).throw(
                DopplerPrivateStoreError("synthetic_capture_failure")
            ),
        )
    else:
        monkeypatch.setattr(
            receipt_store, "complete",
            lambda *_args, **_kwargs: (_ for _ in ()).throw(
                ReceiptStoreError("synthetic_completion_failure")
            ),
        )
    with pytest.raises(HTTPException):
        asyncio.run(route.discover_doppler_share(req, _=True))
    assert [item.method for item in target.requests] == ["GET", "POST"]
    saved = json.loads(next((tmp_path / "receipts").glob("*.json")).read_text())
    assert saved["state"] == "aborted"
    assert saved["terminal_evidence"]["post_dispatched"] is True
    assert saved["terminal_evidence"]["orphaned_owned_state_possible"] is True
