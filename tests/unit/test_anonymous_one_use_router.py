"""S26 route authority, durable one-use, and secure/vulnerable HTTP twins."""

from __future__ import annotations

import asyncio
import json
from collections import Counter

import httpx
import pytest
from fastapi import HTTPException

from core.behavior.receipts import BehavioralReceiptStore, redacted_outcome
from core.foundry.authorization import AuthorizationEnvelope
from core.server.api import app
from core.server.routers import anonymous_one_use as route


class _NoWaitPacer:
    def __init__(self, *, minimum_interval_seconds: float) -> None:
        assert minimum_interval_seconds == 1.0

    async def before_request(self) -> None:
        return None


class _ValTwin:
    def __init__(self, *, vulnerable: bool = False) -> None:
        self.vulnerable = vulnerable
        self.requests: list[httpx.Request] = []
        self.rows: dict[str, dict[str, object]] = {}
        self.next_id = 0
        self.redirect_on: str | None = None
        self.oversized_on: str | None = None
        self.after_create = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert request.method == "POST"
        assert request.headers["origin"] == route.VAL_ORIGIN
        assert "cookie" not in request.headers
        body = json.loads(request.content)
        path = request.url.path
        if self.redirect_on == path:
            return httpx.Response(302, headers={"Location": "https://offscope.example/"})
        if self.oversized_on == path:
            return httpx.Response(200, content=b"x" * (route._MAX_RESPONSE_BYTES + 1))
        if path == "/api/public-one-use":
            assert set(body) == {"body"}
            self.next_id += 1
            identifier = f"aou-{self.next_id:024x}"
            read_token = f"read_{self.next_id:032x}"
            cleanup_token = f"cleanup_{self.next_id:032x}"
            self.rows[identifier] = {
                "body": body["body"], "read": read_token,
                "cleanup": cleanup_token, "uses": 0,
            }
            if self.after_create is not None:
                self.after_create()
            return httpx.Response(201, json={
                "artifactId": identifier, "readToken": read_token,
                "cleanupToken": cleanup_token, "maxUses": 1,
            })
        parts = path.split("/")
        assert len(parts) == 5
        identifier, action = parts[-2:]
        row = self.rows.get(identifier)
        if row is None:
            return httpx.Response(404, json={"error": "not_found"})
        if action == "reveal":
            if body != {"token": row["read"]}:
                return httpx.Response(403, json={"error": "forbidden"})
            if row["uses"] and not self.vulnerable:
                return httpx.Response(403, json={"error": "already_used"})
            row["uses"] = int(row["uses"]) + 1
            return httpx.Response(200, json={
                "artifactId": identifier, "body": row["body"],
            })
        assert action == "retire"
        if body != {"token": row["cleanup"]}:
            return httpx.Response(403, json={"error": "forbidden"})
        del self.rows[identifier]
        return httpx.Response(200, json={"retired": True})


def _setup(monkeypatch, tmp_path, twin: _ValTwin) -> tuple[route.RunValAnonymousOneUseRequest, BehavioralReceiptStore]:
    envelope = AuthorizationEnvelope(
        envelope_id="a" * 32,
        researcher_identity="owned-local-research",
        target_handle="owned-val",
        authorized_origins=[route.VAL_ORIGIN],
        authorization_basis="owned VAL S26 acceptance",
        disclosure_attestation=True,
        allowed_workflows=[route.WORKFLOW, f"{route.WORKFLOW}:{route._PROFILE_REF}"],
    )
    envelope.sign()
    store = BehavioralReceiptStore(tmp_path / "receipts")
    monkeypatch.setattr(route, "get_envelope", lambda identifier: envelope if identifier == envelope.envelope_id else None)
    monkeypatch.setattr(route, "_controlled_origin", lambda origin: origin == route.VAL_ORIGIN)
    monkeypatch.setattr(route, "BehavioralReceiptStore", lambda: store)
    monkeypatch.setattr(route, "H1RequestPacer", _NoWaitPacer)
    monkeypatch.setattr(
        route, "_new_client",
        lambda: httpx.AsyncClient(
            transport=httpx.MockTransport(twin), follow_redirects=False,
            trust_env=False,
        ),
    )
    return route.RunValAnonymousOneUseRequest(
        envelope_id=envelope.envelope_id,
        reviewed_profile_ref=route._PROFILE_REF,
    ), store


def test_s26_route_is_mounted_and_profile_is_content_free():
    paths = app.openapi()["paths"]
    assert "/v1/foundry/anonymous-one-use/val-s26-run" in paths
    assert "/v1/foundry/anonymous-one-use/val-s26-profile" in paths
    profile = asyncio.run(route.val_s26_profile(_=True))
    assert profile["reviewed_profile_ref"] == route._PROFILE_REF
    assert profile["finding_authority"] is False


@pytest.mark.parametrize(
    "vulnerable,verdict,replay",
    [
        (False, "secure_one_use_honored", False),
        (True, "replay_effect_observed_cleanup_unverified", True),
    ],
)
def test_s26_twins_spend_one_receipt_and_retain_no_private_values(
    monkeypatch, tmp_path, vulnerable, verdict, replay,
):
    twin = _ValTwin(vulnerable=vulnerable)
    request, store = _setup(monkeypatch, tmp_path, twin)
    outcome = asyncio.run(route.run_val_s26(request, _=True))
    evaluation = outcome["evaluation"]
    assert len(twin.requests) == 11
    assert Counter(item.url.path.rsplit("/", 1)[-1] for item in twin.requests) == {
        "public-one-use": 2, "reveal": 7, "retire": 2,
    }
    assert twin.rows == {}
    assert evaluation["verdict"] == verdict
    assert evaluation["replay_effect_observed"] is replay
    assert evaluation["first_use_valid"] is True
    assert evaluation["control_b_valid"] is True
    assert evaluation["wrong_token_no_effect"] is True
    assert evaluation["wrong_artifact_no_effect"] is True
    assert evaluation["cleanup_verified"] is False
    assert evaluation["finding_authority"] is False
    assert outcome["request_count"] == 11
    assert len(set(outcome["phase_refs"])) == 11
    redacted = {key: value for key, value in outcome.items() if key != "receipt_id"}
    assert redacted_outcome(redacted) == redacted
    persisted = next((tmp_path / "receipts").glob("*.json")).read_text()
    public = json.dumps(outcome)
    for target_request in twin.requests[:2]:
        canary = json.loads(target_request.content)["body"]
        assert canary not in public and canary not in persisted
    for target_request in twin.requests:
        if target_request.url.path.endswith("/reveal"):
            assert json.loads(target_request.content)["token"] not in public
            assert json.loads(target_request.content)["token"] not in persisted
    assert store.load(outcome["receipt_id"].removeprefix("behavioral-")).state == "completed"

    with pytest.raises(HTTPException) as repeated:
        asyncio.run(route.run_val_s26(request, _=True))
    assert repeated.value.status_code == 409
    assert repeated.value.detail == "val_s26_one_use_receipt_spent"
    assert len(twin.requests) == 11


def test_changed_profile_and_origin_refuse_before_context_or_target_io(monkeypatch):
    monkeypatch.setattr(route, "get_envelope", lambda _identifier: pytest.fail("context accessed"))
    for kwargs in (
        {"reviewed_profile_ref": "anonymous_one_use_profile:" + "b" * 64},
        {"target_origin": "https://share.doppler.com"},
    ):
        request = route.RunValAnonymousOneUseRequest(
            envelope_id="a" * 32, reviewed_profile_ref=route._PROFILE_REF,
        ).model_copy(update=kwargs)
        with pytest.raises(HTTPException) as denied:
            asyncio.run(route.run_val_s26(request, _=True))
        assert denied.value.status_code == 409


def test_unsigned_or_unreviewed_envelope_refuses_before_reservation(monkeypatch, tmp_path):
    twin = _ValTwin()
    request, _ = _setup(monkeypatch, tmp_path, twin)
    envelope = AuthorizationEnvelope(
        envelope_id=request.envelope_id,
        researcher_identity="owned-local-research",
        target_handle="owned-val",
        authorized_origins=[route.VAL_ORIGIN],
        authorization_basis="owned VAL S26 acceptance",
        disclosure_attestation=True,
        allowed_workflows=[route.WORKFLOW],
    )
    envelope.sign()
    monkeypatch.setattr(route, "get_envelope", lambda _identifier: envelope)
    with pytest.raises(HTTPException) as denied:
        asyncio.run(route.run_val_s26(request, _=True))
    assert denied.value.status_code == 409
    assert not twin.requests
    assert not (tmp_path / "receipts").exists()


def test_envelope_change_after_first_send_stops_later_target_traffic(monkeypatch, tmp_path):
    twin = _ValTwin()
    request, _ = _setup(monkeypatch, tmp_path, twin)
    envelope = route.get_envelope(request.envelope_id)
    twin.after_create = lambda: envelope.allowed_workflows.clear()
    with pytest.raises(HTTPException) as denied:
        asyncio.run(route.run_val_s26(request, _=True))
    assert denied.value.status_code == 409
    assert denied.value.detail == "val_s26_scope_changed"
    assert len(twin.requests) == 1
    assert len(twin.rows) == 1  # Cleanup authority vanished; operator reset is required.
    receipt_file = next((tmp_path / "receipts").glob("*.json"))
    assert json.loads(receipt_file.read_text())["state"] == "aborted"


def test_off_scope_redirect_is_not_followed_and_receipt_is_spent(monkeypatch, tmp_path):
    twin = _ValTwin()
    twin.redirect_on = "/api/public-one-use"
    request, store = _setup(monkeypatch, tmp_path, twin)
    with pytest.raises(HTTPException) as denied:
        asyncio.run(route.run_val_s26(request, _=True))
    assert denied.value.status_code == 409
    assert denied.value.detail == "val_s26_redirect_refused"
    assert len(twin.requests) == 1
    persisted = next((tmp_path / "receipts").glob("*.json"))
    assert json.loads(persisted.read_text())["state"] == "aborted"
    with pytest.raises(HTTPException):
        asyncio.run(route.run_val_s26(request, _=True))
    assert len(twin.requests) == 1


@pytest.mark.parametrize("failure", ["redirect", "oversized"])
def test_failure_after_creation_attempts_bounded_retire(monkeypatch, tmp_path, failure):
    twin = _ValTwin()
    b_url = "/api/public-one-use/aou-000000000000000000000002/reveal"
    if failure == "redirect":
        twin.redirect_on = b_url
    else:
        twin.oversized_on = b_url
    request, store = _setup(monkeypatch, tmp_path, twin)
    with pytest.raises(HTTPException) as denied:
        asyncio.run(route.run_val_s26(request, _=True))
    assert denied.value.status_code == 409
    assert denied.value.detail == (
        "val_s26_redirect_refused" if failure == "redirect"
        else "val_s26_response_too_large"
    )
    assert len(twin.requests) == 5
    assert [item.url.path.rsplit("/", 1)[-1] for item in twin.requests[-2:]] == [
        "retire", "retire",
    ]
    assert twin.rows == {}
    receipt_file = next((tmp_path / "receipts").glob("*.json"))
    assert json.loads(receipt_file.read_text())["state"] == "aborted"
    assert store.load(receipt_file.name.removeprefix("behavioral-").removesuffix(".json")).state == "aborted"
