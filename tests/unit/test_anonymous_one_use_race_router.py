"""Mounted S26 race route: paired dispatch, target overlap, and spent receipts."""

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
    calls = 0

    def __init__(self, *, minimum_interval_seconds: float) -> None:
        assert minimum_interval_seconds == 1.0

    async def before_request(self) -> None:
        type(self).calls += 1


class _RaceTwin:
    def __init__(self, *, vulnerable: bool = False, fault: str = "") -> None:
        self.vulnerable = vulnerable
        self.fault = fault
        self.requests: list[tuple[int, httpx.Request]] = []
        self.rows: dict[str, dict[str, object]] = {}
        self.arrivals = 0
        self.both_arrived = asyncio.Event()
        self.pair_id = "0123456789abcdef"

    async def handle(self, client_id: int, request: httpx.Request) -> httpx.Response:
        self.requests.append((client_id, request))
        assert request.method == "POST"
        assert request.headers["origin"] == route.VAL_ORIGIN
        assert "cookie" not in request.headers
        body = json.loads(request.content)
        path = request.url.path
        if path == "/api/public-one-use":
            assert set(body) == {"body"}
            artifact_id = "aou-" + "1" * 24
            read_token = "read_" + "1" * 32
            cleanup_token = "cleanup_" + "2" * 32
            self.rows[artifact_id] = {
                "body": body["body"], "read": read_token, "cleanup": cleanup_token,
            }
            return httpx.Response(201, json={
                "artifactId": artifact_id, "readToken": read_token,
                "cleanupToken": cleanup_token, "maxUses": 1,
            })
        identifier, action = path.rsplit("/", 2)[-2:]
        row = self.rows.get(identifier)
        if row is None:
            return httpx.Response(404, json={"error": "not_found"})
        if action == "race-reveal":
            assert body == {"token": row["read"]}
            self.arrivals += 1
            arrival = self.arrivals
            if arrival == 2:
                self.both_arrived.set()
            await asyncio.wait_for(self.both_arrived.wait(), timeout=2.0)
            headers = {
                "X-Lab-Overlap": "2", "X-Lab-Race-Pair": self.pair_id,
            }
            if self.fault == "missing_header" and arrival == 1:
                del headers["X-Lab-Overlap"]
            if self.fault == "mismatched_pair" and arrival == 1:
                headers["X-Lab-Race-Pair"] = "fedcba9876543210"
            if self.fault == "redirect" and arrival == 1:
                return httpx.Response(302, headers={"Location": "https://offscope.example/"})
            if self.fault == "ambiguous" and arrival == 1:
                return httpx.Response(200, json={"unexpected": True}, headers=headers)
            if self.vulnerable or arrival == 1:
                return httpx.Response(200, json={
                    "artifactId": identifier, "body": row["body"],
                }, headers=headers)
            return httpx.Response(403, json={"error": "already_used"}, headers=headers)
        if action == "retire":
            assert body == {"token": row["cleanup"]}
            del self.rows[identifier]
            return httpx.Response(200, json={"retired": True})
        raise AssertionError(f"unexpected path: {path}")


def _setup(monkeypatch, tmp_path, twin: _RaceTwin, *, workflows=None):
    allowed = workflows if workflows is not None else [
        route.RACE_WORKFLOW,
        f"{route.RACE_WORKFLOW}:{route._RACE_PROFILE_REF}",
    ]
    envelope = AuthorizationEnvelope(
        envelope_id="b" * 32,
        researcher_identity="owned-val-race-research",
        target_handle="owned-val",
        authorized_origins=[route.VAL_ORIGIN],
        authorization_basis="owned VAL S26 race acceptance",
        disclosure_attestation=True,
        allowed_workflows=allowed,
    )
    envelope.sign()
    store = BehavioralReceiptStore(tmp_path / "receipts")
    monkeypatch.setattr(route, "get_envelope", lambda identifier: envelope if identifier == envelope.envelope_id else None)
    monkeypatch.setattr(route, "_controlled_origin", lambda origin: origin == route.VAL_ORIGIN)
    monkeypatch.setattr(route, "BehavioralReceiptStore", lambda: store)
    _NoWaitPacer.calls = 0
    monkeypatch.setattr(route, "H1RequestPacer", _NoWaitPacer)
    next_client_id = 0

    def new_client() -> httpx.AsyncClient:
        nonlocal next_client_id
        next_client_id += 1
        client_id = next_client_id

        async def handle(request: httpx.Request) -> httpx.Response:
            return await twin.handle(client_id, request)

        return httpx.AsyncClient(
            transport=httpx.MockTransport(handle), follow_redirects=False,
            trust_env=False,
        )

    monkeypatch.setattr(route, "_new_client", new_client)
    request = route.RunValAnonymousOneUseRequest(
        envelope_id=envelope.envelope_id,
        reviewed_profile_ref=route._RACE_PROFILE_REF,
    )
    return request, store


def test_race_route_is_mounted_and_profile_is_bounded():
    paths = app.openapi()["paths"]
    assert "/v1/foundry/anonymous-one-use/val-s26-race-run" in paths
    assert "/v1/foundry/anonymous-one-use/val-s26-race-profile" in paths
    profile = asyncio.run(route.val_s26_race_profile(_=True))
    assert profile["reviewed_profile_ref"] == route._RACE_PROFILE_REF
    assert profile["maximum_application_requests"] == 5
    assert profile["paired_request_count"] == 2
    assert profile["finding_authority"] is False


@pytest.mark.parametrize("vulnerable,verdict", [
    (False, "one_use_honored_under_overlap"),
    (True, "concurrent_double_reveal_observed_cleanup_unverified"),
])
def test_race_twins_bind_two_arrivals_and_spend_one_content_free_receipt(
    monkeypatch, tmp_path, vulnerable, verdict,
):
    twin = _RaceTwin(vulnerable=vulnerable)
    request, store = _setup(monkeypatch, tmp_path, twin)
    outcome = asyncio.run(route.run_val_s26_race(request, _=True))
    assert twin.arrivals == 2
    assert len(twin.requests) == 5
    assert [item.url.path.rsplit("/", 1)[-1] for _, item in twin.requests] == [
        "public-one-use", "race-reveal", "race-reveal", "retire", "reveal",
    ]
    assert len({client_id for client_id, _ in twin.requests[1:3]}) == 2
    assert _NoWaitPacer.calls == 4  # One pacing slot for the pair, none between them.
    assert twin.rows == {}
    assert outcome["verdict"] == verdict
    assert outcome["request_count"] == 5
    assert len(set(outcome["phase_refs"])) == 5
    assert outcome["overlap_arrivals_bound"] is True
    assert outcome["cleanup_verified"] is False
    assert outcome["finding_authority"] is False
    assert outcome["promotion_authority"] is False
    redacted = {key: value for key, value in outcome.items() if key != "receipt_id"}
    assert redacted_outcome(redacted) == redacted
    persisted = next((tmp_path / "receipts").glob("*.json")).read_text()
    public = json.dumps(outcome)
    canary = json.loads(twin.requests[0][1].content)["body"]
    tokens = [json.loads(item.content)["token"] for _, item in twin.requests[1:]]
    for private in [canary, *tokens, twin.pair_id]:
        assert private not in public and private not in persisted
    assert store.load(outcome["receipt_id"].removeprefix("behavioral-")).state == "completed"
    with pytest.raises(HTTPException) as repeated:
        asyncio.run(route.run_val_s26_race(request, _=True))
    assert repeated.value.status_code == 409
    assert repeated.value.detail == "val_s26_one_use_receipt_spent"
    assert len(twin.requests) == 5


@pytest.mark.parametrize("fault", ["missing_header", "mismatched_pair"])
def test_missing_target_overlap_witness_aborts_and_retires(monkeypatch, tmp_path, fault):
    twin = _RaceTwin(fault=fault)
    request, _ = _setup(monkeypatch, tmp_path, twin)
    with pytest.raises(HTTPException) as denied:
        asyncio.run(route.run_val_s26_race(request, _=True))
    assert denied.value.status_code == 409
    assert denied.value.detail == "val_s26_target_overlap_unconfirmed"
    assert twin.arrivals == 2
    assert Counter(item.url.path.rsplit("/", 1)[-1] for _, item in twin.requests) == {
        "public-one-use": 1, "race-reveal": 2, "retire": 1,
    }
    assert twin.rows == {}
    receipt = json.loads(next((tmp_path / "receipts").glob("*.json")).read_text())
    assert receipt["state"] == "aborted"


@pytest.mark.parametrize("change", ["profile", "workflow"])
def test_race_authority_refuses_before_target_io(monkeypatch, tmp_path, change):
    twin = _RaceTwin()
    workflows = [
        route.WORKFLOW, f"{route.WORKFLOW}:{route._PROFILE_REF}",
    ] if change == "workflow" else None
    request, _ = _setup(monkeypatch, tmp_path, twin, workflows=workflows)
    if change == "profile":
        request = request.model_copy(update={"reviewed_profile_ref": route._PROFILE_REF})
    with pytest.raises(HTTPException) as denied:
        asyncio.run(route.run_val_s26_race(request, _=True))
    assert denied.value.status_code == 409
    assert denied.value.detail == (
        "val_s26_profile_changed" if change == "profile" else "val_s26_authority_denied"
    )
    assert twin.requests == []
    assert not (tmp_path / "receipts").exists()


@pytest.mark.parametrize("fault,reason", [
    ("redirect", "val_s26_redirect_refused"),
    ("ambiguous", "val_s26_race_effect_ambiguous"),
])
def test_race_uncertain_response_aborts_receipt_and_retires(
    monkeypatch, tmp_path, fault, reason,
):
    twin = _RaceTwin(fault=fault)
    request, _ = _setup(monkeypatch, tmp_path, twin)
    with pytest.raises(HTTPException) as denied:
        asyncio.run(route.run_val_s26_race(request, _=True))
    assert denied.value.status_code == 409
    assert denied.value.detail == reason
    assert twin.arrivals == 2
    assert twin.rows == {}
    assert [item.url.path.rsplit("/", 1)[-1] for _, item in twin.requests[-1:]] == ["retire"]
    receipt = json.loads(next((tmp_path / "receipts").glob("*.json")).read_text())
    assert receipt["state"] == "aborted"
