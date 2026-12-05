"""Mounted local recovery API for persisted H1 cleanup obligations."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import httpx
from fastapi import Response

from core.data.h1_owned_cleanup_obligations import H1OwnedCleanupObligationDenied
from core.server.api import app
from core.server.routers import h1_owned_cleanup as route
from core.server.routers import val_derived_exemplar


CAPTURE = "native_ordered_capture:" + "a" * 64
CANDIDATE = "artifact_lineage_candidate:" + "b" * 64
RECEIPT = "behavioral-" + "c" * 64


def test_local_cleanup_recovery_lists_pending_and_reconciles_only_a_receipt(monkeypatch):
    calls = []

    class Store:
        async def list_pending(self, **passed):
            calls.append(("list", passed))
            return [{
                "id": 7,
                "obligation_ref": "h1_owned_cleanup_obligation:" + "d" * 64,
                "state": "abandoned",
            }]

        async def close_verified(self, **passed):
            calls.append(("close", passed))
            return True

    monkeypatch.setattr(route, "H1_OWNED_CLEANUP_OBLIGATIONS", Store())

    async def exercise():
        response = Response()
        listed = await route.list_h1_owned_cleanup_obligations(
            response, limit=1, before_id=None, _=None,
        )
        assert response.headers["Cache-Control"] == "no-store"
        assert listed["count"] == 1
        assert listed["next_before_id"] == 7
        assert listed["target_traffic_sent"] is False
        reconciled = await route.reconcile_h1_owned_cleanup_obligation(
            route.ReconcileH1OwnedCleanupRequest(
                capture_ref=CAPTURE, candidate_id=CANDIDATE, receipt_id=RECEIPT,
            ), Response(), None,
        )
        assert reconciled["status"] == "verified"
        assert reconciled["cleanup_verified"] is True
        assert reconciled["verified_cleanup_receipt_id"] == RECEIPT
        assert reconciled["target_traffic_sent"] is False
        assert calls == [
            ("list", {"limit": 1, "before_id": None}),
            ("close", {
                "capture_ref": CAPTURE,
                "candidate_id": CANDIDATE,
                "receipt_id": RECEIPT,
            }),
        ]

    asyncio.run(exercise())


def test_mounted_cleanup_recovery_requires_local_operator_token(monkeypatch):
    monkeypatch.setattr(
        val_derived_exemplar, "get_config",
        lambda: SimpleNamespace(
            api_host="127.0.0.1",
            security=SimpleNamespace(api_token="synthetic-operator-token"),
        ),
    )
    list_path = "/v1/foundry/h1-owned-cleanup-obligations"
    reconcile_path = list_path + "/reconcile"
    assert list_path in app.openapi()["paths"]
    assert reconcile_path in app.openapi()["paths"]
    payload = {
        "capture_ref": CAPTURE, "candidate_id": CANDIDATE,
        "receipt_id": RECEIPT,
    }

    async def exercise():
        for path, body in ((list_path, None), (reconcile_path, payload)):
            local = httpx.ASGITransport(app=app, client=("127.0.0.1", 1234))
            async with httpx.AsyncClient(transport=local, base_url="http://localhost") as client:
                denied = await (
                    client.get(path) if body is None else client.post(path, json=body)
                )
            assert denied.status_code == 401

            remote = httpx.ASGITransport(app=app, client=("203.0.113.7", 1234))
            async with httpx.AsyncClient(transport=remote, base_url="http://localhost") as client:
                denied = await (
                    client.get(path, headers={"Authorization": "Bearer synthetic-operator-token"})
                    if body is None else client.post(
                        path, json=body,
                        headers={"Authorization": "Bearer synthetic-operator-token"},
                    )
                )
            assert denied.status_code == 403

    asyncio.run(exercise())


def test_reconcile_rejects_mismatched_persisted_proof(monkeypatch):
    class Store:
        async def close_verified(self, **_passed):
            raise H1OwnedCleanupObligationDenied("h1_owned_cleanup_receipt_binding_changed")

    monkeypatch.setattr(route, "H1_OWNED_CLEANUP_OBLIGATIONS", Store())

    async def exercise():
        response = Response()
        try:
            await route.reconcile_h1_owned_cleanup_obligation(
                route.ReconcileH1OwnedCleanupRequest(
                    capture_ref=CAPTURE, candidate_id=CANDIDATE,
                    receipt_id=RECEIPT,
                ), response, None,
            )
        except Exception as exc:
            assert getattr(exc, "status_code", None) == 409
            assert getattr(exc, "detail", None) == "h1_owned_cleanup_receipt_binding_changed"
        else:
            raise AssertionError("mismatched receipt was accepted")
        assert response.headers["Cache-Control"] == "no-store"

    asyncio.run(exercise())
