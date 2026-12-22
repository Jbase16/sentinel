"""Local-only admission for spent H1 S24 promotion reconciliation."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import httpx
import pytest

from core.server.api import app
from core.server.routers import val_derived_exemplar


@pytest.mark.parametrize(("path", "expected_detail"), [
    (
        "/v1/foundry/behavioral-derived-artifact-promotion-reconcile",
        "h1_promotion_private_witness_unavailable",
    ),
    (
        "/v1/foundry/behavioral-derived-artifact-scan-outcome-reconcile",
        "h1_scan_effect_pending_unavailable",
    ),
])
def test_h1_reconcile_is_mounted_and_requires_local_operator_token(
    monkeypatch, path, expected_detail,
):
    monkeypatch.setattr(
        val_derived_exemplar, "get_config",
        lambda: SimpleNamespace(
            api_host="127.0.0.1",
            security=SimpleNamespace(api_token="synthetic-operator-token"),
        ),
    )
    assert path in app.openapi()["paths"]
    body = {"receipt_id": "behavioral-" + "0" * 64}

    async def exercise():
        local = httpx.ASGITransport(app=app, client=("127.0.0.1", 1234))
        async with httpx.AsyncClient(
            transport=local, base_url="http://localhost",
        ) as client:
            missing = await client.post(path, json=body)
            authorized = await client.post(
                path, json=body,
                headers={"Authorization": "Bearer synthetic-operator-token"},
            )
        assert missing.status_code == 401
        assert authorized.status_code == 409
        assert authorized.json()["detail"] == expected_detail

        remote = httpx.ASGITransport(app=app, client=("203.0.113.7", 1234))
        async with httpx.AsyncClient(
            transport=remote, base_url="http://localhost",
        ) as client:
            denied = await client.post(
                path, json=body,
                headers={"Authorization": "Bearer synthetic-operator-token"},
            )
        assert denied.status_code == 403

    asyncio.run(exercise())
