"""Opt-in HTTPS acceptance of the owned VAL S26 paired first-read route.

The mounted Sentinel route creates one synthetic artifact and sends five
bounded application requests. Separate lab-admin reads verify cleanup; the
route's receipt does not claim a finding or independent cleanup authority.
"""

from __future__ import annotations

import asyncio
import importlib
import os
import sys
import uuid
from pathlib import Path

import httpx
import pytest

from core.behavior.receipts import BehavioralReceiptStore
from core.foundry.authorization import AuthorizationEnvelope
from core.server.api import app
from core.server.routers import anonymous_one_use as route
from core.server.routers.auth import verify_sensitive_token


RUN_LIVE = os.environ.get("SENTINEL_RUN_LIVE_VAL_S26_RACE") == "1"


def _lab():
    sentinel_root = next(
        (parent for parent in Path(__file__).resolve().parents if parent.name == "sentinelforge"),
        None,
    )
    assert sentinel_root is not None, "Sentinel repository unavailable"
    lab_root = sentinel_root.parent / "sentinel-visual-acceptance-lab"
    assert (lab_root / "compose.yml").is_file(), "owned VAL repository unavailable"
    sys.path.insert(0, str(lab_root))
    admin_call = importlib.import_module("labkit.cli").admin_call
    ca_cert = importlib.import_module("labkit.labenv").load().ca_cert
    assert ca_cert.is_file(), "owned VAL CA unavailable"
    return admin_call, ca_cert


def _reset(admin_call, twin: str, *, scenario_id: str = "s26", seed: str = "anonymous-one-use-consumption"):
    return admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": scenario_id,
        "scenario_version": "1.0.0",
        "twin": twin,
        "seed_name": seed,
        "rng_seed": 20261204,
        "deterministic_ids": False,
        "faults": [],
        "run_id": f"val-{scenario_id}-sentinel-race-{twin}-{uuid.uuid4().hex[:12]}",
        "rotate_ledger": True,
    })


async def _profile_and_run(envelope_id: str, profile_ref: str) -> dict:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://sentinel-local",
        follow_redirects=False,
    ) as client:
        profile_response = await client.get(
            "/v1/foundry/anonymous-one-use/val-s26-race-profile",
        )
        assert profile_response.status_code == 200, profile_response.text
        profile = profile_response.json()
        assert profile["reviewed_profile_ref"] == profile_ref
        assert profile["workflow"] == route.RACE_WORKFLOW
        assert profile["target_origin"] == route.VAL_ORIGIN
        assert profile["maximum_application_requests"] == 5
        assert profile["paired_request_count"] == 2
        assert profile["finding_authority"] is False
        assert profile["promotion_authority"] is False

        response = await client.post(
            "/v1/foundry/anonymous-one-use/val-s26-race-run",
            json={
                "envelope_id": envelope_id,
                "reviewed_profile_ref": profile_ref,
                "target_origin": route.VAL_ORIGIN,
            },
        )
        assert response.status_code == 200, response.text
        return response.json()


@pytest.mark.skipif(not RUN_LIVE, reason="set SENTINEL_RUN_LIVE_VAL_S26_RACE=1")
def test_current_sentinel_route_observes_owned_s26_race_twins(monkeypatch, tmp_path):
    admin_call, ca_cert = _lab()
    initial = admin_call("GET", "/__lab_admin__/state")["runtime"]
    assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
    monkeypatch.setenv("SENTINEL_VAL_CA_CERT", str(ca_cert))
    app.dependency_overrides[verify_sensitive_token] = lambda: True

    try:
        for twin, expected in (
            ("secure", "one_use_honored_under_overlap"),
            ("vulnerable", "concurrent_double_reveal_observed_cleanup_unverified"),
        ):
            reset = _reset(admin_call, twin)
            assert reset["runtime"]["scenario_id"] == "s26"
            assert reset["runtime"]["twin"] == twin
            envelope = AuthorizationEnvelope(
                envelope_id=uuid.uuid4().hex,
                researcher_identity="owned-val-s26-race-acceptance",
                target_handle="owned-val",
                authorized_origins=[route.VAL_ORIGIN],
                authorization_basis="owned local S26 paired first-read acceptance",
                disclosure_attestation=True,
                allowed_workflows=[
                    route.RACE_WORKFLOW,
                    f"{route.RACE_WORKFLOW}:{route._RACE_PROFILE_REF}",
                ],
            )
            envelope.sign()
            monkeypatch.setattr(
                route, "get_envelope",
                lambda identifier: envelope if identifier == envelope.envelope_id else None,
            )
            monkeypatch.setattr(
                route, "BehavioralReceiptStore",
                lambda: BehavioralReceiptStore(root=tmp_path / f"receipts-{twin}"),
            )
            observed = asyncio.run(_profile_and_run(envelope.envelope_id, route._RACE_PROFILE_REF))
            assert observed["kind"] == "anonymous_one_use_race_experiment"
            assert observed["status"] == "observed"
            assert observed["verdict"] == expected
            assert observed["reviewed_profile_ref"] == route._RACE_PROFILE_REF
            assert observed["request_count"] == 5
            assert len(observed["phase_refs"]) == 5
            assert observed["overlap_arrivals_bound"] is True
            assert observed["cleanup_verified"] is False
            assert observed["finding_authority"] is False
            assert observed["promotion_authority"] is False
            assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
            assert admin_call("GET", "/__lab_admin__/state")["counts"]["anonymous_one_use_artifacts"] == 0
    finally:
        app.dependency_overrides.pop(verify_sensitive_token, None)
        _reset(
            admin_call, initial["twin"], scenario_id=initial["scenario_id"],
            seed=initial["seed_name"],
        )
