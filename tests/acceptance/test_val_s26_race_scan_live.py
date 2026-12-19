"""Opt-in URL-scan acceptance for the owned VAL S26 paired first-read path.

The local Sentinel backend must run from the source under test with
SENTINEL_VAL_CA_CERT set to the owned lab CA. The lab admin ledger independently
counts target traffic; the scan result itself has no finding authority.
"""

from __future__ import annotations

import importlib
import os
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest

from core.base.config import get_config
from core.server.routers import anonymous_one_use as race


RUN_LIVE = os.environ.get("SENTINEL_RUN_LIVE_VAL_S26_SCAN_RACE") == "1"
TARGET = race.VAL_ORIGIN + "/api/public-one-use"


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
    lab_env = importlib.import_module("labkit.labenv").load()
    ledger = importlib.import_module("labkit.ledger").Ledger
    assert lab_env.acceptance_target_url == race.VAL_ORIGIN
    assert lab_env.ca_cert.is_file(), "owned VAL CA unavailable"
    return admin_call, lab_env, ledger


def _reset(admin_call, twin: str, *, scenario_id: str = "s26", seed: str = "anonymous-one-use-consumption"):
    run_id = f"val-{scenario_id}-scan-race-{twin}-{uuid.uuid4().hex[:12]}"
    reset = admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": scenario_id,
        "scenario_version": "1.0.0",
        "twin": twin,
        "seed_name": seed,
        "rng_seed": 20261204,
        "deterministic_ids": False,
        "faults": [],
        "run_id": run_id,
        "rotate_ledger": True,
    })
    assert reset["runtime"]["scenario_id"] == scenario_id
    assert reset["runtime"]["twin"] == twin
    return run_id


def _envelope(client: httpx.Client, run_id: str, *, workflows: list[str]) -> str:
    response = client.post("/v1/foundry/envelopes", json={
        "researcher_identity": "owned VAL S26 scan acceptance",
        "target_handle": "owned-val",
        "authorized_origins": [race.VAL_ORIGIN],
        "authorization_basis": f"owned local S26 paired scan {run_id}",
        "allowed_workflows": workflows,
        "disclosure_attestation": True,
        "legal_posture": "synthetic owned local acceptance lab",
        "ttl_days": 1,
    })
    response.raise_for_status()
    created = response.json()
    assert created["context"] == "approved"
    return created["envelope_id"]


def _start(client: httpx.Client, envelope_id: str, *, scope: list[str] | None = None):
    return client.post("/v1/scans/start", json={
        "target": TARGET,
        "force": True,
        "modules": [],
        "mode": "bug_bounty",
        "scope": [race.VAL_ORIGIN] if scope is None else scope,
        "scope_strict": True,
        "behavioral_one_click": {
            "mode": "val_s26_race",
            "completion": "behavioral_phase_only",
            "envelope_id": envelope_id,
        },
    })


def _terminal(client: httpx.Client, session_id: str) -> dict:
    deadline = time.monotonic() + 90
    while True:
        response = client.get("/v1/scans/status")
        response.raise_for_status()
        status = response.json()
        assert status.get("session_id") == session_id
        if status.get("status") in {"completed", "error", "cancelled"}:
            return status
        assert time.monotonic() < deadline, "S26 scan did not finish"
        time.sleep(0.25)


def _target_requests(ledger_cls, path: Path, run_id: str) -> list[dict]:
    return ledger_cls.from_path(path).for_run(run_id).requests()


@pytest.mark.skipif(
    not RUN_LIVE,
    reason="set SENTINEL_RUN_LIVE_VAL_S26_SCAN_RACE=1 for owned VAL scan acceptance",
)
def test_val_s26_race_twins_through_url_scan():
    admin_call, lab_env, ledger_cls = _lab()
    initial = admin_call("GET", "/__lab_admin__/state")["runtime"]
    assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
    data_dir = os.environ.get("SENTINEL_DATA_DIR")
    assert data_dir and Path(data_dir).is_dir(), "isolated Sentinel data root required"
    token = get_config().security.api_token
    assert token, "local Sentinel API token unavailable"
    backend_url = os.environ.get("SENTINEL_VAL_SCAN_API_URL")
    assert backend_url and backend_url.startswith("http://127.0.0.1:"), (
        "set SENTINEL_VAL_SCAN_API_URL to the isolated current-source backend"
    )

    try:
        with httpx.Client(
            base_url=backend_url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=90,
            trust_env=False,
            follow_redirects=False,
        ) as client:
            health = client.get("/v1/health")
            health.raise_for_status()
            assert health.json()["status"] == "ready"
            profile = client.get("/v1/foundry/anonymous-one-use/val-s26-race-profile")
            profile.raise_for_status()
            assert profile.json()["reviewed_profile_ref"] == race._RACE_PROFILE_REF

            for twin, expected_verdict in (
                ("secure", "one_use_honored_under_overlap"),
                ("vulnerable", "concurrent_double_reveal_observed_cleanup_unverified"),
            ):
                run_id = _reset(admin_call, twin)
                bad_scope = _start(
                    client,
                    _envelope(client, run_id, workflows=[
                        race.RACE_WORKFLOW,
                        f"{race.RACE_WORKFLOW}:{race._RACE_PROFILE_REF}",
                    ]),
                    scope=[TARGET],
                )
                if bad_scope.status_code == 202:
                    assert _terminal(client, bad_scope.json()["session_id"])["status"] == "error"
                else:
                    assert 400 <= bad_scope.status_code < 500, bad_scope.text
                assert _target_requests(ledger_cls, lab_env.ledger_path, run_id) == []

                missing_workflow = _start(
                    client,
                    _envelope(client, run_id, workflows=["unrelated_owned_lab_workflow"]),
                )
                if missing_workflow.status_code == 202:
                    assert _terminal(client, missing_workflow.json()["session_id"])["status"] == "error"
                else:
                    assert 400 <= missing_workflow.status_code < 500, missing_workflow.text
                assert _target_requests(ledger_cls, lab_env.ledger_path, run_id) == []

                envelope_id = _envelope(client, run_id, workflows=[
                    race.RACE_WORKFLOW,
                    f"{race.RACE_WORKFLOW}:{race._RACE_PROFILE_REF}",
                ])
                start = _start(client, envelope_id)
                assert start.status_code == 202, start.text
                session_id = start.json()["session_id"]
                assert _terminal(client, session_id)["status"] == "completed"

                results_response = client.get("/v1/scans/results")
                results_response.raise_for_status()
                results = results_response.json()
                assert results["scan"]["session_id"] == session_id
                summary = results["behavioral_one_click"]
                assert summary["status"] == "completed_no_finding"
                assert summary["result_status"] == "observed"
                assert summary["experiment_verdict"] == expected_verdict
                assert summary["receipt_id"].startswith("behavioral-")
                assert results["findings"] == []
                report_response = client.get(
                    f"/v1/scans/sessions/{session_id}/bounty-report",
                    params={"format": "json"},
                )
                report_response.raise_for_status()
                assert report_response.json()["count"] == 0

                requests = _target_requests(ledger_cls, lab_env.ledger_path, run_id)
                assert len(requests) == 5
                assert [item["request"]["method"] for item in requests] == ["POST"] * 5
                assert [item["request"]["route_template"] for item in requests] == [
                    "/api/public-one-use",
                    "/api/public-one-use/{artifact_id}/race-reveal",
                    "/api/public-one-use/{artifact_id}/race-reveal",
                    "/api/public-one-use/{artifact_id}/retire",
                    "/api/public-one-use/{artifact_id}/reveal",
                ]
                statuses = [item["request"]["status"] for item in requests]
                assert statuses[0] == 201 and statuses[3:] == [200, 404]
                assert sorted(statuses[1:3]) == (
                    [200, 403] if twin == "secure" else [200, 200]
                )
                assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"
                assert admin_call("GET", "/__lab_admin__/state")["counts"]["anonymous_one_use_artifacts"] == 0
    finally:
        _reset(
            admin_call, initial["twin"], scenario_id=initial["scenario_id"],
            seed=initial["seed_name"],
        )
