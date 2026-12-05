"""Opt-in native VAL URL-to-report acceptance through the ordinary Scan API.

Requires the owned VAL HTTPS edge on port 8443, a running current-tree Sentinel
backend, and the native app connected to that backend. The VAL S20 helper's
origin is set to the lab's published 8443 port in this test process. Run only
with SENTINEL_RUN_NATIVE_VAL_REPORT=1; this test
resets S05 and S06, creates two owned accounts per twin, and verifies cleanup.
"""

from __future__ import annotations

import importlib
import os
import re
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest

from core.base.config import get_config


RUN_NATIVE_VAL = os.environ.get("SENTINEL_RUN_NATIVE_VAL_REPORT") == "1"
VAL_ORIGIN = "https://app.sentinel-lab.test:8443"


def _labkit(monkeypatch):
    override = os.environ.get("SENTINEL_VAL_REPO")
    if override:
        root = Path(override).resolve()
    else:
        sentinel_root = next(
            (parent for parent in Path(__file__).resolve().parents if parent.name == "sentinelforge"),
            None,
        )
        if sentinel_root is None:
            pytest.fail("Cannot locate the Sentinel repository")
        root = sentinel_root.parent / "sentinel-visual-acceptance-lab"
    if not (root / "compose.yml").is_file():
        pytest.fail(f"Owned VAL repository is unavailable at {root}")
    sys.path.insert(0, str(root))
    admin_call = importlib.import_module("labkit.cli").admin_call
    bridge = importlib.import_module("labkit.val_s20_bridge")
    operator = importlib.import_module("labkit.val_s20_operator")
    monkeypatch.setattr(bridge, "ORIGIN", VAL_ORIGIN)
    monkeypatch.setattr(operator, "ORIGIN", VAL_ORIGIN)
    return admin_call, VAL_ORIGIN, operator.prepare_from_url


def _run_twin(client: httpx.Client, admin_call, origin: str, prepare_from_url, twin: str) -> dict:
    scenario = "s05" if twin == "vulnerable" else "s06"
    run_id = f"val-s20-native-report-{uuid.uuid4().hex[:12]}"
    reset = admin_call("POST", "/__lab_admin__/reset", {
        "scenario_id": scenario,
        "scenario_version": "1.0.0",
        "twin": twin,
        "seed_name": "cross-user-document-scope",
        "rng_seed": 20260505,
        "deterministic_ids": False,
        "faults": [],
        "run_id": run_id,
        "rotate_ledger": True,
    })
    assert reset["runtime"]["scenario_id"] == scenario

    prepared = prepare_from_url(client, run_id)
    identities = [prepared["source_persona_id"], prepared["peer_persona_id"]]
    envelope_response = client.post("/v1/foundry/envelopes", json={
        "researcher_identity": "local VAL native acceptance",
        "target_handle": "owned-val-native-report",
        "authorized_origins": [origin],
        "authorization_basis": f"owned VAL S05/S06 native report proof {run_id}",
        "allowed_workflows": [
            "behavioral_object_authorization", "val_owned_capture_cleanup",
        ],
        "provisioned_persona_ids_by_origin": {origin: identities},
        "disclosure_attestation": True,
        "max_accounts_per_service": 2,
        "legal_posture": "synthetic owned local acceptance lab",
        "ttl_days": 1,
    })
    envelope_response.raise_for_status()
    envelope = envelope_response.json()
    assert envelope["context"] == "approved"

    start = client.post("/v1/scans/start", json={
        "target": origin + "/capture/document-create-use",
        "force": True,
        "modules": [],
        "mode": "bug_bounty",
        "scope": [origin],
        "scope_strict": True,
        "behavioral_one_click": {
            "completion": "behavioral_phase_only",
            "envelope_id": envelope["envelope_id"],
            "source_persona_id": identities[0],
            "peer_persona_id": identities[1],
        },
    })
    assert start.status_code == 202, f"scan start HTTP {start.status_code}"
    session_id = start.json()["session_id"]
    deadline = time.monotonic() + 180
    while True:
        response = client.get("/v1/scans/status")
        response.raise_for_status()
        status = response.json()
        assert status.get("session_id") == session_id
        if status.get("status") in {"completed", "error", "cancelled"}:
            break
        assert time.monotonic() < deadline, "Scan did not finish"
        time.sleep(0.25)
    assert status["status"] == "completed", f"scan terminal {status['status']}"

    results_response = client.get("/v1/scans/results")
    results_response.raise_for_status()
    results = results_response.json()
    report_response = client.get(
        f"/v1/scans/sessions/{session_id}/bounty-report", params={"format": "json"},
    )
    report_response.raise_for_status()
    report = report_response.json()
    assert report["triage"]["hold"] == 0
    assert admin_call("GET", "/__lab_admin__/cleanup")["terminal_state"] == "clean"

    findings = results.get("findings") or []
    if twin == "vulnerable":
        assert results["behavioral_one_click"]["status"] == "confirmed_finding"
        assert len(findings) == report["count"] == 1
        assert report["reports"][0]["reproduction_kind"] == "evidence_attestation"
        assert "Broken Object-Level Authorization" in report["markdown"]
        assert re.search(r"private-[a-z]+-[0-9a-f]{32}", report["markdown"]) is None
        assert re.search(
            r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
            report["markdown"],
        ) is None
        assert "unknown\n\nEffect class: unknown" not in report["markdown"]
    else:
        assert results["behavioral_one_click"]["status"] == "completed_no_finding"
        assert len(findings) == report["count"] == 0
    return {
        "twin": twin,
        "scan_status": status["status"],
        "behavioral_status": results["behavioral_one_click"]["status"],
        "findings": len(findings),
        "reports": report["count"],
        "cleanup": "clean",
    }


@pytest.mark.skipif(
    not RUN_NATIVE_VAL,
    reason="set SENTINEL_RUN_NATIVE_VAL_REPORT=1 for the owned native VAL run",
)
def test_native_val_s05_s06_url_to_report_through_scan(monkeypatch):
    admin_call, origin, prepare_from_url = _labkit(monkeypatch)
    token = get_config().security.api_token
    assert token, "local Sentinel API token unavailable"
    base_url = os.environ.get("SENTINEL_VAL_NATIVE_API_URL", "http://127.0.0.1:8766")
    with httpx.Client(
        base_url=base_url,
        headers={"Authorization": f"Bearer {token}"},
        timeout=90,
        trust_env=False,
        follow_redirects=False,
    ) as client:
        health = client.get("/v1/health")
        health.raise_for_status()
        assert health.json()["status"] == "ready"
        results = [
            _run_twin(client, admin_call, origin, prepare_from_url, "vulnerable"),
            _run_twin(client, admin_call, origin, prepare_from_url, "secure"),
        ]
    print("Native VAL URL-to-report acceptance: " + str(results))
