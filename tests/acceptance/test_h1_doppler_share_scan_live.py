"""Opt-in current-build URL-scan acceptance on one owned Doppler Share.

Set SENTINEL_RUN_LIVE_H1_DOPPLER_SHARE_SCAN=1, an existing private
SENTINEL_DATA_DIR, and SENTINEL_H1_DOPPLER_SHARE_SCAN_REVIEW_DIGEST to the
current reviewed HackerOne digest. This test creates one synthetic one-view
Share and sends one paired read through /v1/scans/start. It never retries a
spent attempt or runs in the default suite.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import stat
import time
import uuid
from pathlib import Path

import httpx
import pytest

from core.behavior.receipts import BehavioralReceiptStore
from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.bounty.h1_client import HackerOneClient
from core.foundry.authorization import AuthorizationEnvelope, save_envelope
from core.server.api import app
from core.server.routers import h1_doppler_share_effect as effect
from core.server.routers import h1_doppler_share_trial as trial
from core.server.routers.auth import verify_sensitive_token, verify_token
from scripts.verify_h1_doppler_share_race import verify_scan_race


RUN_LIVE = os.environ.get("SENTINEL_RUN_LIVE_H1_DOPPLER_SHARE_SCAN") == "1"


def _private_root() -> Path:
    raw = os.environ.get("SENTINEL_DATA_DIR", "")
    root = Path(raw)
    assert raw and root.is_absolute() and root.is_dir(), (
        "set SENTINEL_DATA_DIR to an existing private pilot root"
    )
    assert stat.S_IMODE(root.stat().st_mode) == 0o700
    assert not os.environ.get("SENTINELFORGE_AUTHZ_STORE"), (
        "unset the authorization-store override to use SENTINEL_DATA_DIR"
    )
    return root


def _current_review(client: HackerOneClient):
    reviewed = os.environ.get(
        "SENTINEL_H1_DOPPLER_SHARE_SCAN_REVIEW_DIGEST", "",
    )
    assert re.fullmatch(r"[0-9a-f]{64}", reviewed) is not None, (
        "set the exact current H1 review digest after reviewing Doppler's "
        "Share asset instruction and conduct for one owned paired-read scan"
    )
    snapshot = fetch_h1_active_snapshot(
        client, handle="doppler", target_url=trial.HOME,
    )
    assert snapshot.target_origin == trial.ORIGIN
    assert snapshot.program.accepts_submissions
    assert snapshot.program.policy.strip()
    assert snapshot.report_hold is False
    assert snapshot.review_digest == reviewed, (
        "the current H1 program, conduct, or Share scope changed"
    )
    assert any(
        item.asset_type.strip().upper() == "URL"
        and item.asset_identifier.strip().lower().rstrip("/") in {
            "share.doppler.com", trial.ORIGIN,
        }
        and item.eligible_for_bounty
        and item.instruction is not None and item.instruction.strip()
        for item in snapshot.dto.in_scope
    ), "the exact bounty-eligible Share URL instruction is unavailable"
    return snapshot


def _signed_envelope(client: HackerOneClient, review_marker: str):
    envelope = AuthorizationEnvelope(
        envelope_id=uuid.uuid4().hex,
        researcher_identity=client.credential_username(),
        target_handle="doppler",
        authorized_origins=[trial.ORIGIN],
        authorization_basis=(
            "authenticated H1 Doppler Share review for one synthetic "
            "one-view one-day Share and one paired read " + review_marker
        ),
        disclosure_attestation=True,
        allowed_workflows=[
            trial._CREATE_WORKFLOW_SCAN, effect._RACE_WORKFLOW_SCAN,
        ],
    )
    envelope.sign()
    assert envelope.is_approved() and envelope.signature_is_valid()
    return envelope


async def _mounted_scan(envelope_id: str) -> tuple[str, dict, dict, dict]:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://sentinel-local", follow_redirects=False,
    ) as client:
        started = await client.post("/v1/scans/start", json={
            "target": trial.HOME,
            "mode": "bug_bounty",
            "bounty_handle": "doppler",
            "scope_strict": True,
            "modules": [],
            "behavioral_one_click": {
                "mode": "h1_doppler_share",
                "completion": "behavioral_phase_only",
                "envelope_id": envelope_id,
            },
        })
        assert started.status_code == 202, (
            f"Share URL scan refused before its run: HTTP {started.status_code}"
        )
        scan_id = started.json()["session_id"]
        deadline = time.monotonic() + 180
        while True:
            status_response = await client.get("/v1/scans/status")
            assert status_response.status_code == 200
            status = status_response.json()
            assert status.get("session_id") == scan_id
            if status.get("status") in {"completed", "error", "cancelled"}:
                break
            assert time.monotonic() < deadline, "Share URL scan did not finish"
            await asyncio.sleep(0.2)
        results_response = await client.get("/v1/scans/results")
        assert results_response.status_code == 200
        report_response = await client.get(
            f"/v1/scans/sessions/{scan_id}/bounty-report",
            params={"format": "json"},
        )
        assert report_response.status_code == 200
        return scan_id, status, results_response.json(), report_response.json()


def _summary_path() -> Path | None:
    raw = os.environ.get("SENTINEL_H1_DOPPLER_SHARE_SCAN_SUMMARY_PATH", "")
    if not raw:
        return None
    path = Path(raw)
    assert path.is_absolute() and path.parent.is_dir()
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert not path.exists() and not path.is_symlink()
    return path


def _write_summary(path: Path | None, summary: dict) -> None:
    if path is None:
        return
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            descriptor = -1
            json.dump(summary, output, sort_keys=True, separators=(",", ":"))
            output.write("\n")
    finally:
        if descriptor >= 0:
            os.close(descriptor)


@pytest.mark.skipif(
    not RUN_LIVE,
    reason="set SENTINEL_RUN_LIVE_H1_DOPPLER_SHARE_SCAN=1 for the H1 URL scan",
)
def test_h1_doppler_share_url_scan_live():
    root = _private_root()
    summary_path = _summary_path()
    client = HackerOneClient()
    snapshot = _current_review(client)
    envelope = _signed_envelope(client, snapshot.required_basis_marker)
    admitted = snapshot.admit(envelope)
    assert admitted.allows(trial.HOME) and admitted.allows(trial.SEND)
    saved = save_envelope(envelope)
    assert saved.parent == root / "authorizations"
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600

    previous = {
        dependency: app.dependency_overrides.get(dependency)
        for dependency in (verify_sensitive_token, verify_token)
    }
    for dependency in previous:
        app.dependency_overrides[dependency] = lambda: True
    try:
        scan_id, status, results, report = asyncio.run(
            _mounted_scan(envelope.envelope_id)
        )
    finally:
        for dependency, original in previous.items():
            if original is None:
                app.dependency_overrides.pop(dependency, None)
            else:
                app.dependency_overrides[dependency] = original

    phase = results.get("behavioral_one_click") or {}
    summary = {
        "kind": "h1_doppler_share_scan_live_summary",
        "schema_version": 1,
        "scan_id": scan_id,
        "h1_review_ref": snapshot.required_basis_marker,
        "scan_status": status.get("status"),
        "phase_status": phase.get("status"),
        "effect_status": phase.get("result_status"),
        "effect_state": phase.get("effect_state"),
        "owned_state_possible": phase.get("owned_state_possible"),
        "requests_sent": phase.get("requests_sent"),
        "receipt_id": phase.get("receipt_id"),
        "finding_count": len(results.get("findings") or []),
        "report_count": report.get("count"),
        "finding_authority": False,
        "promotion_authority": False,
    }
    _write_summary(summary_path, summary)
    assert status["status"] == "completed"
    assert phase["status"] == "completed_no_finding"
    assert phase["result_status"] in {
        "paired_read_denied_observed",
        "concurrent_double_read_candidate_cleanup_unverified",
    }
    assert phase["requests_sent"] == 6
    assert phase["profile_mode"] == "h1_doppler_share"
    assert phase["effect_state"] == "completed"
    assert phase["owned_state_possible"] is True
    assert phase["receipt_state"] == "completed"
    assert summary["finding_count"] == report["count"] == 0

    created = BehavioralReceiptStore(root / "behavioral_receipts").load(
        trial._scan_create_fingerprint(scan_id)
    )
    assert created is not None and created.state == "completed"
    assert created.outcome is not None
    capture_ref = created.outcome["private_capture_ref"]
    offline = verify_scan_race(root, scan_id, capture_ref)
    assert offline["receipt_state"] == "completed"
    assert offline["status"] == phase["result_status"]
    assert offline["server_overlap_verified"] is False
    assert offline["cleanup_verified"] is False
    assert offline["finding_authority"] is False
    assert offline["promotion_authority"] is False
