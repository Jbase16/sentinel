"""Opt-in live Doppler Share race acceptance through Sentinel's mounted API.

This test uses one new synthetic, one-view Share and one bounded two-POST pair.
It requires SENTINEL_RUN_LIVE_H1_DOPPLER_SHARE_RACE=1, an explicit existing
SENTINEL_DATA_DIR with the completed v3 Share receipt, and
SENTINEL_H1_DOPPLER_SHARE_RACE_CONDUCT_REVIEW_DIGEST set to the current H1
review digest after the operator has reviewed its policy and exact Share asset
instruction for this traffic shape. It is never part of the default test run.
An optional SENTINEL_H1_DOPPLER_SHARE_RACE_SUMMARY_PATH writes a new 0600
redacted summary file. The source root and prior receipts are not reset.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import stat
import uuid
from pathlib import Path

import httpx
import pytest

from core.behavior.receipts import BehavioralReceiptStore, redacted_outcome
from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.bounty.h1_client import HackerOneClient
from core.foundry.authorization import AuthorizationEnvelope, save_envelope
from core.server.api import app
from core.server.routers import h1_doppler_share_effect as effect
from core.server.routers import h1_doppler_share_trial as trial
from core.server.routers.auth import verify_sensitive_token


RUN_LIVE = os.environ.get("SENTINEL_RUN_LIVE_H1_DOPPLER_SHARE_RACE") == "1"
_CREATE_PATH = "/v1/foundry/h1-doppler-share-trial"
_EFFECT_PATH = "/v1/foundry/h1-doppler-share-effect"


def _private_root() -> Path:
    raw = os.environ.get("SENTINEL_DATA_DIR", "")
    root = Path(raw)
    assert raw and root.is_absolute() and root.is_dir(), (
        "set SENTINEL_DATA_DIR to the existing private Share data root"
    )
    assert (root / "behavioral_receipts").is_dir(), (
        "SENTINEL_DATA_DIR has no existing Share receipts"
    )
    assert (root / "h1_doppler_private_shares").is_dir(), (
        "SENTINEL_DATA_DIR has no existing private Share store"
    )
    receipts = BehavioralReceiptStore(root / "behavioral_receipts")
    prior = receipts.load(trial._CREATE_FINGERPRINT_V3)
    assert prior is not None and prior.state == "completed", (
        "the existing Share root lacks a completed v3 creation receipt"
    )
    assert receipts.load(trial._CREATE_FINGERPRINT_V4) is None, (
        "the one-use v4 creation receipt has already been reserved or spent"
    )
    return root


def _current_review(client: HackerOneClient):
    reviewed = os.environ.get(
        "SENTINEL_H1_DOPPLER_SHARE_RACE_CONDUCT_REVIEW_DIGEST", "",
    )
    assert re.fullmatch(r"[0-9a-f]{64}", reviewed) is not None, (
        "set the exact current H1 review digest after reviewing Doppler's "
        "policy and Share asset instruction for one synthetic share and "
        "one synchronized two-POST pair"
    )
    snapshot = fetch_h1_active_snapshot(
        client, handle="doppler", target_url=trial.HOME,
    )
    assert snapshot.target_origin == trial.ORIGIN
    assert snapshot.program.accepts_submissions
    assert snapshot.program.policy.strip()
    assert snapshot.report_hold is False
    assert snapshot.review_digest == reviewed, (
        "the current H1 conduct and scope differ from the reviewed digest"
    )
    assert any(
        item.asset_type.strip().upper() == "URL"
        and item.asset_identifier.strip().lower().rstrip("/") in {
            "share.doppler.com", trial.ORIGIN,
        }
        and item.eligible_for_bounty
        and item.instruction is not None and item.instruction.strip()
        for item in snapshot.dto.in_scope
    ), "the exact bounty-eligible Share URL asset instruction is unavailable"
    return snapshot


def _envelope(*, identity: str, workflow: str, review_marker: str) -> AuthorizationEnvelope:
    envelope = AuthorizationEnvelope(
        envelope_id=uuid.uuid4().hex,
        researcher_identity=identity,
        target_handle="doppler",
        authorized_origins=[trial.ORIGIN],
        authorization_basis=(
            "authenticated H1 Doppler Share reviewed one synthetic one-view "
            "one-day Share and one synchronized two-POST pair " + review_marker
        ),
        disclosure_attestation=True,
        allowed_workflows=[workflow],
    )
    envelope.sign()
    assert envelope.is_approved() and envelope.signature_is_valid()
    return envelope


async def _mounted_run(create_envelope: AuthorizationEnvelope, race_envelope: AuthorizationEnvelope):
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://sentinel-local", follow_redirects=False,
    ) as client:
        create_profile_response = await client.get(f"{_CREATE_PATH}/profile-v4")
        assert create_profile_response.status_code == 200, "v4 profile unavailable"
        create_profile = create_profile_response.json()
        assert create_profile["target_origin"] == trial.ORIGIN
        assert create_profile["reviewed_trial_ref"] == trial._PROFILE_REF_V4
        assert create_profile["create_workflow"] == trial._CREATE_WORKFLOW_V4
        assert create_profile["maximum_create_stage_requests"] == 2
        assert create_profile["maximum_create_stage_mutations"] == 1
        assert create_profile["required_private_response_slots"] == 5
        assert create_profile["finding_authority"] is False

        race_profile_response = await client.get(f"{_EFFECT_PATH}/race-profile")
        assert race_profile_response.status_code == 200, "race profile unavailable"
        race_profile = race_profile_response.json()
        assert race_profile["target_origin"] == trial.ORIGIN
        assert race_profile["source_trial_ref"] == trial._PROFILE_REF_V4
        assert race_profile["reviewed_effect_ref"] == effect._RACE_REF
        assert race_profile["workflow"] == effect._RACE_WORKFLOW
        assert race_profile["maximum_application_requests"] == 4
        assert race_profile["server_overlap_verified"] is False
        assert race_profile["finding_authority"] is False

        created_response = await client.post(
            f"{_CREATE_PATH}/create-v4",
            json={
                "envelope_id": create_envelope.envelope_id,
                "reviewed_trial_ref": trial._PROFILE_REF_V4,
            },
        )
        assert created_response.status_code == 200, (
            "v4 creation did not complete; inspect private receipt state"
        )
        created = created_response.json()
        assert created["kind"] == "h1_doppler_share_trial_create"
        assert created["reviewed_trial_ref"] == trial._PROFILE_REF_V4
        assert created["application_request_count"] == 2
        assert created["mutation_request_count"] == 1
        assert created["one_view_requested"] is True
        assert created["one_day_requested"] is True
        assert created["cleanup_verified"] is False
        assert created["finding_authority"] is False
        assert created["promotion_authority"] is False
        assert redacted_outcome({
            key: value for key, value in created.items() if key != "receipt_id"
        }) == {key: value for key, value in created.items() if key != "receipt_id"}

        raced_response = await client.post(
            f"{_EFFECT_PATH}/race-run",
            json={
                "envelope_id": race_envelope.envelope_id,
                "reviewed_effect_ref": effect._RACE_REF,
                "private_capture_ref": created["private_capture_ref"],
            },
        )
        assert raced_response.status_code == 200, (
            "race effect did not complete; inspect private receipt state"
        )
        raced = raced_response.json()
        return created, raced


def _summary_destination() -> Path | None:
    raw = os.environ.get("SENTINEL_H1_DOPPLER_SHARE_RACE_SUMMARY_PATH", "")
    if not raw:
        return None
    path = Path(raw)
    assert (
        path.is_absolute() and path.parent.is_dir()
        and not path.exists() and not path.is_symlink()
        and os.access(path.parent, os.W_OK)
    ), (
        "summary path must be a new absolute file in a writable existing directory"
    )
    return path


def _write_redacted_summary(path: Path | None, summary: dict) -> None:
    if path is None:
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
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
    reason="set SENTINEL_RUN_LIVE_H1_DOPPLER_SHARE_RACE=1 for the live H1 Share run",
)
def test_mounted_h1_doppler_share_race_live():
    root = _private_root()  # Verify existing custody before any H1 or target request.
    summary_path = _summary_destination()
    assert not os.environ.get("SENTINELFORGE_AUTHZ_STORE"), (
        "unset the authorization-store override to use SENTINEL_DATA_DIR"
    )
    client = HackerOneClient()
    identity = client.credential_username()
    snapshot = _current_review(client)
    create_envelope = _envelope(
        identity=identity, workflow=trial._CREATE_WORKFLOW_V4,
        review_marker=snapshot.required_basis_marker,
    )
    race_envelope = _envelope(
        identity=identity, workflow=effect._RACE_WORKFLOW,
        review_marker=snapshot.required_basis_marker,
    )
    create_admission = snapshot.admit(create_envelope)
    race_admission = snapshot.admit(race_envelope)
    assert all(
        admission.allows(url)
        for admission in (create_admission, race_admission)
        for url in (trial.HOME, trial.SEND)
    ), "current H1 admission does not cover the exact Share create URLs"
    for envelope in (create_envelope, race_envelope):
        saved = save_envelope(envelope)
        assert saved.parent == root / "authorizations"
        assert stat.S_IMODE(saved.stat().st_mode) == 0o600
    previous_override = app.dependency_overrides.get(verify_sensitive_token)
    app.dependency_overrides[verify_sensitive_token] = lambda: True
    try:
        created, raced = asyncio.run(_mounted_run(create_envelope, race_envelope))
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(verify_sensitive_token, None)
        else:
            app.dependency_overrides[verify_sensitive_token] = previous_override

    assert raced["kind"] == "h1_doppler_share_race_effect"
    assert raced["status"] in {
        "concurrent_double_read_candidate_cleanup_unverified",
        "paired_read_denied_observed",
    }
    assert raced["reviewed_effect_ref"] == effect._RACE_REF
    assert raced["source_create_ref"] == trial._PROFILE_REF_V4
    assert raced["source_capture_ref"] == created["private_capture_ref"]
    assert raced["h1_review_ref"] == snapshot.required_basis_marker
    assert raced["application_request_count"] == 4
    assert created["application_request_count"] + raced["application_request_count"] == 6
    assert raced["server_overlap_verified"] is False
    assert raced["cleanup_verified"] is False
    assert raced["finding_authority"] is False
    assert raced["promotion_authority"] is False
    assert redacted_outcome({
        key: value for key, value in raced.items() if key != "receipt_id"
    }) == {key: value for key, value in raced.items() if key != "receipt_id"}
    _write_redacted_summary(summary_path, {
        "kind": "h1_doppler_share_race_live_summary",
        "schema_version": 1,
        "target_ref": raced["target_ref"],
        "h1_review_ref": snapshot.required_basis_marker,
        "create_receipt_id": created["receipt_id"],
        "race_receipt_id": raced["receipt_id"],
        "create_profile_ref": trial._PROFILE_REF_V4,
        "race_profile_ref": effect._RACE_REF,
        "source_capture_ref": created["private_capture_ref"],
        "status": raced["status"],
        "application_request_count": 6,
        "server_overlap_verified": False,
        "cleanup_verified": False,
        "finding_authority": False,
        "promotion_authority": False,
    })
