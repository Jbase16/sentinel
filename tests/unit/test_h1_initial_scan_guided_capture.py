"""Original zero-lead scans continue through reviewed native actions without rewriting history."""

from __future__ import annotations

import copy
import hashlib
from types import SimpleNamespace
import uuid

import pytest
from fastapi import HTTPException, Response
from pydantic import ValidationError

from core.base.config import SentinelConfig, StorageConfig
from core.base import config as config_module
from core.behavior.native_capture_store import (
    NativeCaptureStoreError,
    load_native_ordered_capture,
    remember_native_ordered_capture,
)
from core.behavior.native_artifact_lineage import prepare_native_ordered_artifact_leads
from core.behavior.native_scan_lead_store import load_h1_scan_lead_manifest
from core.behavior.receipts import (
    BehavioralReceiptStore,
    redacted_receipt_context,
    request_fingerprint,
)
from core.data.db import Database
from core.data.h1_owned_cleanup_obligations import H1OwnedCleanupObligationStore
from core.foundry import authorization
from core.foundry.authorization import AuthorizationEnvelope
from core.server import h1_initial_scan_source as source
from core.server.routers import h1_derived_guided_capture as route
from tests.unit.test_h1_derived_guided_capture_router import _harness
from tests.unit.test_derived_artifact_exemplar_profile import (
    MEMBER,
    ORIGIN,
    OWNER,
    SESSION_MEMBER,
    SESSION_OWNER,
    _record,
)


def _initial(monkeypatch, tmp_path, *, peer_url=None):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path / "data"))
    harness = _harness(monkeypatch, role="initial_scan_lead")
    original = AuthorizationEnvelope.from_dict(
        {
            **harness.envelope.to_dict(),
            "envelope_id": "c" * 32,
        }
    )
    original.sign()
    envelopes = {
        original.envelope_id: original,
        harness.envelope.envelope_id: harness.envelope,
    }
    monkeypatch.setattr(authorization, "get_envelope", envelopes.get)
    monkeypatch.setattr(source, "get_envelope", envelopes.get)
    records = [
        _record("owner-page", OWNER, "GET", "/dashboard"),
        _record("peer-page", MEMBER, "GET", "/dashboard"),
    ]
    for record in records:
        record.update(action="network_capture", type="fetch")
    prepared = prepare_native_ordered_artifact_leads(
        records[:1],
        records[1:],
        source_persona_id=OWNER,
        peer_persona_id=MEMBER,
        source_capture_persona_id=OWNER,
        peer_capture_persona_id=MEMBER,
        source_limit_reached=False,
        peer_limit_reached=False,
        scope_filter=lambda url: url.startswith(ORIGIN + "/"),
    )
    assert prepared.summary["candidate_count"] == 0
    assert remember_native_ordered_capture(
        prepared,
        target_origin=ORIGIN,
        source_persona_id=OWNER,
        peer_persona_id=MEMBER,
        envelope_id=original.envelope_id,
        envelope_signature=original.attestation_signature,
        source_session_id=SESSION_OWNER,
        peer_session_id=SESSION_MEMBER,
    )
    scan_id = str(uuid.uuid4())
    fingerprint_input = {
        "mode": "h1_native_derived_artifact_capture_v1",
        "target_url": ORIGIN + "/dashboard",
        "envelope_id": original.envelope_id,
        "source_persona_id": OWNER,
        "peer_persona_id": MEMBER,
        "h1_program_handle": harness.snapshot.handle,
        "h1_review_digest": harness.snapshot.review_digest,
        "scan_attempt_id": hashlib.sha256(
            f"h1_native_capture_scan:{scan_id}".encode()
        ).hexdigest()[:32],
    }
    if peer_url is not None:
        fingerprint_input["h1_peer_target_url"] = peer_url
    fingerprint = request_fingerprint(fingerprint_input)
    store = BehavioralReceiptStore()
    reservation = store.reserve(
        fingerprint,
        context=redacted_receipt_context(
            target_origin=ORIGIN,
            envelope_id=original.envelope_id,
            source_persona_id=OWNER,
            peer_persona_id=MEMBER,
        ),
    )
    receipt = store.complete(
        fingerprint,
        reservation_token=reservation.reservation_token,
        outcome={
            "kind": "cross_principal_witness_only",
            "schema_version": 1,
            "status": "captured_no_proposal",
            "witness_run_id": "behavioral_shadow_run:" + "1" * 64,
            "proposal_count": 0,
            "proposal_refs": [],
            "capture_pair": {
                "source": {"records": 1, "bytes": 100, "limit_reached": False},
                "peer": {"records": 1, "bytes": 100, "limit_reached": False},
            },
            "owned_target_origin_bound": False,
            "live_observed": False,
            "real_concurrency_effect_observed": False,
            "finding": None,
            "finding_confirmed": False,
            "finding_authority": False,
            "promotion_authority": False,
            "native_artifact_lineage": prepared.summary,
        },
    )
    public = {
        key: prepared.summary[key]
        for key in (
            "status",
            "capture_ref",
            "candidate_count",
            "candidates",
            "executable",
            "finding_authority",
            "promotion_authority",
        )
    }
    harness.saved = {
        "id": scan_id,
        "target": ORIGIN + "/dashboard",
        "status": "completed",
        "h1_report_review": {
            "source": "h1_active_scope",
            "review_digest": harness.snapshot.review_digest,
        },
        "behavioral_one_click": {
            "status": "completed_no_finding",
            "receipt_state": "completed",
            "receipt_reused": False,
            "receipt_id": receipt.receipt_id,
            "native_artifact_lineage": public,
        },
    }

    class SavedDatabase:
        async def get_session(self, requested):
            return harness.saved if requested == scan_id else None

    monkeypatch.setattr(
        source, "Database", SimpleNamespace(instance=lambda: SavedDatabase())
    )
    monkeypatch.setattr(
        config_module,
        "_config",
        SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "db")),
    )
    harness.database = Database()
    harness.obligations = H1OwnedCleanupObligationStore(database=harness.database)
    monkeypatch.setattr(route, "H1_OWNED_CLEANUP_OBLIGATIONS", harness.obligations)
    harness.request = route.StartH1GuidedCaptureRequest(
        **{
            **_start_payload(harness),
            "source_scan_id": scan_id,
            "source_scan_envelope_id": original.envelope_id,
            "source_peer_target_url": peer_url,
        },
    )
    harness.original = original
    harness.receipt = receipt
    return harness


def _start_payload(harness):
    return {
        "envelope_id": harness.envelope.envelope_id,
        "capture_role": harness.role,
        "h1_program_handle": harness.snapshot.handle,
        "identity_url": ORIGIN + "/identity",
        "owner_persona_id": OWNER,
        "member_persona_id": MEMBER,
    }


async def _observe(ref, index):
    return await route.observe_h1_derived_guided_phase(
        route.ObserveH1GuidedCaptureRequest(
            session_ref=ref, phase_index=index, dwell_seconds=0.1
        ),
        Response(),
        None,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("peer_url", [None, ORIGIN + "/peer-dashboard"])
async def test_zero_lead_scan_retains_separate_guided_receipt_and_open_cleanup(
    monkeypatch, tmp_path, peer_url
):
    h = _initial(monkeypatch, tmp_path, peer_url=peer_url)
    original_saved = copy.deepcopy(h.saved)
    started = await route.start_h1_derived_guided_capture(h.request, Response(), None)
    assert started["source_scan_id"] == h.saved["id"]
    assert started["cleanup_obligation_ref"] is None
    for index in range(3):
        await _observe(started["session_ref"], index)
    result = await route.finish_h1_derived_guided_capture(
        route.FinishH1GuidedCaptureRequest(session_ref=started["session_ref"]),
        Response(),
        None,
    )
    assert (
        result["finding_authority"] is False and result["promotion_authority"] is False
    )
    assert result["executable"] is False
    assert result["original_scan_lead"]["scan_id"] == h.saved["id"]
    assert result["witness_receipt_id"] != h.receipt.receipt_id
    assert h.saved == original_saved
    manifest = load_h1_scan_lead_manifest(h.saved["id"])
    assert manifest.schema_version == 2
    assert manifest.leads[0].schema_version == 2
    assert manifest.leads[0].cleanup_obligation_ref == result["cleanup_obligation_ref"]
    assert manifest.leads[0].witness_receipt_id == result["witness_receipt_id"]
    obligation = await h.obligations.get_for_source_scan(h.saved["id"])
    assert obligation["state"] == "open"
    assert obligation["capture_ref"] == result["capture_ref"]
    assert h.capture_calls == [0, 1, 2]
    with pytest.raises(HTTPException):
        await route.start_h1_derived_guided_capture(h.request, Response(), None)
    assert h.capture_calls == [0, 1, 2]
    await h.database.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        "status",
        "reused",
        "review",
        "receipt",
        "target",
        "candidates",
        "source_id",
        "peer_url",
        "session",
        "signature",
    ],
)
async def test_initial_preflight_refuses_source_drift_without_observing(
    monkeypatch, tmp_path, change
):
    h = _initial(monkeypatch, tmp_path)
    if change == "status":
        h.saved["status"] = "Running"
    elif change == "reused":
        h.saved["behavioral_one_click"]["receipt_reused"] = True
    elif change == "review":
        h.saved["h1_report_review"]["review_digest"] = "0" * 64
    elif change == "receipt":
        h.saved["behavioral_one_click"]["receipt_id"] = "behavioral-" + "0" * 64
    elif change == "target":
        h.saved["target"] = ORIGIN + "/different"
    elif change == "candidates":
        h.saved["behavioral_one_click"]["native_artifact_lineage"][
            "candidate_count"
        ] = 1
    elif change == "source_id":
        h.request = h.request.model_copy(update={"source_scan_id": str(uuid.uuid4())})
    elif change == "peer_url":
        h.request = h.request.model_copy(
            update={"source_peer_target_url": ORIGIN + "/different"}
        )
    elif change == "session":
        h.sessions[OWNER] = "changed-native-session"
    elif change == "signature":
        h.original.attestation_signature = "0" * 64
    with pytest.raises(HTTPException):
        await route.start_h1_derived_guided_capture(h.request, Response(), None)
    assert not h.capture_calls and not h.identity_calls


@pytest.mark.asyncio
async def test_original_scan_rechecked_before_each_phase_and_finish(
    monkeypatch, tmp_path
):
    h = _initial(monkeypatch, tmp_path)
    started = await route.start_h1_derived_guided_capture(h.request, Response(), None)
    ref = started["session_ref"]
    await _observe(ref, 0)
    h.saved["behavioral_one_click"]["receipt_reused"] = True
    with pytest.raises(HTTPException):
        await _observe(ref, 1)
    assert h.capture_calls == [0]
    h.saved["behavioral_one_click"]["receipt_reused"] = False
    await _observe(ref, 1)
    await _observe(ref, 2)
    h.saved["status"] = "Running"
    with pytest.raises(HTTPException):
        await route.finish_h1_derived_guided_capture(
            route.FinishH1GuidedCaptureRequest(session_ref=ref), Response(), None
        )
    assert h.capture_calls == [0, 1, 2]
    assert (await h.obligations.get_for_source_scan(h.saved["id"]))["state"] == "open"
    await h.database.close()


@pytest.mark.asyncio
async def test_phase_zero_guard_survives_router_restart(monkeypatch, tmp_path):
    h = _initial(monkeypatch, tmp_path)
    first = await route.start_h1_derived_guided_capture(h.request, Response(), None)
    await _observe(first["session_ref"], 0)
    route._SESSIONS.clear()
    route._STARTED.clear()
    identity_count = len(h.identity_calls)
    with pytest.raises(HTTPException):
        await route.start_h1_derived_guided_capture(h.request, Response(), None)
    assert len(h.identity_calls) == identity_count
    assert h.capture_calls == [0]
    assert (await h.obligations.get_for_source_scan(h.saved["id"]))["state"] == "open"
    await h.database.close()


@pytest.mark.asyncio
async def test_manifest_failure_leaves_obligation_and_finish_cannot_retry(
    monkeypatch, tmp_path
):
    h = _initial(monkeypatch, tmp_path)
    started = await route.start_h1_derived_guided_capture(h.request, Response(), None)
    for index in range(3):
        await _observe(started["session_ref"], index)

    def fail(**kwargs):
        raise OSError("manifest publication failed")

    monkeypatch.setattr(route, "persist_h1_initial_scan_lead_manifest", fail)
    req = route.FinishH1GuidedCaptureRequest(session_ref=started["session_ref"])
    with pytest.raises(HTTPException) as error:
        await route.finish_h1_derived_guided_capture(req, Response(), None)
    assert error.value.detail["status"] == "terminal_finish_refused"
    assert error.value.detail["capture_retained"] is False
    with pytest.raises(NativeCaptureStoreError, match="native_capture_unavailable"):
        load_native_ordered_capture(
            error.value.detail["capture_ref"],
            expected_target_origin=ORIGIN,
            expected_source_persona_id=OWNER,
            expected_peer_persona_id=MEMBER,
            expected_envelope_id=h.envelope.envelope_id,
            expected_envelope_signature=h.envelope.attestation_signature,
            expected_source_session_id=SESSION_OWNER,
            expected_peer_session_id=SESSION_MEMBER,
        )
    with pytest.raises(HTTPException):
        await route.finish_h1_derived_guided_capture(req, Response(), None)
    assert h.capture_calls == [0, 1, 2]
    assert (await h.obligations.get_for_source_scan(h.saved["id"]))["state"] == "open"
    await h.database.close()


def test_initial_role_requires_fresh_authority_and_source_triple():
    base = dict(
        envelope_id="a" * 32,
        capture_role="initial_scan_lead",
        h1_program_handle="owned_program",
        identity_url=ORIGIN + "/identity",
        owner_persona_id=OWNER,
        member_persona_id=MEMBER,
    )
    with pytest.raises(ValidationError):
        route.StartH1GuidedCaptureRequest(**base)
    with pytest.raises(ValidationError):
        route.StartH1GuidedCaptureRequest(
            **base, source_scan_id=str(uuid.uuid4()), source_scan_envelope_id="a" * 32
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "invalid", ["method", "status", "multiple_fetches", "changed_actor", "off_origin"]
)
async def test_initial_phase_refuses_invalid_observation_and_cannot_repeat(
    monkeypatch, tmp_path, invalid
):
    h = _initial(monkeypatch, tmp_path)
    started = await route.start_h1_derived_guided_capture(h.request, Response(), None)
    if invalid == "method":
        h.records[0]["method"] = "GET"
    elif invalid == "status":
        h.records[0]["response_status"] = 500
    elif invalid == "off_origin":
        h.records[0]["url"] = "https://other.example.test/resource"
    else:
        from dataclasses import replace

        observe = route.driver.capture_persona_observation

        async def altered(**kwargs):
            artifact = await observe(**kwargs)
            return replace(
                artifact,
                **(
                    {"records": artifact.records + artifact.records}
                    if invalid == "multiple_fetches"
                    else {"persona_id": MEMBER}
                ),
            )

        monkeypatch.setattr(route.driver, "capture_persona_observation", altered)
    with pytest.raises(HTTPException):
        await _observe(started["session_ref"], 0)
    with pytest.raises(HTTPException):
        await _observe(started["session_ref"], 0)
    assert h.capture_calls == [0]
    assert (await h.obligations.get_for_source_scan(h.saved["id"]))["state"] == "open"
    await h.database.close()
