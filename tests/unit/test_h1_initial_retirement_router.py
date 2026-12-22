"""Exact initial-lead retirement, durable single attempt and local reconciliation."""

from __future__ import annotations

import copy
import json

import pytest
from fastapi import HTTPException, Response
from pydantic import ValidationError

from core.behavior.native_capture_store import load_native_ordered_capture
from core.behavior.receipts import BehavioralReceiptStore
from core.data.h1_owned_cleanup_obligations import H1OwnedCleanupObligationDenied
from core.foundry import authorization
from core.foundry.authorization import AuthorizationEnvelope
from core.server.routers import h1_derived_guided_capture as guided
from core.server.routers import h1_initial_retirement as route
from core.server.routers.driver import PersonaCaptureArtifact
from tests.unit.test_h1_initial_scan_guided_capture import _initial, _observe
from tests.unit.test_derived_artifact_exemplar_profile import (
    MEMBER, ORIGIN, OWNER, SESSION_OWNER, _record,
)


def _selection():
    def locator(kind, pointer):
        return {"kind": kind, "pointer": pointer}
    return {
        "creation_resource_locator": locator("response_json", "/documentId"),
        "creation_marker_locator": locator("request_json", "/body"),
        "producer_resource_locator": locator("request_path", "/segments/2"),
        "baseline_resource_locator": locator("response_json", "/documentId"),
        "owner_read_resource_locator": locator("request_path", "/segments/2"),
        "owner_response_resource_locator": locator("response_json", "/documentId"),
        "retirement_resource_locator": locator("request_path", "/segments/2"),
        "marker_pointer": "/body", "retirement_pointer": "/deleted",
    }


async def _harness(monkeypatch, tmp_path):
    h = _initial(monkeypatch, tmp_path)
    started = await guided.start_h1_derived_guided_capture(h.request, Response(), None)
    for index in range(3):
        await _observe(started["session_ref"], index)
    h.retained = await guided.finish_h1_derived_guided_capture(
        guided.FinishH1GuidedCaptureRequest(session_ref=started["session_ref"]), Response(), None,
    )
    h.retirement_envelope = AuthorizationEnvelope.from_dict({**h.envelope.to_dict(), "envelope_id": "e" * 32})
    h.retirement_envelope.sign()
    envelopes = {value.envelope_id: value for value in (h.original, h.envelope, h.retirement_envelope)}
    monkeypatch.setattr(authorization, "get_envelope", envelopes.get)
    h.resource = json.loads(h.records[0]["response_body"])["documentId"]
    h.marker = json.loads(h.records[0]["request_body"])["body"]
    h.retirement_records = [
        _record("read", OWNER, "GET", f"/api/documents/{h.resource}", response={"documentId": h.resource, "body": h.marker}),
        _record("retire", OWNER, "PATCH", f"/api/documents/{h.resource}/retire", body={"deleted": True}, response={"deleted": True}),
        _record("absence", OWNER, "GET", f"/api/documents/{h.resource}", status=404, response={"error": "not_found"}),
    ]
    for record in h.retirement_records:
        record.update(action="network_capture", type="fetch")
    h.retirement_calls = []
    h.retirement_identity_calls = []
    h.artifact_overrides = {}

    async def context(**kwargs):
        if kwargs.get("expected_review_digest") is not None:
            assert kwargs["expected_review_digest"] == h.snapshot.review_digest
        return h.retirement_envelope, h.snapshot, h.admission, h.owner, h.member, h.sessions

    async def identity(**kwargs):
        # Reservation and obligation must exist before any identity traffic.
        row = await h.obligations.get_for_source_scan(h.saved["id"])
        assert row["retirement_receipt_id"]
        assert BehavioralReceiptStore().load(row["retirement_receipt_id"].removeprefix("behavioral-"))
        h.retirement_identity_calls.append(kwargs)
        return "/account/email"

    async def observe(**kwargs):
        index = len(h.retirement_calls)
        row = await h.obligations.get_for_source_scan(h.saved["id"])
        assert row["retirement_receipt_id"]
        h.retirement_calls.append(index)
        kwargs["on_started"]()
        artifact = dict(persona_id=OWNER, path="/private/unused", records=(h.retirement_records[index],),
                        captured_bytes=1024, limit_reached=False, page_url=ORIGIN + "/research", session_id=SESSION_OWNER)
        artifact.update(h.artifact_overrides)
        return PersonaCaptureArtifact(**artifact)

    monkeypatch.setattr(route, "_context", context)
    monkeypatch.setattr(route, "_identity_pointer", identity)
    monkeypatch.setattr(route.driver, "capture_persona_observation", observe)
    monkeypatch.setattr(route, "H1_OWNED_CLEANUP_OBLIGATIONS", h.obligations)
    route._SESSIONS.clear()
    h.start = route.StartH1InitialRetirementRequest(
        envelope_id=h.retirement_envelope.envelope_id, original_scan_lead=h.retained["original_scan_lead"],
        h1_program_handle=h.snapshot.handle, identity_url=ORIGIN + "/identity",
        owner_persona_id=OWNER, member_persona_id=MEMBER, selection=_selection(),
    )
    return h


async def _start(h):
    return await route.start_h1_initial_retirement(h.start, Response(), None)


async def _phase(ref, index):
    return await route.observe_h1_initial_retirement(route.ObserveH1InitialRetirementRequest(
        session_ref=ref, phase_index=index, dwell_seconds=0.1,
    ), Response(), None)


async def _finish(ref):
    return await route.finish_h1_initial_retirement(route.FinishH1InitialRetirementRequest(session_ref=ref), Response(), None)


@pytest.mark.asyncio
async def test_exact_retirement_closes_initial_obligation_and_retains_original_capture(monkeypatch, tmp_path):
    h = await _harness(monkeypatch, tmp_path)
    original = copy.deepcopy(h.saved)
    start = await _start(h)
    assert start["complete"] is False and start["phase_index"] == 0
    for index in range(3):
        result = await _phase(start["session_ref"], index)
        assert result["completed_phases"] == index + 1
    result = await _finish(start["session_ref"])
    assert result["cleanup_verified"] and result["complete"]
    assert result["cleanup_proof_ref"].startswith("h1_initial_retirement_proof:")
    assert result["finding_authority"] is False and result["promotion_authority"] is False
    receipt = BehavioralReceiptStore().load(result["receipt_id"].removeprefix("behavioral-"))
    assert receipt.outcome["kind"] == "h1_initial_retirement"
    assert len(receipt.outcome["phase_evidence"]) == 3
    assert h.resource not in json.dumps(receipt.to_dict())
    assert h.marker not in json.dumps(receipt.to_dict())
    assert load_native_ordered_capture(h.retained["capture_ref"])
    assert h.saved == original and h.retirement_calls == [0, 1, 2]
    assert (await h.obligations.get_for_source_scan(h.saved["id"]))["state"] == "verified"
    assert (await route.h1_initial_retirement_status(start["session_ref"], Response(), None))["cleanup_verified"]
    await h.database.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("phase,change", [
    (0, {"method": "POST"}), (0, {"response_status": 204}),
    (0, {"url": ORIGIN + "/api/documents/unrelated"}),
    (0, {"response_body": '{"documentId":"unrelated","body":"owned-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'}),
    (0, {"response_truncated": True}), (0, {"request_body_truncated": True}),
    (0, {"response_body": '{"documentId":"first","documentId":"last"}'}),
    (0, {"persona_id": MEMBER}), (0, {"action": "navigation"}),
    (1, {"response_status": 403}), (1, {"method": "GET"}),
    (1, {"url": ORIGIN + "/api/documents/unrelated/retire"}),
    (1, {"response_body": '{"deleted":false}'}), (1, {"response_body": '{"deleted":1}'}),
    (2, {"response_status": 200}), (2, {"url": ORIGIN + "/api/documents/unrelated"}),
    (2, {"method": "POST"}), (2, {"response_body": "not-json"}),
])
async def test_ambiguous_or_unrelated_phase_never_closes_and_cannot_replay(monkeypatch, tmp_path, phase, change):
    h = await _harness(monkeypatch, tmp_path)
    start = await _start(h)
    for index in range(phase):
        await _phase(start["session_ref"], index)
    h.retirement_records[phase].update(change)
    with pytest.raises(HTTPException):
        await _phase(start["session_ref"], phase)
    observed = len(h.retirement_calls)
    with pytest.raises(HTTPException):
        await _phase(start["session_ref"], phase)
    with pytest.raises(HTTPException):
        await _finish(start["session_ref"])
    assert len(h.retirement_calls) == observed
    assert (await h.obligations.get_for_source_scan(h.saved["id"]))["state"] == "open"
    assert (await route.h1_initial_retirement_status(start["session_ref"], Response(), None))["failed_attempt"]
    await h.database.close()


@pytest.mark.asyncio
async def test_absence_cannot_hide_owned_marker_in_error(monkeypatch, tmp_path):
    h = await _harness(monkeypatch, tmp_path)
    start = await _start(h)
    await _phase(start["session_ref"], 0)
    await _phase(start["session_ref"], 1)
    h.retirement_records[2]["response_body"] = json.dumps({"error": "missing " + h.marker})
    with pytest.raises(HTTPException, match="marker_still_present"):
        await _phase(start["session_ref"], 2)
    await h.database.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("overrides", [{"persona_id": MEMBER}, {"session_id": "wrong"}, {"limit_reached": True}, {"records": ()}])
async def test_native_actor_session_and_capture_boundary(monkeypatch, tmp_path, overrides):
    h = await _harness(monkeypatch, tmp_path)
    start = await _start(h)
    h.artifact_overrides = overrides
    with pytest.raises(HTTPException, match="capture_ambiguous"):
        await _phase(start["session_ref"], 0)
    await h.database.close()


@pytest.mark.asyncio
async def test_fresh_envelope_cannot_replay_durable_claim_after_restart(monkeypatch, tmp_path):
    h = await _harness(monkeypatch, tmp_path)
    await _start(h)
    identity_calls = len(h.retirement_identity_calls)
    route._SESSIONS.clear()
    h.retirement_envelope.envelope_id = "f" * 32
    h.retirement_envelope.sign()
    h.start.envelope_id = h.retirement_envelope.envelope_id
    with pytest.raises(HTTPException, match="already_attempted"):
        await _start(h)
    assert len(h.retirement_identity_calls) == identity_calls and not h.retirement_calls
    await h.database.close()


@pytest.mark.asyncio
async def test_completed_receipt_reconciles_after_database_failure_without_capture_or_traffic(monkeypatch, tmp_path):
    h = await _harness(monkeypatch, tmp_path)
    start = await _start(h)
    for index in range(3):
        await _phase(start["session_ref"], index)
    close = h.obligations.close_initial_verified

    async def unavailable(**kwargs):
        raise H1OwnedCleanupObligationDenied("disk_unavailable")

    monkeypatch.setattr(h.obligations, "close_initial_verified", unavailable)
    result = await _finish(start["session_ref"])
    assert result["complete"] and result["reconcile_available"] and not result["cleanup_verified"]
    assert (await h.obligations.get_for_source_scan(h.saved["id"]))["state"] == "open"
    route._SESSIONS.clear()
    monkeypatch.setattr(h.obligations, "close_initial_verified", close)

    async def forbidden(**kwargs):
        pytest.fail("reconciliation must not touch target or account authority")

    monkeypatch.setattr(route, "_context", forbidden)
    monkeypatch.setattr(route, "_identity_pointer", forbidden)
    monkeypatch.setattr(route.driver, "capture_persona_observation", forbidden)
    reconciled = await route.reconcile_h1_initial_retirement(route.ReconcileH1InitialRetirementRequest(
        source_scan_id=h.saved["id"], receipt_id=result["receipt_id"],
    ), Response(), None)
    assert reconciled["cleanup_verified"] and reconciled["target_requests"] == 0
    assert reconciled["session_ref"] is None and reconciled["original_scan_lead"] == h.retained["original_scan_lead"]
    await h.database.close()


@pytest.mark.asyncio
async def test_initial_selection_mismatch_is_refused_before_claim_or_identity(monkeypatch, tmp_path):
    h = await _harness(monkeypatch, tmp_path)
    h.start.selection.producer_resource_locator.pointer = "/segments/1"
    with pytest.raises(HTTPException, match="initial_binding_mismatch"):
        await _start(h)
    assert not h.retirement_identity_calls and not h.retirement_calls
    assert (await h.obligations.get_for_source_scan(h.saved["id"]))["retirement_receipt_id"] is None
    await h.database.close()


def test_selection_rejects_response_only_retirement_binding():
    selection = _selection()
    selection["retirement_resource_locator"]["kind"] = "response_json"
    with pytest.raises(ValidationError):
        route.RetirementSelectionInput(**selection)


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["signature", "session", "identity", "scope", "claim"])
async def test_current_context_rechecked_before_every_observation(monkeypatch, tmp_path, change):
    h = await _harness(monkeypatch, tmp_path)
    start = await _start(h)
    await _phase(start["session_ref"], 0)
    if change == "signature":
        h.retirement_envelope.attestation_signature = "1" * 64
    elif change == "session":
        h.sessions[OWNER] = "changed-owner-session"
    elif change == "identity":
        async def identity(**kwargs):
            return "/different/email"
        monkeypatch.setattr(route, "_identity_pointer", identity)
    elif change == "scope":
        h.admission.allows = lambda url: False
    else:
        original_get = h.obligations.get_for_source_scan
        async def changed(scan_id):
            return {**await original_get(scan_id), "retirement_manifest_digest": "1" * 64}
        monkeypatch.setattr(h.obligations, "get_for_source_scan", changed)
    with pytest.raises(HTTPException):
        await _phase(start["session_ref"], 1)
    assert h.retirement_calls == [0]
    await h.database.close()


@pytest.mark.asyncio
async def test_unavailable_driver_does_not_spend_retirement_claim(monkeypatch, tmp_path):
    h = await _harness(monkeypatch, tmp_path)
    def unavailable():
        raise RuntimeError("driver unavailable")
    monkeypatch.setattr(route.driver, "ensure_capture_available", unavailable)
    with pytest.raises(HTTPException):
        await _start(h)
    assert (await h.obligations.get_for_source_scan(h.saved["id"]))["retirement_receipt_id"] is None
    assert not h.retirement_identity_calls and not h.retirement_calls
    await h.database.close()


@pytest.mark.asyncio
async def test_phase_order_and_repeated_finish_do_not_send_extra_target_reads(monkeypatch, tmp_path):
    h = await _harness(monkeypatch, tmp_path)
    start = await _start(h)
    with pytest.raises(HTTPException, match="phase_order"):
        await _phase(start["session_ref"], 1)
    for index in range(3):
        await _phase(start["session_ref"], index)
    result = await _finish(start["session_ref"])
    count = len(h.retirement_identity_calls)
    repeated = await _finish(start["session_ref"])
    assert repeated == result and len(h.retirement_identity_calls) == count
    assert h.retirement_calls == [0, 1, 2]
    await h.database.close()


def test_duplicate_query_locator_does_not_select_only_first_value():
    record = {"url": ORIGIN + "/api/documents?document=owned&document=unrelated"}
    with pytest.raises(route.H1InitialRetirementDenied, match="query_ambiguous"):
        route._value(record, route.LocatorInput(kind="request_query", pointer="/document/0"))
