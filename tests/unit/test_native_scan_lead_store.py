"""A scan lead remains content-free and bound to its completed witness."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import uuid
from types import SimpleNamespace

import pytest

from core.behavior.native_capture_store import NativeOrderedCaptureStore
from core.behavior.native_scan_lead_store import (
    H1NativeScanLeadDenied,
    bind_guided_completion,
    h1_operation_shape_ref,
    load_guided_completion,
    load_guided_completion_historical,
    load_h1_scan_lead,
    load_h1_scan_lead_manifest,
    load_h1_scan_lead_manifest_optional,
    persist_h1_scan_lead_manifest,
)
from core.behavior.receipts import (
    COMPLETED, redacted_receipt_context, request_fingerprint,
)
from tests.unit.test_native_capture_store import (
    ORIGIN, SIGNED_BINDINGS, TOKEN, _prepared, _records,
)


TARGET = ORIGIN + "/app"
HANDLE = "example-program"
REVIEW = "d" * 64


def _receipt_id(scan_id: str) -> str:
    return "behavioral-" + request_fingerprint({
        "mode": "h1_native_derived_artifact_capture_v1",
        "target_url": TARGET,
        "envelope_id": SIGNED_BINDINGS["envelope_id"],
        "source_persona_id": SIGNED_BINDINGS["source_persona_id"],
        "peer_persona_id": SIGNED_BINDINGS["peer_persona_id"],
        "h1_program_handle": HANDLE,
        "h1_review_digest": REVIEW,
        "scan_attempt_id": hashlib.sha256(
            f"h1_native_capture_scan:{scan_id}".encode()
        ).hexdigest()[:32],
    })


def _context(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path / "data"))
    scan_id = str(uuid.uuid4())
    prepared = _prepared()
    store = NativeOrderedCaptureStore()
    assert store.remember(prepared, **SIGNED_BINDINGS)
    capture = store.load(prepared.summary["capture_ref"])
    receipt_id = _receipt_id(scan_id)
    receipt = SimpleNamespace(
        receipt_id=receipt_id, state=COMPLETED,
        context=redacted_receipt_context(
            target_origin=ORIGIN,
            envelope_id=SIGNED_BINDINGS["envelope_id"],
            source_persona_id="owner", peer_persona_id="member",
        ),
        outcome={
            "kind": "cross_principal_witness_only",
            "finding": None, "finding_confirmed": False,
            "finding_authority": False, "promotion_authority": False,
            "native_artifact_lineage": prepared.summary,
        },
    )
    monkeypatch.setattr(
        "core.behavior.native_scan_lead_store.BehavioralReceiptStore.load",
        lambda self, _fingerprint: receipt,
    )
    original_envelope = SimpleNamespace(
        envelope_id="a" * 32, attestation_signature="b" * 64,
        target_handle=HANDLE, authorized_origins=[ORIGIN],
        signature_is_valid=lambda: True, is_expired=lambda: False,
    )
    guided_envelope = SimpleNamespace(
        envelope_id="c" * 32, attestation_signature="e" * 64,
        target_handle=HANDLE, authorized_origins=[ORIGIN],
        signature_is_valid=lambda: True, is_expired=lambda: False,
    )
    envelopes = {
        original_envelope.envelope_id: original_envelope,
        guided_envelope.envelope_id: guided_envelope,
    }
    monkeypatch.setattr(
        "core.foundry.authorization.get_envelope", envelopes.get,
    )
    kwargs = {
        "scan_id": scan_id, "scan_target_url": TARGET,
        "program_handle": HANDLE, "review_digest": REVIEW,
        "envelope_id": "a" * 32, "envelope_signature": "b" * 64,
        "target_origin": ORIGIN,
        "source_persona_id": "owner", "peer_persona_id": "member",
        "source_session_id": "owner-session", "peer_session_id": "member-session",
        "witness_receipt_id": receipt_id, "capture": capture,
    }
    expected = {
        "scan_id": scan_id, "capture_ref": capture.capture_ref,
        "candidate_id": capture.candidate_ids[0],
        "expected_program_handle": HANDLE,
        "expected_review_digest": REVIEW,
        "expected_target_origin": ORIGIN,
        "expected_source_persona_id": "owner",
        "expected_peer_persona_id": "member",
        "expected_source_session_id": "owner-session",
        "expected_peer_session_id": "member-session",
    }
    return kwargs, expected, receipt, envelopes


def test_manifest_is_private_content_free_and_loads_after_native_capture_is_gone(
    monkeypatch, tmp_path,
):
    kwargs, expected, _, _ = _context(monkeypatch, tmp_path)
    manifest = persist_h1_scan_lead_manifest(**kwargs)
    lead = load_h1_scan_lead(**expected)
    offline = load_h1_scan_lead_manifest(kwargs["scan_id"])
    assert manifest == offline
    assert manifest.leads == (lead,)
    assert len(lead.lead_manifest_digest) == 64
    assert lead.shape_ref.startswith("h1_operation_shape:")
    files = list((tmp_path / "data" / "h1_native_scan_leads").glob("*.json"))
    assert len(files) == 1
    assert stat.S_IMODE(files[0].stat().st_mode) == 0o600
    assert stat.S_IMODE(files[0].parent.stat().st_mode) == 0o700
    stored = files[0].read_text()
    assert TOKEN not in stored
    assert "response_body" not in stored
    assert "source_ref:" not in stored
    assert TARGET not in stored


def test_manifest_rejects_replay_scan_receipt_and_context_mismatch(monkeypatch, tmp_path):
    kwargs, expected, receipt, envelopes = _context(monkeypatch, tmp_path)
    with pytest.raises(H1NativeScanLeadDenied, match="receipt_scan_mismatch"):
        persist_h1_scan_lead_manifest(**{**kwargs, "witness_receipt_id": "behavioral-" + "0" * 64})
    persist_h1_scan_lead_manifest(**kwargs)
    with pytest.raises(H1NativeScanLeadDenied, match="replay"):
        persist_h1_scan_lead_manifest(**kwargs)
    with pytest.raises(H1NativeScanLeadDenied, match="binding_mismatch"):
        load_h1_scan_lead(**{**expected, "expected_review_digest": "f" * 64})
    with pytest.raises(H1NativeScanLeadDenied, match="binding_mismatch"):
        load_h1_scan_lead(**{**expected, "expected_peer_session_id": "other-session"})
    with pytest.raises(H1NativeScanLeadDenied, match="candidate_unavailable"):
        load_h1_scan_lead(**{**expected, "candidate_id": "artifact_lineage_candidate:" + "0" * 64})
    receipt.state = "aborted"
    with pytest.raises(H1NativeScanLeadDenied, match="receipt_mismatch"):
        load_h1_scan_lead(**expected)
    receipt.state = COMPLETED
    receipt.outcome["native_artifact_lineage"]["candidates"][0]["candidate_id"] = (
        "artifact_lineage_candidate:" + "0" * 64
    )
    with pytest.raises(H1NativeScanLeadDenied, match="receipt_mismatch"):
        load_h1_scan_lead(**expected)
    envelopes.clear()
    with pytest.raises(H1NativeScanLeadDenied, match="original_envelope_unavailable"):
        load_h1_scan_lead(**expected)


def test_expired_signed_envelope_retains_inert_report_manifest_only(monkeypatch, tmp_path):
    kwargs, expected, _, envelopes = _context(monkeypatch, tmp_path)
    original = envelopes["a" * 32]
    persist_h1_scan_lead_manifest(**kwargs)
    original.is_expired = lambda: True
    offline = load_h1_scan_lead_manifest(kwargs["scan_id"])
    assert offline.leads[0].candidate_id == expected["candidate_id"]
    with pytest.raises(H1NativeScanLeadDenied, match="original_envelope_unavailable"):
        load_h1_scan_lead(**expected)


def test_optional_manifest_distinguishes_absence_from_unsafe_storage(monkeypatch, tmp_path):
    kwargs, _, _, _ = _context(monkeypatch, tmp_path)
    assert load_h1_scan_lead_manifest_optional(kwargs["scan_id"]) is None
    root = tmp_path / "data" / "h1_native_scan_leads"
    root.parent.mkdir(parents=True)
    root.symlink_to(tmp_path / "missing")
    with pytest.raises(H1NativeScanLeadDenied, match="manifest_unavailable"):
        load_h1_scan_lead_manifest_optional(kwargs["scan_id"])


def test_interrupted_manifest_publication_can_retry_same_scan(monkeypatch, tmp_path):
    from core.behavior import native_scan_lead_store as store

    kwargs, _, _, _ = _context(monkeypatch, tmp_path)
    replace = store.os.replace
    def interrupted(_source, _target):
        raise OSError("interrupted before publication")
    monkeypatch.setattr(store.os, "replace", interrupted)
    with pytest.raises(H1NativeScanLeadDenied, match="storage_unsafe"):
        persist_h1_scan_lead_manifest(**kwargs)
    assert load_h1_scan_lead_manifest_optional(kwargs["scan_id"]) is None
    root = tmp_path / "data" / "h1_native_scan_leads"
    assert not list(root.glob(".lead-*.tmp"))
    monkeypatch.setattr(store.os, "replace", replace)
    assert persist_h1_scan_lead_manifest(**kwargs).scan_id == kwargs["scan_id"]


def test_manifest_rejects_tampering_and_unsafe_file(monkeypatch, tmp_path):
    kwargs, expected, _, _ = _context(monkeypatch, tmp_path)
    persist_h1_scan_lead_manifest(**kwargs)
    path = next((tmp_path / "data" / "h1_native_scan_leads").glob("*.json"))
    original = path.read_text()
    value = json.loads(original)
    value["review_digest"] = "f" * 64
    path.write_text(json.dumps(value))
    with pytest.raises(H1NativeScanLeadDenied, match="digest_mismatch"):
        load_h1_scan_lead(**expected)
    path.write_text(original)
    os.chmod(path, 0o600)
    path.unlink()
    path.symlink_to(tmp_path / "other")
    with pytest.raises(H1NativeScanLeadDenied, match="unavailable"):
        load_h1_scan_lead(**expected)


def test_shape_is_stable_across_fresh_values_and_guided_completion_is_one_shot(
    monkeypatch, tmp_path,
):
    kwargs, expected, _, envelopes = _context(monkeypatch, tmp_path)
    persist_h1_scan_lead_manifest(**kwargs)
    lead = load_h1_scan_lead(**expected)
    source, peer = _records("invite_11111111111111111111")
    guided_prepared = _prepared(source=source, peer=peer)
    guided_store = NativeOrderedCaptureStore()
    guided_binding = {
        **SIGNED_BINDINGS,
        "envelope_id": "c" * 32,
        "envelope_signature": "e" * 64,
    }
    assert guided_store.remember(guided_prepared, **guided_binding)
    guided_capture = guided_store.load(guided_prepared.summary["capture_ref"])
    candidate = guided_capture.select_candidate(guided_capture.candidate_ids[0])
    assert candidate.candidate_id != lead.candidate_id
    assert h1_operation_shape_ref(candidate) == lead.shape_ref
    completion = bind_guided_completion(
        lead=lead, capture_role="secure_exemplar",
        guided_capture=guided_capture,
        guided_candidate_id=candidate.candidate_id,
    )
    assert completion == load_guided_completion(lead=lead, capture_role="secure_exemplar")
    assert completion.completion_ref.startswith("h1_guided_completion:")
    assert completion.guided_envelope_id == "c" * 32
    with pytest.raises(H1NativeScanLeadDenied, match="replay"):
        bind_guided_completion(
            lead=lead, capture_role="secure_exemplar",
            guided_capture=guided_capture,
            guided_candidate_id=candidate.candidate_id,
        )
    vulnerable = bind_guided_completion(
        lead=lead, capture_role="vulnerable_exemplar",
        guided_capture=guided_capture,
        guided_candidate_id=candidate.candidate_id,
    )
    assert vulnerable == load_guided_completion(
        lead=lead, capture_role="vulnerable_exemplar",
    )
    envelopes["a" * 32].is_expired = lambda: True
    envelopes["c" * 32].is_expired = lambda: True
    with pytest.raises(H1NativeScanLeadDenied):
        load_guided_completion(lead=lead, capture_role="vulnerable_exemplar")
    assert vulnerable == load_guided_completion_historical(
        lead=lead, capture_role="vulnerable_exemplar",
    )


def _initial_context(monkeypatch, tmp_path):
    from core.behavior.native_scan_lead_store import (
        h1_initial_guided_receipt_input, h1_zero_lineage_digest,
    )
    from core.behavior.normalize import stable_hash

    kwargs, expected, original, envelopes = _context(monkeypatch, tmp_path)
    zero = {
        "status": "analyzed", "capture_ref": "native_ordered_capture:" + "9" * 64,
        "candidate_count": 0, "candidates": [], "executable": False,
        "finding_authority": False, "promotion_authority": False,
    }
    original.outcome["native_artifact_lineage"] = {**zero, "mode": "capture", "schema_version": 1}
    guided_store = NativeOrderedCaptureStore()
    prepared = _prepared()
    guided_store.remember(prepared, **{
        **SIGNED_BINDINGS, "envelope_id": "c" * 32, "envelope_signature": "e" * 64,
    })
    capture = guided_store.load(prepared.summary["capture_ref"])
    candidate = capture.select_candidate(capture.candidate_ids[0])
    common = {
        **{key: item for key, item in kwargs.items() if key not in {"witness_receipt_id", "capture"}},
        "envelope_id": "c" * 32, "envelope_signature": "e" * 64,
        "original_envelope_id": "a" * 32, "original_envelope_signature": "b" * 64,
        "original_witness_receipt_id": original.receipt_id,
        "original_capture_ref": zero["capture_ref"],
        "original_lineage_digest": h1_zero_lineage_digest(zero),
        "cleanup_obligation_ref": "h1_owned_cleanup_obligation:" + "1" * 64,
    }
    fingerprint_input = h1_initial_guided_receipt_input(**{
        **{key: item for key, item in common.items() if key != "scan_target_url"},
        "scan_target_ref": stable_hash("h1_scan_target", TARGET),
        "capture_ref": capture.capture_ref, "candidate_id": candidate.candidate_id,
        "shape_ref": h1_operation_shape_ref(candidate),
    })
    guided = SimpleNamespace(
        receipt_id="behavioral-" + request_fingerprint(fingerprint_input), state=COMPLETED,
        context=redacted_receipt_context(
            target_origin=ORIGIN, envelope_id="c" * 32,
            source_persona_id="owner", peer_persona_id="member",
        ),
        outcome={
            "kind": "h1_scan_guided_initial_witness", "finding": None,
            "finding_confirmed": False, "finding_authority": False, "promotion_authority": False,
            **{key: item for key, item in fingerprint_input.items() if key != "mode"},
        },
    )
    receipts = {receipt.receipt_id.removeprefix("behavioral-"): receipt for receipt in (original, guided)}
    monkeypatch.setattr(
        "core.behavior.native_scan_lead_store.BehavioralReceiptStore.load",
        lambda self, fingerprint: receipts.get(fingerprint),
    )
    return {**common, "witness_receipt_id": guided.receipt_id, "capture": capture}, expected, original, guided, envelopes


def test_initial_manifest_preserves_zero_scan_receipt_and_private_v2_lineage(monkeypatch, tmp_path):
    from core.behavior.native_scan_lead_store import persist_h1_initial_scan_lead_manifest

    kwargs, expected, original, guided, envelopes = _initial_context(monkeypatch, tmp_path)
    original_before = json.dumps(original.outcome, sort_keys=True)
    manifest = persist_h1_initial_scan_lead_manifest(**kwargs)
    assert manifest.schema_version == 2
    assert manifest.original_witness_receipt_id == original.receipt_id
    assert manifest.leads[0].witness_receipt_id == guided.receipt_id
    assert manifest.leads[0].envelope_id == "c" * 32
    assert manifest.cleanup_obligation_ref == kwargs["cleanup_obligation_ref"]
    assert json.dumps(original.outcome, sort_keys=True) == original_before
    assert manifest == load_h1_scan_lead_manifest(kwargs["scan_id"])
    envelopes["a" * 32].is_expired = lambda: True
    assert load_h1_scan_lead(**expected) == manifest.leads[0]
    path = next((tmp_path / "data" / "h1_native_scan_leads").glob("*.json"))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert TOKEN not in path.read_text() and TARGET not in path.read_text()
    with pytest.raises(H1NativeScanLeadDenied, match="replay"):
        persist_h1_initial_scan_lead_manifest(**kwargs)
    envelopes["c" * 32].is_expired = lambda: True
    assert load_h1_scan_lead_manifest(kwargs["scan_id"]) == manifest
    with pytest.raises(H1NativeScanLeadDenied, match="envelope_unavailable"):
        load_h1_scan_lead(**expected)


@pytest.mark.parametrize("mutation", [
    "original_receipt", "guided_receipt", "original_envelope", "guided_envelope", "lineage", "outcome",
])
def test_initial_manifest_revalidates_both_receipts_and_envelopes(monkeypatch, tmp_path, mutation):
    from core.behavior.native_scan_lead_store import persist_h1_initial_scan_lead_manifest

    kwargs, _, original, guided, envelopes = _initial_context(monkeypatch, tmp_path)
    persist_h1_initial_scan_lead_manifest(**kwargs)
    if mutation == "original_receipt":
        original.state = "aborted"
    elif mutation == "guided_receipt":
        guided.state = "aborted"
    elif mutation == "original_envelope":
        envelopes["a" * 32].signature_is_valid = lambda: False
    elif mutation == "guided_envelope":
        envelopes["c" * 32].signature_is_valid = lambda: False
    elif mutation == "lineage":
        original.outcome["native_artifact_lineage"]["candidate_count"] = 1
    else:
        guided.outcome["cleanup_obligation_ref"] = "h1_owned_cleanup_obligation:" + "f" * 64
    with pytest.raises(H1NativeScanLeadDenied):
        load_h1_scan_lead_manifest(kwargs["scan_id"])


def test_initial_manifest_refuses_unknown_fields_and_failed_publication(monkeypatch, tmp_path):
    from core.behavior import native_scan_lead_store as store

    kwargs, _, _, _, _ = _initial_context(monkeypatch, tmp_path)
    replace = store.os.replace
    def fail(source, destination):
        raise OSError("publication interrupted")
    monkeypatch.setattr(store.os, "replace", fail)
    with pytest.raises(H1NativeScanLeadDenied, match="storage_unsafe"):
        store.persist_h1_initial_scan_lead_manifest(**kwargs)
    assert store.load_h1_scan_lead_manifest_optional(kwargs["scan_id"]) is None
    monkeypatch.setattr(store.os, "replace", replace)
    store.persist_h1_initial_scan_lead_manifest(**kwargs)
    path = next((tmp_path / "data" / "h1_native_scan_leads").glob("*.json"))
    payload = json.loads(path.read_text())
    payload["unexpected_authority"] = True
    payload["lead_manifest_digest"] = store._digest({key: value for key, value in payload.items() if key != "lead_manifest_digest"})
    path.write_text(json.dumps(payload))
    with pytest.raises(H1NativeScanLeadDenied, match="manifest_invalid"):
        load_h1_scan_lead_manifest(kwargs["scan_id"])


@pytest.mark.parametrize("change", [
    {"original_witness_receipt_id": "behavioral-" + "f" * 64},
    {"scan_peer_target_url": ORIGIN + "/other-page"},
    {"original_envelope_id": "c" * 32},
    {"cleanup_obligation_ref": "invalid"},
])
def test_initial_manifest_refuses_cross_scan_or_unbound_cleanup(monkeypatch, tmp_path, change):
    from core.behavior.native_scan_lead_store import persist_h1_initial_scan_lead_manifest

    kwargs, _, _, _, _ = _initial_context(monkeypatch, tmp_path)
    with pytest.raises(H1NativeScanLeadDenied):
        persist_h1_initial_scan_lead_manifest(**{**kwargs, **change})
    assert load_h1_scan_lead_manifest_optional(kwargs["scan_id"]) is None


def test_zero_lineage_digest_ignores_only_non_public_fields():
    from core.behavior.native_scan_lead_store import h1_zero_lineage_digest

    summary = {
        "status": "analyzed", "capture_ref": "native_ordered_capture:" + "9" * 64,
        "candidate_count": 0, "candidates": [], "executable": False,
        "finding_authority": False, "promotion_authority": False,
    }
    digest = h1_zero_lineage_digest(summary)
    assert digest == h1_zero_lineage_digest({**summary, "schema_version": 1, "mode": "native"})
    for change in ({"candidate_count": False}, {"candidate_count": 1}, {"executable": True},
                   {"finding_authority": None}, {"candidates": [{}]}):
        with pytest.raises(H1NativeScanLeadDenied):
            h1_zero_lineage_digest({**summary, **change})


def test_initial_guided_receipt_roundtrip_preserves_only_content_free_bindings(monkeypatch, tmp_path):
    from core.behavior.receipts import BehavioralReceiptStore, ReceiptStoreError

    actual_load = BehavioralReceiptStore.load
    _, _, _, guided, _ = _initial_context(monkeypatch, tmp_path)
    monkeypatch.setattr(BehavioralReceiptStore, "load", actual_load)
    receipts = BehavioralReceiptStore(root=tmp_path / "real-receipts")
    fingerprint = guided.receipt_id.removeprefix("behavioral-")
    reservation = receipts.reserve(fingerprint, context=guided.context)
    completed = receipts.complete(
        fingerprint, reservation_token=reservation.reservation_token, outcome=guided.outcome,
    )
    assert completed.outcome == guided.outcome
    assert receipts.load(fingerprint).outcome == guided.outcome
    from core.behavior.receipts import _redacted_stored_outcome
    for change in ({"response_body": TOKEN}, {"finding_authority": True},
                   {"original_envelope_id": "bad"}, {"cleanup_obligation_ref": "bad"}):
        with pytest.raises(ReceiptStoreError):
            _redacted_stored_outcome({**guided.outcome, **change})
