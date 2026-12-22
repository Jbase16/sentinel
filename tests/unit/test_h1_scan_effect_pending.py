"""A spent scan-bound effect can be reconciled without repeating target traffic."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import replace
from types import SimpleNamespace

import pytest

from core.behavior import h1_scan_effect_pending as pending
from core.behavior import h1_scan_profile_binding as binding
from core.behavior.h1_scan_effect_outcome_store import load_h1_scan_effect_outcome
from core.behavior.receipts import BehavioralReceiptStore
from tests.unit.test_h1_scan_effect_outcome_store import _setup


def _context(monkeypatch, tmp_path, *, verdict="secure_revocation_honored"):
    lead, profile, effect, envelopes = _setup(
        monkeypatch, tmp_path, verdict=verdict,
    )
    receipt_load = BehavioralReceiptStore.load
    effect.receipt_visible = False

    def load_receipt(self, fingerprint):
        if (
            "behavioral-" + fingerprint == effect.receipt_id
            and not effect.receipt_visible
        ):
            return None
        return receipt_load(self, fingerprint)

    monkeypatch.setattr(BehavioralReceiptStore, "load", load_receipt)
    reviewed = SimpleNamespace(
        attestation_signature=profile.reviewed_envelope_signature,
        authorized_origins=[lead.target_origin],
        target_handle=lead.program_handle,
        signature_is_valid=lambda: True,
        is_expired=lambda: False,
    )
    monkeypatch.setattr(pending, "get_envelope", lambda envelope_id: (
        reviewed if envelope_id == profile.reviewed_envelope_id else None
    ))
    monkeypatch.setattr(pending, "load_h1_scan_profile", lambda **kwargs: (
        profile if kwargs == {
            "lead": lead,
            "profile_ref": profile.profile_ref,
            "reviewed_envelope_id": profile.reviewed_envelope_id,
            "reviewed_envelope_signature": profile.reviewed_envelope_signature,
        } else None
    ))
    monkeypatch.setattr(
        pending, "load_h1_scan_profile_historical", lambda **kwargs: profile,
    )
    return lead, profile, effect, envelopes, reviewed


def _reserve(lead, profile, effect):
    intent = pending.reserve_h1_scan_effect_pending(
        lead=lead, profile_binding=profile, effect_receipt_id=effect.receipt_id,
    )
    effect.receipt_visible = True
    return intent


@pytest.mark.parametrize("verdict", [
    "secure_revocation_honored", "vulnerable_stale_artifact_effect",
])
def test_reconciles_completed_receipt_after_authority_expiry(
    monkeypatch, tmp_path, verdict,
):
    lead, profile, effect, envelopes, reviewed = _context(
        monkeypatch, tmp_path, verdict=verdict,
    )
    intent = _reserve(lead, profile, effect)
    assert intent.effect_receipt_id == effect.receipt_id
    assert load_h1_scan_effect_outcome(lead=lead) is None
    envelopes[lead.envelope_id].is_expired = lambda: True
    reviewed.is_expired = lambda: True
    bound = pending.reconcile_pending(effect.receipt_id)
    assert bound.verdict == verdict
    assert bound.effect_receipt_id == effect.receipt_id
    assert load_h1_scan_effect_outcome(lead=lead) == bound
    assert pending.reconcile_pending(effect.receipt_id) == bound
    path = next((tmp_path / "data" / "h1_native_scan_effect_pending").glob("*.json"))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    content = path.read_text()
    assert "exemplar_kind" not in json.loads(content)["profile_binding"]
    assert "response_body" not in content
    assert "invite_" not in content
    assert "source_ref:" not in content


def test_vulnerable_exemplar_intent_preserves_versioned_binding_without_replay(
    monkeypatch, tmp_path,
):
    lead, secure_profile, effect, _, _ = _context(
        monkeypatch, tmp_path, verdict="vulnerable_stale_artifact_effect",
    )
    profile = replace(
        secure_profile,
        secure_completion_ref="",
        schema_version=2,
        exemplar_kind="vulnerable_exemplar",
        exemplar_completion_ref="h1_guided_completion:" + "c" * 64,
        exemplar_cleanup_proof_ref="h1_exemplar_cleanup_proof:" + "b" * 64,
    )
    monkeypatch.setattr(pending, "load_h1_scan_profile", lambda **_kwargs: profile)
    monkeypatch.setattr(
        pending, "load_h1_scan_profile_historical", lambda **_kwargs: profile,
    )
    intent = _reserve(lead, profile, effect)
    path = next((tmp_path / "data" / "h1_native_scan_effect_pending").glob("*.json"))
    saved = json.loads(path.read_text())
    assert saved["profile_binding"]["schema_version"] == 2
    assert saved["profile_binding"]["exemplar_kind"] == "vulnerable_exemplar"
    assert saved["profile_binding"]["exemplar_cleanup_proof_ref"] == (
        profile.exemplar_cleanup_proof_ref
    )
    assert pending.reconcile_pending(effect.receipt_id).verdict == (
        "vulnerable_stale_artifact_effect"
    )
    saved["profile_binding"]["exemplar_cleanup_proof_ref"] = (
        "h1_exemplar_cleanup_proof:" + "0" * 64
    )
    path.write_text(json.dumps(saved))
    os.chmod(path, 0o600)
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="changed"):
        pending.reconcile_pending(intent.effect_receipt_id)


def test_incomplete_receipt_cannot_be_reconciled(monkeypatch, tmp_path):
    lead, profile, effect, _, _ = _context(monkeypatch, tmp_path)
    _reserve(lead, profile, effect)
    effect.state = "reserved"
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="receipt_incomplete"):
        pending.reconcile_pending(effect.receipt_id)
    assert load_h1_scan_effect_outcome(lead=lead) is None
    effect.state = "completed"
    effect.outcome["cleanup_verified"] = False
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="receipt_invalid"):
        pending.reconcile_pending(effect.receipt_id)
    assert load_h1_scan_effect_outcome(lead=lead) is None


def test_intent_is_one_shot_and_conflicting_receipt_is_refused(monkeypatch, tmp_path):
    lead, profile, effect, _, _ = _context(monkeypatch, tmp_path)
    kwargs = {
        "lead": lead, "profile_binding": profile,
        "effect_receipt_id": effect.receipt_id,
    }
    _reserve(lead, profile, effect)
    effect.receipt_visible = False
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="replayed"):
        pending.reserve_h1_scan_effect_pending(**kwargs)
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="replayed"):
        pending.reserve_h1_scan_effect_pending(
            **{**kwargs, "effect_receipt_id": "behavioral-" + "0" * 64},
        )
    effect.receipt_visible = True
    assert pending.reconcile_pending(effect.receipt_id).verdict == "secure_revocation_honored"
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="already_completed"):
        pending.reserve_h1_scan_effect_pending(**kwargs)


def test_intent_tamper_or_changed_signed_review_fails_closed(monkeypatch, tmp_path):
    lead, profile, effect, _, reviewed = _context(monkeypatch, tmp_path)
    _reserve(lead, profile, effect)
    path = next((tmp_path / "data" / "h1_native_scan_effect_pending").glob("*.json"))
    original = path.read_text()
    value = json.loads(original)
    value["profile_binding"]["fresh_candidate_id"] = (
        "artifact_lineage_candidate:" + "0" * 64
    )
    path.write_text(json.dumps(value))
    os.chmod(path, 0o600)
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="changed"):
        pending.reconcile_pending(effect.receipt_id)
    path.write_text(original)
    os.chmod(path, 0o600)
    reviewed.signature_is_valid = lambda: False
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="review_changed"):
        pending.reconcile_pending(effect.receipt_id)
    assert load_h1_scan_effect_outcome(lead=lead) is None


def test_missing_intent_and_wrong_receipt_are_refused(monkeypatch, tmp_path):
    lead, profile, effect, _, _ = _context(monkeypatch, tmp_path)
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="receipt_invalid"):
        pending.reconcile_pending("behavioral-invalid")
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="unavailable"):
        pending.reconcile_pending(effect.receipt_id)
    _reserve(lead, profile, effect)
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="unavailable"):
        pending.reconcile_pending("behavioral-" + "0" * 64)


def test_reservation_refuses_a_receipt_that_already_exists(monkeypatch, tmp_path):
    lead, profile, effect, _, _ = _context(monkeypatch, tmp_path)
    effect.receipt_visible = True
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="already_spent"):
        pending.reserve_h1_scan_effect_pending(
            lead=lead, profile_binding=profile,
            effect_receipt_id=effect.receipt_id,
        )
    assert not (tmp_path / "data" / "h1_native_scan_effect_pending").exists()


def test_interrupted_pending_publish_leaves_no_partial_intent(monkeypatch, tmp_path):
    lead, profile, effect, _, _ = _context(monkeypatch, tmp_path)
    replace = pending.os.replace

    def interrupted(_source, _target):
        raise OSError("interrupted before atomic publish")

    monkeypatch.setattr(pending.os, "replace", interrupted)
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="storage_unsafe"):
        _reserve(lead, profile, effect)
    root = tmp_path / "data" / "h1_native_scan_effect_pending"
    assert not list(root.glob("*.json"))
    assert not list(root.glob(".pending-*.tmp"))
    monkeypatch.setattr(pending.os, "replace", replace)
    assert _reserve(lead, profile, effect).effect_receipt_id == effect.receipt_id
    assert pending.reconcile_pending(effect.receipt_id).cleanup_verified


def test_reconcile_rejects_rewritten_historical_profile_file(monkeypatch, tmp_path):
    lead, profile, effect, _, reviewed = _context(monkeypatch, tmp_path)
    material = {
        "schema_version": 1,
        "scan_id": lead.scan_id,
        "parent_capture_ref": lead.capture_ref,
        "parent_candidate_id": lead.candidate_id,
        "parent_manifest_digest": lead.lead_manifest_digest,
        "program_handle": lead.program_handle,
        "h1_review_digest": lead.review_digest,
        "target_origin": lead.target_origin,
        "source_persona_id": lead.source_persona_id,
        "peer_persona_id": lead.peer_persona_id,
        "source_session_id": lead.source_session_id,
        "peer_session_id": lead.peer_session_id,
        "secure_completion_ref": profile.secure_completion_ref,
        "secure_capture_ref": "native_ordered_capture:" + "1" * 64,
        "secure_candidate_id": "artifact_lineage_candidate:" + "2" * 64,
        "fresh_completion_ref": profile.fresh_completion_ref,
        "fresh_capture_ref": profile.fresh_capture_ref,
        "fresh_candidate_id": profile.fresh_candidate_id,
        "profile_ref": profile.profile_ref,
        "reviewed_envelope_id": profile.reviewed_envelope_id,
        "reviewed_envelope_signature": profile.reviewed_envelope_signature,
    }
    value = {**material, "binding_digest": binding._digest(material)}
    profile = replace(profile, binding_digest=value["binding_digest"])
    path = binding._path(lead.scan_id, profile.profile_ref)
    path.parent.mkdir(mode=0o700, parents=True)
    path.write_text(json.dumps(value))
    os.chmod(path, 0o600)
    monkeypatch.setattr(binding, "get_envelope", lambda envelope_id: (
        reviewed if envelope_id == profile.reviewed_envelope_id else None
    ))
    monkeypatch.setattr(pending, "load_h1_scan_profile", lambda **kwargs: profile)
    monkeypatch.setattr(
        pending, "load_h1_scan_profile_historical",
        binding.load_h1_scan_profile_historical,
    )
    _reserve(lead, profile, effect)
    rewritten = dict(value)
    rewritten["secure_capture_ref"] = "native_ordered_capture:" + "3" * 64
    rewritten["binding_digest"] = binding._digest({
        key: item for key, item in rewritten.items() if key != "binding_digest"
    })
    path.write_text(json.dumps(rewritten))
    os.chmod(path, 0o600)
    with pytest.raises(pending.H1ScanEffectPendingDenied, match="profile_changed"):
        pending.reconcile_pending(effect.receipt_id)
    assert load_h1_scan_effect_outcome(lead=lead) is None
    path.write_text(json.dumps(value))
    os.chmod(path, 0o600)
    assert pending.reconcile_pending(effect.receipt_id).verdict == "secure_revocation_honored"
