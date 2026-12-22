"""A spent H1 effect receipt produces an inert scan outcome, including secure."""

from __future__ import annotations

import json
import os
import stat
from types import SimpleNamespace

import pytest

from core.behavior.h1_scan_effect_outcome_store import (
    H1ScanEffectOutcomeDenied,
    bind_h1_scan_effect_outcome,
    load_h1_scan_effect_outcome,
)
from core.behavior.h1_scan_profile_binding import H1ScanProfileBinding
from core.behavior.native_scan_lead_store import persist_h1_scan_lead_manifest
from core.behavior.normalize import stable_hash
from core.behavior.receipts import COMPLETED
from tests.unit.test_native_scan_lead_store import _context


def _setup(monkeypatch, tmp_path, *, verdict="secure_revocation_honored"):
    kwargs, expected, witness, envelopes = _context(monkeypatch, tmp_path)
    lead = persist_h1_scan_lead_manifest(**kwargs).leads[0]
    fresh_capture_ref = "native_ordered_capture:" + "6" * 64
    fresh_candidate_id = "artifact_lineage_candidate:" + "7" * 64
    profile = H1ScanProfileBinding(
        scan_id=lead.scan_id,
        parent_manifest_digest=lead.lead_manifest_digest,
        profile_ref="derived_experiment_profile:" + "8" * 64,
        secure_completion_ref="h1_guided_completion:" + "9" * 64,
        fresh_completion_ref="h1_guided_completion:" + "a" * 64,
        fresh_capture_ref=fresh_capture_ref,
        fresh_candidate_id=fresh_candidate_id,
        reviewed_envelope_id="b" * 32,
        reviewed_envelope_signature="c" * 64,
        binding_digest="d" * 64,
    )
    receipt_id = "behavioral-" + "e" * 64
    phase_ref = "derived_artifact_phase_evidence:" + "f" * 64
    effect = SimpleNamespace(
        receipt_id=receipt_id, state=COMPLETED,
        outcome={
            "kind": "derived_artifact_experiment", "status": "completed",
            "verdict": verdict, "cleanup_verified": True,
            "orphaned_owned_state_possible": False,
            "cleanup_attention_required": False,
            "finding_authority": False, "promotion_authority": False,
            "native_binding": {
                "capture_ref": fresh_capture_ref,
                "source_persona_ref": stable_hash("world", lead.source_persona_id),
                "peer_persona_ref": stable_hash("world", lead.peer_persona_id),
                "source_session_ref": stable_hash("native_session", lead.source_session_id),
                "peer_session_ref": stable_hash("native_session", lead.peer_session_id),
            },
            "phase_evidence": {"evidence_ref": phase_ref},
            "independent_evidence": {
                "receipt_id": receipt_id,
                "capture_ref": fresh_capture_ref,
                "candidate_id": fresh_candidate_id,
                "verdict": verdict, "cleanup_verified": True,
                "phase_evidence_ref": phase_ref,
            },
        },
        to_dict=lambda: {"receipt_id": receipt_id, "outcome": "redacted-effect"},
    )
    monkeypatch.setattr(
        "core.behavior.native_scan_lead_store.BehavioralReceiptStore.load",
        lambda self, fingerprint: (
            witness if "behavioral-" + fingerprint == witness.receipt_id
            else effect if "behavioral-" + fingerprint == effect.receipt_id
            else None
        ),
    )
    return lead, profile, effect, envelopes


def test_secure_effect_is_durable_content_free_and_offline(monkeypatch, tmp_path):
    lead, profile, effect, envelopes = _setup(monkeypatch, tmp_path)
    assert load_h1_scan_effect_outcome(lead=lead) is None
    bound = bind_h1_scan_effect_outcome(
        lead=lead, profile_binding=profile,
        effect_receipt_id=effect.receipt_id,
        verdict="secure_revocation_honored", cleanup_verified=True,
    )
    assert bound.verdict == "secure_revocation_honored"
    assert bound.effect_receipt_id == effect.receipt_id
    assert bound.cleanup_evidence_ref == effect.outcome["phase_evidence"]["evidence_ref"]
    assert bound.outcome_ref.startswith("h1_scan_effect_outcome:")
    assert bind_h1_scan_effect_outcome(
        lead=lead, profile_binding=profile,
        effect_receipt_id=effect.receipt_id,
        verdict="secure_revocation_honored", cleanup_verified=True,
    ) == bound
    envelopes[lead.envelope_id].is_expired = lambda: True
    assert load_h1_scan_effect_outcome(lead=lead) == bound
    path = next((tmp_path / "data" / "h1_native_scan_effect_outcomes").glob("*.json"))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    content = path.read_text()
    assert "response_body" not in content
    assert "invite_" not in content
    assert "source_ref:" not in content


@pytest.mark.parametrize("verdict", [
    "secure_revocation_honored", "vulnerable_stale_artifact_effect",
])
def test_effect_rejects_receipt_cleanup_and_native_mismatch(
    monkeypatch, tmp_path, verdict,
):
    lead, profile, effect, _ = _setup(monkeypatch, tmp_path, verdict=verdict)
    args = {
        "lead": lead, "profile_binding": profile,
        "effect_receipt_id": effect.receipt_id,
        "verdict": verdict, "cleanup_verified": True,
    }
    effect.outcome["cleanup_verified"] = False
    with pytest.raises(H1ScanEffectOutcomeDenied, match="receipt_binding_mismatch"):
        bind_h1_scan_effect_outcome(**args)
    effect.outcome["cleanup_verified"] = True
    effect.outcome["native_binding"]["source_session_ref"] = "native_session:" + "0" * 64
    with pytest.raises(H1ScanEffectOutcomeDenied, match="receipt_binding_mismatch"):
        bind_h1_scan_effect_outcome(**args)
    effect.outcome["native_binding"]["source_session_ref"] = stable_hash(
        "native_session", lead.source_session_id,
    )
    effect.outcome["independent_evidence"]["candidate_id"] = "artifact_lineage_candidate:" + "0" * 64
    with pytest.raises(H1ScanEffectOutcomeDenied, match="receipt_binding_mismatch"):
        bind_h1_scan_effect_outcome(**args)


def test_effect_rejects_conflicting_or_changed_receipt(monkeypatch, tmp_path):
    lead, profile, effect, _ = _setup(monkeypatch, tmp_path)
    args = {
        "lead": lead, "profile_binding": profile,
        "effect_receipt_id": effect.receipt_id,
        "verdict": "secure_revocation_honored", "cleanup_verified": True,
    }
    bound = bind_h1_scan_effect_outcome(**args)
    assert bound.cleanup_verified
    path = next((tmp_path / "data" / "h1_native_scan_effect_outcomes").glob("*.json"))
    original = path.read_text()
    value = json.loads(original)
    value["profile_binding_digest"] = "0" * 64
    path.write_text(json.dumps(value))
    os.chmod(path, 0o600)
    with pytest.raises(H1ScanEffectOutcomeDenied, match="record_binding_mismatch"):
        load_h1_scan_effect_outcome(lead=lead)
    with pytest.raises(H1ScanEffectOutcomeDenied, match="conflicting_receipt"):
        bind_h1_scan_effect_outcome(**args)
    path.write_text(original)
    os.chmod(path, 0o600)
    effect.state = "aborted"
    with pytest.raises(H1ScanEffectOutcomeDenied, match="receipt_incomplete"):
        load_h1_scan_effect_outcome(lead=lead)


def test_vulnerable_completed_receipt_can_be_recorded_without_promotion(
    monkeypatch, tmp_path,
):
    lead, profile, effect, _ = _setup(
        monkeypatch, tmp_path, verdict="vulnerable_stale_artifact_effect",
    )
    bound = bind_h1_scan_effect_outcome(
        lead=lead, profile_binding=profile,
        effect_receipt_id=effect.receipt_id,
        verdict="vulnerable_stale_artifact_effect", cleanup_verified=True,
    )
    assert bound.verdict == "vulnerable_stale_artifact_effect"
    assert load_h1_scan_effect_outcome(lead=lead) == bound


def test_absent_effect_differs_from_unsafe_private_root(monkeypatch, tmp_path):
    lead, _, _, _ = _setup(monkeypatch, tmp_path)
    assert load_h1_scan_effect_outcome(lead=lead) is None
    root = tmp_path / "data" / "h1_native_scan_effect_outcomes"
    root.symlink_to(tmp_path / "missing")
    with pytest.raises(H1ScanEffectOutcomeDenied, match="storage_unavailable"):
        load_h1_scan_effect_outcome(lead=lead)


def test_interrupted_effect_publication_can_retry_spent_receipt(monkeypatch, tmp_path):
    from core.behavior import h1_scan_effect_outcome_store as store

    lead, profile, effect, _ = _setup(monkeypatch, tmp_path)
    args = {
        "lead": lead, "profile_binding": profile,
        "effect_receipt_id": effect.receipt_id,
        "verdict": "secure_revocation_honored", "cleanup_verified": True,
    }
    replace = store.os.replace
    def interrupted(_source, _target):
        raise OSError("interrupted before publication")
    monkeypatch.setattr(store.os, "replace", interrupted)
    with pytest.raises(H1ScanEffectOutcomeDenied, match="storage_unsafe"):
        bind_h1_scan_effect_outcome(**args)
    assert load_h1_scan_effect_outcome(lead=lead) is None
    root = tmp_path / "data" / "h1_native_scan_effect_outcomes"
    assert not list(root.glob(".effect-*.tmp"))
    monkeypatch.setattr(store.os, "replace", replace)
    assert bind_h1_scan_effect_outcome(**args).effect_receipt_id == effect.receipt_id
