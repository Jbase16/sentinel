"""Private scan-to-reviewed-profile lineage remains exact and replay safe."""

from __future__ import annotations

import json
import os
import stat
import uuid
from dataclasses import replace
from types import SimpleNamespace

import pytest

from core.behavior import h1_scan_profile_binding as binding
from core.behavior.native_scan_lead_store import H1GuidedCompletion, H1NativeScanLead


PROFILE = "derived_experiment_profile:" + "1" * 64
VULNERABLE_PROOF = "h1_exemplar_cleanup_proof:" + "b" * 64


@pytest.fixture
def context(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path / "data"))
    lead = H1NativeScanLead(
        scan_id=str(uuid.uuid4()),
        capture_ref="native_ordered_capture:" + "2" * 64,
        candidate_id="artifact_lineage_candidate:" + "3" * 64,
        shape_ref="h1_operation_shape:" + "4" * 64,
        lead_manifest_digest="5" * 64,
        witness_receipt_id="behavioral-" + "6" * 64,
        program_handle="owned_program",
        review_digest="7" * 64,
        envelope_id="8" * 32,
        envelope_signature="9" * 64,
        target_origin="https://owned.example.test",
        source_persona_id="owner-persona",
        peer_persona_id="member-persona",
        source_session_id="owner-session",
        peer_session_id="member-session",
    )
    secure = H1GuidedCompletion(
        completion_ref="h1_guided_completion:" + "a" * 64,
        parent_manifest_digest=lead.lead_manifest_digest,
        capture_role="secure_exemplar",
        guided_capture_ref="native_ordered_capture:" + "b" * 64,
        guided_candidate_id="artifact_lineage_candidate:" + "c" * 64,
        shape_ref=lead.shape_ref,
        guided_envelope_id="d" * 32,
        guided_envelope_signature="e" * 64,
    )
    vulnerable = H1GuidedCompletion(
        completion_ref="h1_guided_completion:" + "6" * 64,
        parent_manifest_digest=lead.lead_manifest_digest,
        capture_role="vulnerable_exemplar",
        guided_capture_ref="native_ordered_capture:" + "7" * 64,
        guided_candidate_id="artifact_lineage_candidate:" + "8" * 64,
        shape_ref=lead.shape_ref,
        guided_envelope_id="9" * 32,
        guided_envelope_signature="a" * 64,
    )
    fresh = H1GuidedCompletion(
        completion_ref="h1_guided_completion:" + "f" * 64,
        parent_manifest_digest=lead.lead_manifest_digest,
        capture_role="fresh_for_experiment",
        guided_capture_ref="native_ordered_capture:" + "0" * 64,
        guided_candidate_id="artifact_lineage_candidate:" + "1" * 64,
        shape_ref=lead.shape_ref,
        guided_envelope_id="2" * 32,
        guided_envelope_signature="3" * 64,
    )
    reviewed = SimpleNamespace(
        envelope_id="4" * 32,
        attestation_signature="5" * 64,
        authorized_origins=[lead.target_origin],
        target_handle=lead.program_handle,
        signature_is_valid=lambda: True,
        is_expired=lambda: False,
    )
    reviewed.is_approved = lambda: (
        reviewed.signature_is_valid() and not reviewed.is_expired()
    )
    completions = {
        "secure_exemplar": secure,
        "vulnerable_exemplar": vulnerable,
        "fresh_for_experiment": fresh,
    }
    envelopes = {reviewed.envelope_id: reviewed}
    lead_calls = []

    def load_lead(**passed):
        lead_calls.append(passed)
        return lead

    monkeypatch.setattr(binding, "load_h1_scan_lead", load_lead)
    monkeypatch.setattr(
        binding, "load_guided_completion",
        lambda *, lead, capture_role: completions[capture_role],
    )
    monkeypatch.setattr(binding, "get_envelope", envelopes.get)
    monkeypatch.setattr(
        binding.H1_OWNED_CLEANUP_OBLIGATIONS,
        "verified_exemplar_proof",
        lambda *, capture_ref, candidate_id: (
            VULNERABLE_PROOF
            if (capture_ref, candidate_id) == (
                vulnerable.guided_capture_ref, vulnerable.guided_candidate_id,
            ) else None
        ),
        raising=False,
    )
    return SimpleNamespace(
        lead=lead, secure=secure, vulnerable=vulnerable, fresh=fresh, reviewed=reviewed,
        completions=completions, envelopes=envelopes,
        lead_calls=lead_calls,
    )


def _bind(context, *, profile_ref=PROFILE, reviewed_signature=None):
    return binding.bind_h1_scan_profile(
        lead=context.lead,
        secure_completion=context.secure,
        fresh_completion=context.fresh,
        profile_ref=profile_ref,
        reviewed_envelope_id=context.reviewed.envelope_id,
        reviewed_envelope_signature=(
            reviewed_signature if reviewed_signature is not None
            else context.reviewed.attestation_signature
        ),
    )


def _load(context, *, profile_ref=PROFILE, reviewed_signature=None):
    return binding.load_h1_scan_profile(
        lead=context.lead, profile_ref=profile_ref,
        reviewed_envelope_id=context.reviewed.envelope_id,
        reviewed_envelope_signature=(
            reviewed_signature if reviewed_signature is not None
            else context.reviewed.attestation_signature
        ),
    )


def _bind_vulnerable(context, *, profile_ref=PROFILE):
    return binding.bind_h1_scan_profile(
        lead=context.lead,
        exemplar_kind="vulnerable_exemplar",
        exemplar_completion=context.vulnerable,
        fresh_completion=context.fresh,
        profile_ref=profile_ref,
        reviewed_envelope_id=context.reviewed.envelope_id,
        reviewed_envelope_signature=context.reviewed.attestation_signature,
        exemplar_cleanup_proof_ref=VULNERABLE_PROOF,
    )


def test_historical_profile_read_survives_expiry_but_rejects_tamper(
    monkeypatch, context,
):
    created = _bind(context)
    monkeypatch.setattr(
        binding, "load_h1_scan_lead_manifest",
        lambda scan_id: SimpleNamespace(leads=(context.lead,)),
    )
    kwargs = {
        "lead": context.lead,
        "profile_ref": created.profile_ref,
        "reviewed_envelope_id": created.reviewed_envelope_id,
        "reviewed_envelope_signature": created.reviewed_envelope_signature,
    }
    context.reviewed.is_expired = lambda: True
    assert binding.load_h1_scan_profile_historical(**kwargs) == created
    with pytest.raises(binding.H1ScanProfileBindingDenied):
        _load(context)
    path = binding._path(context.lead.scan_id, created.profile_ref)
    original = path.read_text()
    value = json.loads(original)
    value["fresh_candidate_id"] = "artifact_lineage_candidate:" + "0" * 64
    path.write_text(json.dumps(value))
    os.chmod(path, 0o600)
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="binding_changed"):
        binding.load_h1_scan_profile_historical(**kwargs)
    path.write_text(original)
    os.chmod(path, 0o600)
    context.reviewed.signature_is_valid = lambda: False
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="review_binding_changed"):
        binding.load_h1_scan_profile_historical(**kwargs)


def test_interrupted_profile_publish_leaves_no_partial_record(monkeypatch, context):
    path = binding._path(context.lead.scan_id, PROFILE)
    replace = binding.os.replace

    def interrupted(_source, _target):
        raise OSError("interrupted before atomic publish")

    monkeypatch.setattr(binding.os, "replace", interrupted)
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="storage_unsafe"):
        _bind(context)
    assert not path.exists()
    assert not list(path.parent.glob(".profile-*.tmp"))
    monkeypatch.setattr(binding.os, "replace", replace)
    assert _bind(context).profile_ref == PROFILE


def test_binding_round_trip_is_private_content_free_and_exact_replay_is_idempotent(context):
    first = _bind(context)
    path = binding._path(context.lead.scan_id, PROFILE)
    assert path.is_file()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert first == _load(context)
    assert first == _bind(context)
    assert first.parent_manifest_digest == context.lead.lead_manifest_digest
    assert first.secure_completion_ref == context.secure.completion_ref
    assert first.schema_version == 1
    assert first.exemplar_kind == "secure_exemplar"
    assert first.exemplar_completion_ref is None
    assert first.fresh_completion_ref == context.fresh.completion_ref
    assert first.fresh_capture_ref == context.fresh.guided_capture_ref
    assert first.fresh_candidate_id == context.fresh.guided_candidate_id
    assert len(context.lead_calls) == 3
    assert set(context.lead_calls[0]) == {
        "scan_id", "capture_ref", "candidate_id", "expected_program_handle",
        "expected_review_digest", "expected_target_origin",
        "expected_source_persona_id", "expected_peer_persona_id",
        "expected_source_session_id", "expected_peer_session_id",
    }
    stored = path.read_text()
    assert "exemplar_kind" not in json.loads(stored)
    assert "secret-token" not in stored
    assert "request_body" not in stored
    assert "response_body" not in stored


def test_vulnerable_binding_is_versioned_exact_and_historically_rechecked(
    monkeypatch, context,
):
    created = _bind_vulnerable(context)
    assert created.schema_version == 2
    assert created.exemplar_kind == "vulnerable_exemplar"
    assert created.secure_completion_ref == ""
    assert created.exemplar_completion_ref == context.vulnerable.completion_ref
    assert created.exemplar_cleanup_proof_ref == VULNERABLE_PROOF
    assert _load(context) == created
    assert _bind_vulnerable(context) == created
    stored = json.loads(binding._path(context.lead.scan_id, PROFILE).read_text())
    assert stored["schema_version"] == 2
    assert stored["exemplar_kind"] == "vulnerable_exemplar"
    assert "secure_completion_ref" not in stored
    assert stored["exemplar_capture_ref"] == context.vulnerable.guided_capture_ref
    assert stored["exemplar_cleanup_proof_ref"] == VULNERABLE_PROOF
    assert stored["fresh_capture_ref"] == context.fresh.guided_capture_ref
    monkeypatch.setattr(
        binding, "load_h1_scan_lead_manifest",
        lambda scan_id: SimpleNamespace(leads=(context.lead,)),
    )
    monkeypatch.setattr(
        binding, "load_guided_completion_historical",
        lambda *, lead, capture_role: context.completions[capture_role],
    )
    kwargs = {
        "lead": context.lead, "profile_ref": PROFILE,
        "reviewed_envelope_id": context.reviewed.envelope_id,
        "reviewed_envelope_signature": context.reviewed.attestation_signature,
    }
    context.reviewed.is_expired = lambda: True
    assert binding.load_h1_scan_profile_historical(**kwargs) == created
    context.completions["vulnerable_exemplar"] = replace(
        context.vulnerable,
        completion_ref="h1_guided_completion:" + "0" * 64,
    )
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="guided_completion_changed"):
        binding.load_h1_scan_profile_historical(**kwargs)


def test_vulnerable_binding_refuses_missing_cleanup_proof_or_swapped_completion(
    monkeypatch, context,
):
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="exemplar_cleanup_invalid"):
        binding.bind_h1_scan_profile(
            lead=context.lead, exemplar_kind="vulnerable_exemplar",
            exemplar_completion=context.vulnerable,
            fresh_completion=context.fresh, profile_ref=PROFILE,
            reviewed_envelope_id=context.reviewed.envelope_id,
            reviewed_envelope_signature=context.reviewed.attestation_signature,
        )
    monkeypatch.setattr(
        binding.H1_OWNED_CLEANUP_OBLIGATIONS,
        "verified_exemplar_proof",
        lambda **_kwargs: None,
    )
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="exemplar_cleanup_invalid"):
        _bind_vulnerable(context)
    monkeypatch.setattr(
        binding.H1_OWNED_CLEANUP_OBLIGATIONS,
        "verified_exemplar_proof",
        lambda **_kwargs: VULNERABLE_PROOF,
    )
    context.completions["vulnerable_exemplar"] = replace(
        context.vulnerable,
        guided_capture_ref="native_ordered_capture:" + "0" * 64,
    )
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="guided_completion_changed"):
        _bind_vulnerable(context)


def test_vulnerable_binding_rejects_rewritten_record_even_with_matching_digest(context):
    created = _bind_vulnerable(context)
    path = binding._path(context.lead.scan_id, created.profile_ref)
    original = path.read_text()
    value = json.loads(original)
    value["exemplar_candidate_id"] = "artifact_lineage_candidate:" + "0" * 64
    value["binding_digest"] = binding._digest({
        key: item for key, item in value.items() if key != "binding_digest"
    })
    path.write_text(json.dumps(value))
    os.chmod(path, 0o600)
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="binding_changed"):
        _load(context)


def test_wrong_profile_or_changed_lead_cannot_load_binding(context, monkeypatch):
    _bind(context)
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="h1_scan_profile_unavailable"):
        _load(context, profile_ref="derived_experiment_profile:" + "0" * 64)
    monkeypatch.setattr(
        binding, "load_h1_scan_lead",
        lambda **_passed: replace(context.lead, lead_manifest_digest="0" * 64),
    )
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="h1_scan_profile_lead_changed"):
        _load(context)


def test_swapped_fresh_completion_denies_load_and_conflicting_rebind(context):
    _bind(context)
    context.completions["fresh_for_experiment"] = replace(
        context.fresh,
        completion_ref="h1_guided_completion:" + "0" * 64,
        guided_capture_ref="native_ordered_capture:" + "6" * 64,
        guided_candidate_id="artifact_lineage_candidate:" + "7" * 64,
    )
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="h1_scan_profile_binding_changed"):
        _load(context)
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="h1_scan_profile_guided_completion_changed"):
        _bind(context)


def test_reviewed_envelope_change_denies_load_and_rebind(context):
    _bind(context)
    original_signature = context.reviewed.attestation_signature
    context.reviewed.attestation_signature = "0" * 64
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="h1_scan_profile_review_binding_changed"):
        _load(context, reviewed_signature=original_signature)
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="h1_scan_profile_review_binding_changed"):
        _bind(context, reviewed_signature=original_signature)


def test_invalid_or_expired_reviewed_signature_denies_binding(context):
    context.reviewed.signature_is_valid = lambda: False
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="h1_scan_profile_review_binding_changed"):
        _bind(context)


def test_secure_binding_requires_supplied_exemplar_completion(context):
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="exemplar_kind_invalid"):
        binding.bind_h1_scan_profile(
            lead=context.lead, fresh_completion=context.fresh,
            profile_ref=PROFILE,
            reviewed_envelope_id=context.reviewed.envelope_id,
            reviewed_envelope_signature=context.reviewed.attestation_signature,
        )
    context.reviewed.signature_is_valid = lambda: True
    context.reviewed.is_expired = lambda: True
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="h1_scan_profile_review_binding_changed"):
        _bind(context)


def test_tampered_record_denies_load_even_with_recomputed_digest(context):
    _bind(context)
    path = binding._path(context.lead.scan_id, PROFILE)
    value = json.loads(path.read_text())
    value["fresh_candidate_id"] = "artifact_lineage_candidate:" + "0" * 64
    value["binding_digest"] = binding._digest({
        key: item for key, item in value.items() if key != "binding_digest"
    })
    path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")))
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="h1_scan_profile_binding_changed"):
        _load(context)


def test_private_file_mode_is_restored_and_linked_record_is_refused(context):
    _bind(context)
    path = binding._path(context.lead.scan_id, PROFILE)
    os.chmod(path, 0o644)
    assert _load(context).profile_ref == PROFILE
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    alias = path.with_name("linked.json")
    os.link(path, alias)
    with pytest.raises(binding.H1ScanProfileBindingDenied, match="h1_scan_profile_unavailable"):
        _load(context)
