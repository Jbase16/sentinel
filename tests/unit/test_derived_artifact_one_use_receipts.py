"""Durable, redacted one-use artifact receipt contracts."""

from __future__ import annotations

import copy
import json

import pytest

from core.behavior.capability_contract import (
    CAPABILITY_CONSTRAINT_AXES,
    ObservedCapabilityConstraints,
    ObservedConstraintAxis,
)
from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    BehavioralReceiptStore,
    ReceiptStoreError,
    redacted_derived_artifact_experiment_outcome,
    redacted_outcome,
    redacted_receipt_context,
    redacted_terminal_evidence,
    request_fingerprint,
)


def _ref(name: str, letter: str) -> str:
    return f"{name}:{letter * 64}"


def _constraints(verdict: str, phase_ref: str) -> dict:
    issued = _ref("source_ref", "a")
    consumed = _ref("source_ref", "b")
    value = stable_hash("derived_one_use_max_uses", 1)
    axes = {name: ObservedConstraintAxis("unknown") for name in CAPABILITY_CONSTRAINT_AXES}
    axes["subject"] = ObservedConstraintAxis("issue_context", issued, _ref("member_handle", "c"))
    axes["audience"] = ObservedConstraintAxis("issue_context", issued, _ref("derived_member_email", "f"))
    axes["resource"] = ObservedConstraintAxis("issue_context", issued, _ref("one_use_owned_resource", "d"))
    axes["operation"] = ObservedConstraintAxis("use_context", consumed, _ref("derived_one_use_operation", "e"))
    axes["origin"] = ObservedConstraintAxis("use_context", consumed, _ref("derived_one_use_origin", "f"))
    axes["use_count"] = ObservedConstraintAxis("issue_context", issued, value)
    observed = ObservedCapabilityConstraints.build(axes)
    return observed.with_use_count_effect(
        verdict=verdict, phase_evidence_ref=phase_ref,
    ).to_dict()


def _outcome(verdict: str = "vulnerable_one_use_replay_effect") -> dict:
    statuses = [403, 404, 200, 200, 200, 200, 200, 404, 404, 404]
    if verdict == "secure_one_use_honored":
        statuses[2] = 403
    steps = [
        {
            "index": index,
            "request_ref": _ref("derived_experiment_request", str(index)),
            "actor_ref": _ref("world", "a" if index in (0, 3, 4, 5, 6, 8, 9) else "b"),
            "status": status,
            "response_body_hash": _ref("sha256", "c"),
        }
        for index, status in enumerate(statuses)
    ]
    phase = {
        "schema_version": 1,
        "captured_first_use_ref": _ref("derived_one_use_captured_first_use", "d"),
        "steps": steps,
    }
    phase["evidence_ref"] = stable_hash("derived_one_use_phase_evidence", phase)
    return {
        "kind": "derived_artifact_one_use_experiment",
        "status": "completed",
        "plan_ref": _ref("derived_artifact_one_use_plan", "a"),
        "artifact_ref": _ref("derived_artifact", "b"),
        "owned_resource_ref": _ref("one_use_owned_resource", "c"),
        "control_resource_ref": _ref("one_use_control_resource", "d"),
        "resource_binding_ref": _ref("one_use_resource_bindings", "e"),
        "observed_constraints": _constraints(verdict, phase["evidence_ref"]),
        "verdict": verdict,
        "first_use_valid": True,
        "wrong_actor_denied": True,
        "wrong_artifact_denied": True,
        "replay_effect_observed": verdict == "vulnerable_one_use_replay_effect",
        "replay_denied": verdict == "secure_one_use_honored",
        "owner_control_a_valid": True,
        "owner_control_b_valid": True,
        "cleanup_verified": True,
        "orphaned_owned_state_possible": False,
        "cleanup_attention_required": False,
        "phase_evidence": phase,
        "finding_authority": False,
        "promotion_authority": False,
    }


def _independent(outcome: dict, receipt_id: str) -> dict:
    phase = outcome["phase_evidence"]
    material = {
        "receipt_id": receipt_id,
        "plan_ref": outcome["plan_ref"],
        "capture_ref": _ref("native_ordered_capture", "f"),
        "candidate_id": _ref("artifact_lineage_candidate", "e"),
        "artifact_ref": outcome["artifact_ref"],
        "phase_evidence_ref": phase["evidence_ref"],
        "captured_first_use_ref": phase["captured_first_use_ref"],
        "assertions_ref": _ref("one_use_response_assertions", "d"),
        "verdict": outcome["verdict"],
        "cleanup_verified": True,
    }
    return {
        "schema_version": 1,
        "kind": "derived_artifact_one_use_independent_evidence",
        **material,
        "evidence_ref": stable_hash("derived_one_use_independent_evidence", material),
        "finding_authority": False,
        "promotion_authority": False,
    }


@pytest.mark.parametrize("verdict", [
    "vulnerable_one_use_replay_effect", "secure_one_use_honored", "inconclusive",
])
def test_one_use_outcome_is_durable_and_authority_free(tmp_path, verdict):
    outcome = _outcome(verdict)
    if verdict == "inconclusive":
        outcome["first_use_valid"] = False
        outcome["replay_effect_observed"] = False
    assert redacted_outcome(outcome) == outcome
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = request_fingerprint({"one_use": verdict})
    context = redacted_receipt_context(
        target_origin="https://owned.example.test", envelope_id="private-envelope",
        source_persona_id="private-alice", peer_persona_id="private-bob",
    )
    reservation = store.reserve(fingerprint, context=context)
    completed = store.complete(
        fingerprint, reservation_token=reservation.reservation_token,
        outcome=outcome,
    )
    loaded = store.load(fingerprint)
    assert loaded is not None and loaded.to_dict() == completed.to_dict()
    assert loaded.outcome == outcome
    public = json.dumps(loaded.to_dict())
    for secret in ("private-envelope", "private-alice", "private-bob", "raw-handle"):
        assert secret not in public


@pytest.mark.parametrize("change", [
    lambda item: item.update({"raw_handle": "raw-handle"}),
    lambda item: item.update({"finding_authority": True}),
    lambda item: item.update({"verdict": ["vulnerable_one_use_replay_effect"]}),
    lambda item: item.update({"wrong_actor_denied": False}),
    lambda item: item.update({"cleanup_verified": False}),
    lambda item: item.update({"owner_control_b_valid": False}),
    lambda item: item.update({"replay_denied": True}),
    lambda item: item["phase_evidence"]["steps"].reverse(),
    lambda item: item["phase_evidence"]["steps"][2].update({"actor_ref": _ref("world", "a")}),
    lambda item: item["phase_evidence"]["steps"][2].update({"status": 403}),
    lambda item: item["phase_evidence"]["steps"][2].update({"response_body_hash": ["raw-handle"]}),
    lambda item: item["phase_evidence"]["steps"][5].update({"status": 500}),
    lambda item: item["phase_evidence"].update({"captured_first_use_ref": "raw-handle"}),
    lambda item: item["observed_constraints"]["axes"]["use_count"].update({"state": "unknown"}),
])
def test_one_use_outcome_rejects_changed_claims_and_raw_material(change):
    outcome = copy.deepcopy(_outcome())
    change(outcome)
    with pytest.raises(ReceiptStoreError):
        redacted_outcome(outcome)


def test_one_use_audience_must_share_verified_issue_source():
    outcome = _outcome()
    constraints = outcome["observed_constraints"]
    constraints["axes"]["audience"]["source_ref"] = _ref("source_ref", "e")
    constraints["evidence_ref"] = stable_hash(
        "observed_capability_constraints", constraints["axes"],
    )
    with pytest.raises(ReceiptStoreError, match="constraint context"):
        redacted_outcome(outcome)


def test_one_use_independent_evidence_binds_to_durable_receipt(tmp_path):
    outcome = _outcome()
    fingerprint = request_fingerprint({"one_use_independent": True})
    outcome["independent_evidence"] = _independent(
        outcome, f"behavioral-{fingerprint}",
    )
    assert redacted_outcome(outcome) == outcome
    store = BehavioralReceiptStore(tmp_path)
    context = redacted_receipt_context(
        target_origin="https://owned.example.test", envelope_id="private-envelope",
        source_persona_id="private-alice", peer_persona_id="private-bob",
    )
    reservation = store.reserve(fingerprint, context=context)
    completed = store.complete(
        fingerprint, reservation_token=reservation.reservation_token,
        outcome=outcome,
    )
    assert completed.outcome == outcome
    changed = copy.deepcopy(outcome)
    changed["independent_evidence"]["captured_first_use_ref"] = _ref(
        "derived_one_use_captured_first_use", "f",
    )
    with pytest.raises(ReceiptStoreError, match="independent evidence binding"):
        redacted_outcome(changed)


def test_inconclusive_cleanup_claim_still_requires_both_owner_controls():
    outcome = _outcome("inconclusive")
    outcome["first_use_valid"] = False
    outcome["replay_effect_observed"] = False
    outcome["owner_control_b_valid"] = False
    with pytest.raises(ReceiptStoreError, match="outcome flags"):
        redacted_outcome(outcome)


def test_one_use_terminal_is_hash_bound_and_durable(tmp_path):
    terminal = {
        "schema_version": 1,
        "kind": "derived_artifact_one_use_cleanup_terminal",
        "plan_ref": _ref("derived_artifact_one_use_plan", "a"),
        "artifact_ref": _ref("derived_artifact", "b"),
        "cleanup_attempted": True,
        "cleanup_acknowledged": False,
        "cleanup_verified": False,
        "orphaned_owned_state_possible": True,
        "cleanup_attention_required": True,
        "finding_authority": False,
        "promotion_authority": False,
    }
    terminal["terminal_evidence_ref"] = stable_hash(
        "derived_one_use_cleanup_terminal", terminal,
    )
    assert redacted_terminal_evidence(terminal) == terminal
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = request_fingerprint({"one_use_abort": True})
    context = redacted_receipt_context(
        target_origin="https://owned.example.test", envelope_id="private-envelope",
        source_persona_id="private-alice", peer_persona_id="private-bob",
    )
    reservation = store.reserve(fingerprint, context=context)
    aborted = store.abort(
        fingerprint, reservation_token=reservation.reservation_token,
        reason="derived_artifact_one_use_runtime_error", terminal_evidence=terminal,
    )
    assert store.load(fingerprint).to_dict() == aborted.to_dict()
    changed = copy.deepcopy(terminal)
    changed["cleanup_attention_required"] = False
    with pytest.raises(ReceiptStoreError):
        redacted_terminal_evidence(changed)


def test_historical_revocation_outcome_shape_remains_readable():
    historical = {
        "kind": "derived_artifact_experiment",
        "status": "completed",
        "plan_ref": _ref("derived_artifact_experiment_plan", "a"),
        "artifact_ref": _ref("derived_artifact", "b"),
        "owned_resource_ref": _ref("owned_resource", "c"),
        "resource_binding_ref": _ref("derived_resource_bindings", "d"),
        "verdict": "inconclusive",
        "baseline_valid": False,
        "direct_control_precondition_valid": False,
        "revocation_observed": False,
        "stale_effect_observed": False,
        "direct_control_denied": False,
        "cleanup_verified": False,
        "finding_authority": False,
        "promotion_authority": False,
    }
    assert redacted_derived_artifact_experiment_outcome(historical) == historical
