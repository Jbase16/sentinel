"""Durable content-free receipts for the anonymous one-use experiment."""

from __future__ import annotations

import copy
import json

import pytest

from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    BehavioralReceiptStore, ReceiptStoreError, redacted_outcome,
    redacted_receipt_context, request_fingerprint,
)


def _ref(prefix: str, digit: int) -> str:
    return f"{prefix}:{digit:064x}"


def _outcome() -> dict:
    run_ref = _ref("anonymous_one_use_run", 1)
    profile_ref = _ref("anonymous_one_use_profile", 2)
    evaluation = {
        "schema_version": 1,
        "kind": "anonymous_one_use_evaluation",
        "run_ref": run_ref,
        "reviewed_profile_ref": profile_ref,
        "verdict": "replay_effect_observed_cleanup_unverified",
        "producers_bound": True,
        "requests_bound": True,
        "wrong_token_no_effect": True,
        "wrong_artifact_no_effect": True,
        "control_b_valid": True,
        "first_use_valid": True,
        "replay_effect_observed": True,
        "replay_no_effect": False,
        "cleanup_verified": False,
        "reason_codes": ["owned_terminal_state_unconfirmed"],
        "finding_authority": False,
        "promotion_authority": False,
    }
    evaluation["evaluation_ref"] = stable_hash("anonymous_one_use_evaluation", evaluation)
    return {
        "kind": "anonymous_one_use_experiment",
        "schema_version": 1,
        "status": "observed",
        "target_ref": _ref("anonymous_one_use_target", 3),
        "run_ref": run_ref,
        "reviewed_profile_ref": profile_ref,
        "evaluation": evaluation,
        "request_count": 11,
        "phase_refs": [_ref("anonymous_one_use_phase", index) for index in range(1, 12)],
        "finding_authority": False,
        "promotion_authority": False,
    }


def test_anonymous_one_use_outcome_is_durable_without_private_values(tmp_path):
    outcome = _outcome()
    assert redacted_outcome(outcome) == outcome
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = request_fingerprint({"run_ref": outcome["run_ref"]})
    context = redacted_receipt_context(
        target_origin="https://app.sentinel-lab.test:8443",
        envelope_id="private-envelope",
        source_persona_id="private-owned-artifact-a",
        peer_persona_id="private-owned-artifact-b",
    )
    claim = store.reserve(fingerprint, context=context)
    assert claim.created and claim.reservation_token is not None
    assert not store.reserve(fingerprint, context=context).created
    store.complete(fingerprint, reservation_token=claim.reservation_token, outcome=outcome)
    loaded = store.load(fingerprint)
    assert loaded is not None and loaded.outcome == outcome
    public = json.dumps(loaded.to_dict())
    for private in (
        "private-envelope", "private-owned-artifact-a", "private-owned-artifact-b",
        "private-token", "private-canary",
    ):
        assert private not in public


@pytest.mark.parametrize("alter", [
    lambda item: item.update({"private_canary": "private-canary"}),
    lambda item: item.update({"finding_authority": True}),
    lambda item: item.update({"request_count": 10}),
    lambda item: item["phase_refs"].__setitem__(1, item["phase_refs"][0]),
    lambda item: item["phase_refs"].__setitem__(0, "private-token"),
    lambda item: item["evaluation"].update({"private_response": "private-canary"}),
    lambda item: item["evaluation"].update({"run_ref": _ref("anonymous_one_use_run", 9)}),
    lambda item: item["evaluation"].update({"requests_bound": False}),
    lambda item: item["evaluation"].update({"replay_no_effect": True}),
    lambda item: item["evaluation"].update({"cleanup_verified": True}),
    lambda item: item["evaluation"].update({"verdict": ["secure_one_use_honored"]}),
    lambda item: item["evaluation"].update({"reason_codes": ["private-token"]}),
    lambda item: item["evaluation"].update({"evaluation_ref": _ref("anonymous_one_use_evaluation", 9)}),
])
def test_anonymous_one_use_receipt_refuses_changed_claims_and_private_values(alter):
    outcome = copy.deepcopy(_outcome())
    alter(outcome)
    with pytest.raises(ReceiptStoreError):
        redacted_outcome(outcome)
