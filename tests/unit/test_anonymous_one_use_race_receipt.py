"""Strict, content-free durable outcome for the owned S26 first-reveal race."""

from __future__ import annotations

import copy
import json

import pytest

from core.behavior.receipts import (
    BehavioralReceiptStore, ReceiptStoreError, redacted_outcome,
    redacted_receipt_context, request_fingerprint,
)


def _ref(prefix: str, digit: int) -> str:
    return f"{prefix}:{digit:064x}"


def _outcome() -> dict:
    return {
        "kind": "anonymous_one_use_race_experiment",
        "schema_version": 1,
        "status": "observed",
        "target_ref": _ref("anonymous_one_use_target", 1),
        "run_ref": _ref("anonymous_one_use_run", 2),
        "reviewed_profile_ref": _ref("anonymous_one_use_profile", 3),
        "verdict": "one_use_honored_under_overlap",
        "request_count": 5,
        "phase_refs": [_ref("anonymous_one_use_phase", index) for index in range(1, 6)],
        "overlap_arrivals_bound": True,
        "cleanup_verified": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


@pytest.mark.parametrize("verdict", [
    "one_use_honored_under_overlap",
    "concurrent_double_reveal_observed_cleanup_unverified",
])
def test_race_outcome_is_durable_and_content_free(tmp_path, verdict):
    outcome = _outcome()
    outcome["verdict"] = verdict
    assert redacted_outcome(outcome) == outcome
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = request_fingerprint({"run_ref": outcome["run_ref"], "verdict": verdict})
    context = redacted_receipt_context(
        target_origin="https://app.sentinel-lab.test:8443",
        envelope_id="private-envelope",
        source_persona_id="anonymous",
        peer_persona_id="anonymous",
    )
    reservation = store.reserve(fingerprint, context=context)
    assert reservation.created and reservation.reservation_token is not None
    store.complete(
        fingerprint, reservation_token=reservation.reservation_token, outcome=outcome,
    )
    loaded = store.load(fingerprint)
    assert loaded is not None and loaded.outcome == outcome
    public = json.dumps(loaded.to_dict())
    assert "private-envelope" not in public
    assert "private-token" not in public
    assert "private-canary" not in public


@pytest.mark.parametrize("alter", [
    lambda item: item.update({"private_token": "private-token"}),
    lambda item: item.update({"schema_version": True}),
    lambda item: item.update({"status": "inconclusive"}),
    lambda item: item.update({"target_ref": _ref("wrong_target", 1)}),
    lambda item: item.update({"run_ref": "private-canary"}),
    lambda item: item.update({"reviewed_profile_ref": _ref("wrong_profile", 3)}),
    lambda item: item.update({"verdict": "inconclusive"}),
    lambda item: item.update({"verdict": ["one_use_honored_under_overlap"]}),
    lambda item: item.update({"request_count": True}),
    lambda item: item.update({"request_count": 4}),
    lambda item: item["phase_refs"].__setitem__(1, item["phase_refs"][0]),
    lambda item: item["phase_refs"].__setitem__(0, "private-token"),
    lambda item: item["phase_refs"].pop(),
    lambda item: item.update({"overlap_arrivals_bound": False}),
    lambda item: item.update({"cleanup_verified": True}),
    lambda item: item.update({"finding_authority": True}),
    lambda item: item.update({"promotion_authority": True}),
])
def test_race_receipt_refuses_changed_claims_and_private_values(alter):
    outcome = copy.deepcopy(_outcome())
    alter(outcome)
    with pytest.raises(ReceiptStoreError):
        redacted_outcome(outcome)
