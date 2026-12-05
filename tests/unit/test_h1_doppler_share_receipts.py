"""Strict public receipt for one synthetic Doppler Share discovery run."""

from __future__ import annotations

import copy
import json

import pytest

from core.behavior.receipts import (
    BehavioralReceiptStore, ReceiptStoreError, redacted_outcome,
    redacted_receipt_context, redacted_terminal_evidence, request_fingerprint,
)


def _ref(prefix: str, value: int) -> str:
    return f"{prefix}:{value:064x}"


def _outcome() -> dict:
    return {
        "kind": "h1_doppler_share_discovery",
        "schema_version": 1,
        "status": "created_link_observed",
        "target_ref": _ref("h1_doppler_share_target", 1),
        "reviewed_form_ref": _ref("h1_doppler_share_form", 2),
        "h1_review_ref": _ref("h1_active_review_sha256", 3),
        "page_ref": _ref("h1_doppler_share_page", 4),
        "create_response_ref": _ref("h1_doppler_share_response", 5),
        "private_capture_ref": _ref("h1_doppler_share_capture", 6),
        "application_request_count": 2,
        "mutation_request_count": 1,
        "one_view_requested": True,
        "one_day_requested": True,
        "expiry_verified": False,
        "cleanup_verified": False,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


def test_doppler_discovery_receipt_is_durable_and_content_free(tmp_path):
    outcome = _outcome()
    assert redacted_outcome(outcome) == outcome
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = request_fingerprint({"discovery": outcome["reviewed_form_ref"]})
    context = redacted_receipt_context(
        target_origin="https://share.doppler.com",
        envelope_id="private-envelope",
        source_persona_id="anonymous-synthetic-share",
        peer_persona_id="none",
    )
    claim = store.reserve(fingerprint, context=context)
    assert claim.created and claim.reservation_token
    store.complete(fingerprint, reservation_token=claim.reservation_token, outcome=outcome)
    loaded = store.load(fingerprint)
    assert loaded is not None and loaded.outcome == outcome
    public = json.dumps(loaded.to_dict())
    for secret in ("private-envelope", "private-canary", "private-link", "private-csrf"):
        assert secret not in public


@pytest.mark.parametrize("alter", [
    lambda item: item.update({"private_link": "private-link"}),
    lambda item: item.update({"status": "created"}),
    lambda item: item.update({"h1_review_ref": _ref("h1_review", 3)}),
    lambda item: item.update({"application_request_count": 3}),
    lambda item: item.update({"mutation_request_count": 2}),
    lambda item: item.update({"one_view_requested": False}),
    lambda item: item.update({"one_day_requested": False}),
    lambda item: item.update({"expiry_verified": True}),
    lambda item: item.update({"cleanup_verified": True}),
    lambda item: item.update({"orphaned_owned_state_possible": False}),
    lambda item: item.update({"finding_authority": True}),
])
def test_doppler_discovery_receipt_refuses_private_values_and_stronger_claims(alter):
    outcome = copy.deepcopy(_outcome())
    alter(outcome)
    with pytest.raises(ReceiptStoreError):
        redacted_outcome(outcome)


@pytest.mark.parametrize("dispatched", [False, True])
def test_doppler_discovery_abort_retains_possible_residue_only_after_send(tmp_path, dispatched):
    evidence = {
        "kind": "h1_doppler_share_discovery_terminal",
        "schema_version": 1,
        "target_ref": _ref("h1_doppler_share_target", 1),
        "reviewed_form_ref": _ref("h1_doppler_share_form", 2),
        "h1_review_ref": _ref("h1_active_review_sha256", 3),
        "post_dispatched": dispatched,
        "one_day_requested": dispatched,
        "orphaned_owned_state_possible": dispatched,
        "finding_authority": False,
        "promotion_authority": False,
    }
    assert redacted_terminal_evidence(evidence) == evidence
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = request_fingerprint({"discovery_abort": dispatched})
    context = redacted_receipt_context(
        target_origin="https://share.doppler.com",
        envelope_id="private-envelope",
        source_persona_id="anonymous-synthetic-share",
        peer_persona_id="none",
    )
    claim = store.reserve(fingerprint, context=context)
    store.abort(
        fingerprint, reservation_token=claim.reservation_token,
        reason="h1_doppler_share_discovery_incomplete", terminal_evidence=evidence,
    )
    loaded = store.load(fingerprint)
    assert loaded is not None and loaded.terminal_evidence == evidence


@pytest.mark.parametrize("alter", [
    lambda item: item.update({"private_csrf": "private-csrf"}),
    lambda item: item.update({"one_day_requested": False}),
    lambda item: item.update({"orphaned_owned_state_possible": False}),
    lambda item: item.update({"h1_review_ref": "private-review"}),
    lambda item: item.update({"finding_authority": True}),
])
def test_doppler_discovery_abort_refuses_raw_or_inconsistent_evidence(alter):
    evidence = {
        "kind": "h1_doppler_share_discovery_terminal",
        "schema_version": 1,
        "target_ref": _ref("h1_doppler_share_target", 1),
        "reviewed_form_ref": _ref("h1_doppler_share_form", 2),
        "h1_review_ref": _ref("h1_active_review_sha256", 3),
        "post_dispatched": True,
        "one_day_requested": True,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }
    alter(evidence)
    with pytest.raises(ReceiptStoreError):
        redacted_terminal_evidence(evidence)


def test_doppler_v2_terminal_keeps_only_typed_private_response_ref(tmp_path):
    evidence = {
        "kind": "h1_doppler_share_discovery_terminal",
        "schema_version": 2,
        "target_ref": _ref("h1_doppler_share_target", 1),
        "reviewed_form_ref": _ref("h1_doppler_share_form", 2),
        "h1_review_ref": _ref("h1_active_review_sha256", 3),
        "post_dispatched": True,
        "one_day_requested": True,
        "orphaned_owned_state_possible": True,
        "private_response_ref": _ref("h1_doppler_share_diagnostic", 4),
        "finding_authority": False,
        "promotion_authority": False,
    }
    assert redacted_terminal_evidence(evidence) == evidence
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = request_fingerprint({"discovery_abort_v2": True})
    context = redacted_receipt_context(
        target_origin="https://share.doppler.com",
        envelope_id="private-envelope",
        source_persona_id="anonymous-synthetic-share",
        peer_persona_id="none",
    )
    claim = store.reserve(fingerprint, context=context)
    store.abort(
        fingerprint, reservation_token=claim.reservation_token,
        reason="h1_doppler_share_discovery_incomplete", terminal_evidence=evidence,
    )
    loaded = store.load(fingerprint)
    assert loaded is not None and loaded.terminal_evidence == evidence
    for altered in (
        {**evidence, "private_response_ref": "private-link"},
        {**evidence, "post_dispatched": False},
        {**evidence, "raw_response": "private-link"},
        {**evidence, "schema_version": 1},
    ):
        with pytest.raises(ReceiptStoreError):
            redacted_terminal_evidence(altered)
    assert redacted_terminal_evidence({**evidence, "private_response_ref": None})[
        "private_response_ref"
    ] is None
