"""Strict public receipt schemas for the staged Doppler Share trial."""

from __future__ import annotations

import pytest

from core.behavior.receipts import (
    ReceiptStoreError,
    redacted_outcome,
    redacted_terminal_evidence,
)


def _ref(prefix: str) -> str:
    return f"{prefix}:{'a' * 64}"


def _create_outcome() -> dict:
    return {
        "kind": "h1_doppler_share_trial_create",
        "schema_version": 1,
        "status": "created_link_observed",
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_trial_ref": _ref("h1_doppler_share_trial"),
        "reviewed_form_ref": _ref("h1_doppler_share_form"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "page_ref": _ref("h1_doppler_share_page"),
        "create_response_ref": _ref("h1_doppler_share_response"),
        "private_capture_ref": _ref("h1_doppler_share_capture"),
        "pending_payload_ref": _ref("h1_doppler_share_pending_payload"),
        "private_response_ref": _ref("h1_doppler_share_diagnostic"),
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


def _preflight_outcome() -> dict:
    return {
        "kind": "h1_doppler_share_trial_homepage_preflight",
        "schema_version": 1,
        "status": "homepage_profile_confirmed",
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_trial_ref": _ref("h1_doppler_share_trial"),
        "reviewed_form_ref": _ref("h1_doppler_share_form"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "page_ref": _ref("h1_doppler_share_page"),
        "response_sha256": "b" * 64,
        "private_response_ref": _ref("h1_doppler_share_diagnostic"),
        "application_request_count": 1,
        "mutation_request_count": 0,
        "finding_authority": False,
        "promotion_authority": False,
    }


def _receive_outcome() -> dict:
    return {
        "kind": "h1_doppler_share_trial_receive_page",
        "schema_version": 1,
        "status": "receive_page_observed",
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_trial_ref": _ref("h1_doppler_share_trial"),
        "source_capture_ref": _ref("h1_doppler_share_capture"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "private_page_ref": _ref("h1_doppler_share_diagnostic"),
        "page_body_sha256": "b" * 64,
        "application_request_count": 1,
        "possible_view_consumption": True,
        "first_secret_read_verified": False,
        "expiry_verified": False,
        "cleanup_verified": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


def test_trial_outcomes_accept_only_redacted_refs_and_nonpromoting_claims():
    for expected in (_create_outcome(), _preflight_outcome(), _receive_outcome()):
        assert redacted_outcome(expected) == expected
        for changed in (
            {**expected, "full_link": "https://share.doppler.com/s/private#secret"},
            {**expected, "finding_authority": True},
            {**expected, "cleanup_verified": True},
        ):
            with pytest.raises(ReceiptStoreError):
                redacted_outcome(changed)
    with pytest.raises(ReceiptStoreError):
        redacted_outcome({**_create_outcome(), "pending_payload_ref": "secret"})
    with pytest.raises(ReceiptStoreError):
        redacted_outcome({**_receive_outcome(), "page_body_sha256": "invalid"})
    for changed in (
        {**_preflight_outcome(), "response_sha256": "invalid"},
        {**_preflight_outcome(), "mutation_request_count": 1},
        {**_preflight_outcome(), "private_response_ref": None},
    ):
        with pytest.raises(ReceiptStoreError):
            redacted_outcome(changed)


def test_homepage_preflight_terminal_preserves_get_and_diagnostic_custody():
    evidence = {
        "kind": "h1_doppler_share_trial_homepage_preflight_terminal",
        "schema_version": 1,
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_trial_ref": _ref("h1_doppler_share_trial"),
        "reviewed_form_ref": _ref("h1_doppler_share_form"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "get_dispatched": True,
        "private_response_ref": _ref("h1_doppler_share_diagnostic"),
        "finding_authority": False,
        "promotion_authority": False,
    }
    assert redacted_terminal_evidence(evidence) == evidence
    assert redacted_terminal_evidence({
        **evidence, "get_dispatched": False, "private_response_ref": None,
    }) == {**evidence, "get_dispatched": False, "private_response_ref": None}
    for changed in (
        {**evidence, "get_dispatched": False},
        {**evidence, "private_response_ref": "secret"},
        {**evidence, "finding_authority": True},
        {**evidence, "canary": "secret"},
    ):
        with pytest.raises(ReceiptStoreError):
            redacted_terminal_evidence(changed)


def test_trial_create_terminal_preserves_uncertain_dispatch_without_secrets():
    evidence = {
        "kind": "h1_doppler_share_trial_create_terminal",
        "schema_version": 1,
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_trial_ref": _ref("h1_doppler_share_trial"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "post_dispatched": True,
        "one_day_requested": True,
        "orphaned_owned_state_possible": True,
        "pending_payload_ref": _ref("h1_doppler_share_pending_payload"),
        "private_response_ref": _ref("h1_doppler_share_diagnostic"),
        "private_capture_ref": None,
        "finding_authority": False,
        "promotion_authority": False,
    }
    assert redacted_terminal_evidence(evidence) == evidence
    for changed in (
        {**evidence, "post_dispatched": False},
        {**evidence, "pending_payload_ref": None},
        {**evidence, "canary": "secret"},
    ):
        with pytest.raises(ReceiptStoreError):
            redacted_terminal_evidence(changed)


def test_trial_receive_terminal_marks_possible_view_consumption():
    evidence = {
        "kind": "h1_doppler_share_trial_receive_page_terminal",
        "schema_version": 1,
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_trial_ref": _ref("h1_doppler_share_trial"),
        "source_capture_ref": _ref("h1_doppler_share_capture"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "get_dispatched": True,
        "possible_view_consumption": True,
        "private_page_ref": None,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }
    assert redacted_terminal_evidence(evidence) == evidence
    for changed in (
        {**evidence, "possible_view_consumption": False},
        {**evidence, "orphaned_owned_state_possible": False},
        {**evidence, "full_link": "https://share.doppler.com/s/private#secret"},
    ):
        with pytest.raises(ReceiptStoreError):
            redacted_terminal_evidence(changed)
