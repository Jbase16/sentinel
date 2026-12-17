"""Strict public receipt schemas for the owned Doppler Share effect stage."""

from __future__ import annotations

import pytest

from core.behavior.receipts import (
    ReceiptStoreError,
    redacted_outcome,
    redacted_terminal_evidence,
)


def _ref(prefix: str) -> str:
    return f"{prefix}:{'a' * 64}"


def _outcome(status: str) -> dict:
    replay, denial = {
        "replay_effect_observed": (True, False),
        "replay_denied_observed": (False, True),
        "replay_inconclusive": (False, False),
    }[status]
    return {
        "kind": "h1_doppler_share_effect",
        "schema_version": 1,
        "status": status,
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_effect_ref": _ref("h1_doppler_share_effect"),
        "source_capture_ref": _ref("h1_doppler_share_capture"),
        "source_page_ref": _ref("h1_doppler_share_diagnostic"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "page_contract_ref": _ref("h1_doppler_receive_page"),
        "private_live_page_ref": _ref("h1_doppler_share_diagnostic"),
        "private_first_response_ref": _ref("h1_doppler_share_diagnostic"),
        "private_replay_response_ref": _ref("h1_doppler_share_diagnostic"),
        "application_request_count": 3,
        "first_owned_canary_verified": True,
        "replay_owned_canary_verified": replay,
        "replay_denial_observed": denial,
        "cleanup_verified": False,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


@pytest.mark.parametrize("status", [
    "replay_effect_observed", "replay_denied_observed", "replay_inconclusive",
])
def test_effect_outcome_allows_only_consistent_nonpromoting_result(status):
    expected = _outcome(status)
    assert redacted_outcome(expected) == expected
    for changed in (
        {**expected, "full_link": "https://share.doppler.com/s/private#secret"},
        {**expected, "finding_authority": True},
        {**expected, "cleanup_verified": True},
        {**expected, "first_owned_canary_verified": False},
        {**expected, "application_request_count": 4},
        {**expected, "replay_owned_canary_verified": not expected["replay_owned_canary_verified"]},
        {**expected, "replay_denial_observed": not expected["replay_denial_observed"]},
        {**expected, "private_first_response_ref": "plaintext"},
    ):
        with pytest.raises(ReceiptStoreError):
            redacted_outcome(changed)


def _terminal() -> dict:
    return {
        "kind": "h1_doppler_share_effect_terminal",
        "schema_version": 1,
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_effect_ref": _ref("h1_doppler_share_effect"),
        "source_capture_ref": _ref("h1_doppler_share_capture"),
        "source_page_ref": _ref("h1_doppler_share_diagnostic"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "get_dispatched": True,
        "first_post_dispatched": True,
        "replay_post_dispatched": True,
        "private_live_page_ref": _ref("h1_doppler_share_diagnostic"),
        "private_first_response_ref": _ref("h1_doppler_share_diagnostic"),
        "private_replay_response_ref": None,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


def test_effect_terminal_preserves_dispatch_order_without_secret_material():
    expected = _terminal()
    assert redacted_terminal_evidence(expected) == expected
    for changed in (
        {**expected, "canary": "plaintext"},
        {**expected, "get_dispatched": False},
        {**expected, "first_post_dispatched": False},
        {**expected, "private_live_page_ref": None},
        {**expected, "private_first_response_ref": None},
        {**expected, "orphaned_owned_state_possible": False},
        {**expected, "promotion_authority": True},
    ):
        with pytest.raises(ReceiptStoreError):
            redacted_terminal_evidence(changed)


def test_effect_terminal_allows_preattempt_and_bounded_partial_dispatch():
    before = {
        **_terminal(),
        "get_dispatched": False,
        "first_post_dispatched": False,
        "replay_post_dispatched": False,
        "private_live_page_ref": None,
        "private_first_response_ref": None,
    }
    assert redacted_terminal_evidence(before) == before
    after_first = {
        **before,
        "get_dispatched": True,
        "private_live_page_ref": _ref("h1_doppler_share_diagnostic"),
        "first_post_dispatched": True,
    }
    assert redacted_terminal_evidence(after_first) == after_first
    with pytest.raises(ReceiptStoreError):
        redacted_terminal_evidence({
            **after_first,
            "private_replay_response_ref": _ref("h1_doppler_share_diagnostic"),
        })


def _replay_outcome(status: str) -> dict:
    replay, denial = {
        "replay_effect_observed": (True, False),
        "replay_denied_observed": (False, True),
        "replay_inconclusive": (False, False),
    }[status]
    return {
        "kind": "h1_doppler_share_replay_continuation",
        "schema_version": 1,
        "status": status,
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_replay_ref": _ref("h1_doppler_share_replay"),
        "source_capture_ref": _ref("h1_doppler_share_capture"),
        "source_effect_ref": _ref("h1_doppler_share_effect"),
        "source_first_response_ref": _ref("h1_doppler_share_diagnostic"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "home_page_ref": _ref("h1_doppler_share_page"),
        "private_home_ref": _ref("h1_doppler_share_diagnostic"),
        "private_replay_response_ref": _ref("h1_doppler_share_diagnostic"),
        "application_request_count": 2,
        "first_owned_canary_verified": True,
        "replay_owned_canary_verified": replay,
        "replay_denial_observed": denial,
        "cleanup_verified": False,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


@pytest.mark.parametrize("status", [
    "replay_effect_observed", "replay_denied_observed", "replay_inconclusive",
])
def test_replay_continuation_outcome_keeps_effect_and_denial_distinct(status):
    expected = _replay_outcome(status)
    assert redacted_outcome(expected) == expected
    for changed in (
        {**expected, "full_link": "https://share.doppler.com/s/private#secret"},
        {**expected, "application_request_count": 3},
        {**expected, "first_owned_canary_verified": False},
        {**expected, "replay_owned_canary_verified": not expected["replay_owned_canary_verified"]},
        {**expected, "replay_denial_observed": not expected["replay_denial_observed"]},
        {**expected, "private_replay_response_ref": "plaintext"},
        {**expected, "cleanup_verified": True},
        {**expected, "finding_authority": True},
    ):
        with pytest.raises(ReceiptStoreError):
            redacted_outcome(changed)


def _replay_terminal() -> dict:
    return {
        "kind": "h1_doppler_share_replay_continuation_terminal",
        "schema_version": 1,
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_replay_ref": _ref("h1_doppler_share_replay"),
        "source_capture_ref": _ref("h1_doppler_share_capture"),
        "source_effect_ref": _ref("h1_doppler_share_effect"),
        "source_first_response_ref": _ref("h1_doppler_share_diagnostic"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "home_get_dispatched": True,
        "replay_post_dispatched": True,
        "private_home_ref": _ref("h1_doppler_share_diagnostic"),
        "private_replay_response_ref": None,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


def test_replay_continuation_terminal_is_ordered_and_redacted():
    expected = _replay_terminal()
    assert redacted_terminal_evidence(expected) == expected
    for changed in (
        {**expected, "canary": "plaintext"},
        {**expected, "home_get_dispatched": False},
        {**expected, "private_home_ref": None},
        {**expected, "private_replay_response_ref": "plaintext"},
        {**expected, "promotion_authority": True},
    ):
        with pytest.raises(ReceiptStoreError):
            redacted_terminal_evidence(changed)
    before = {
        **expected,
        "home_get_dispatched": False,
        "replay_post_dispatched": False,
        "private_home_ref": None,
    }
    assert redacted_terminal_evidence(before) == before
    with pytest.raises(ReceiptStoreError):
        redacted_terminal_evidence({
            **before,
            "private_replay_response_ref": _ref("h1_doppler_share_diagnostic"),
        })
