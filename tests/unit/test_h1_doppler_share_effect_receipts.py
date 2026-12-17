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


def _two_session_outcome(status: str) -> dict:
    replay, denial = {
        "replay_effect_observed": (True, False),
        "replay_denied_observed": (False, True),
        "replay_inconclusive": (False, False),
    }[status]
    return {
        "kind": "h1_doppler_share_two_session_effect",
        "schema_version": 2,
        "status": status,
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_effect_ref": _ref("h1_doppler_share_two_session_effect"),
        "source_capture_ref": _ref("h1_doppler_share_capture"),
        "source_create_ref": _ref("h1_doppler_share_trial"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "page_contract_ref": _ref("h1_doppler_receive_page"),
        "private_page_a_ref": _ref("h1_doppler_share_diagnostic"),
        "private_page_b_ref": _ref("h1_doppler_share_diagnostic"),
        "private_first_response_ref": _ref("h1_doppler_share_diagnostic"),
        "private_replay_response_ref": _ref("h1_doppler_share_diagnostic"),
        "application_request_count": 4,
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
def test_two_session_outcome_is_strict_and_nonpromoting(status):
    expected = _two_session_outcome(status)
    assert redacted_outcome(expected) == expected
    for changed in (
        {**expected, "full_link": "https://share.doppler.com/s/private#secret"},
        {**expected, "schema_version": 1},
        {**expected, "source_create_ref": _ref("h1_doppler_share_capture")},
        {**expected, "application_request_count": 3},
        {**expected, "first_owned_canary_verified": False},
        {**expected, "replay_owned_canary_verified": not expected["replay_owned_canary_verified"]},
        {**expected, "replay_denial_observed": not expected["replay_denial_observed"]},
        {**expected, "private_page_b_ref": "plaintext"},
        {**expected, "cleanup_verified": True},
        {**expected, "finding_authority": True},
    ):
        with pytest.raises(ReceiptStoreError):
            redacted_outcome(changed)


def _two_session_terminal() -> dict:
    return {
        "kind": "h1_doppler_share_two_session_effect_terminal",
        "schema_version": 2,
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_effect_ref": _ref("h1_doppler_share_two_session_effect"),
        "source_capture_ref": _ref("h1_doppler_share_capture"),
        "source_create_ref": _ref("h1_doppler_share_trial"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "get_a_dispatched": False,
        "get_b_dispatched": False,
        "first_post_dispatched": False,
        "replay_post_dispatched": False,
        "private_page_a_ref": None,
        "private_page_b_ref": None,
        "private_first_response_ref": None,
        "private_replay_response_ref": None,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


def test_two_session_terminal_accepts_each_bounded_partial_dispatch():
    stages = (
        ("get_a_dispatched", "private_page_a_ref"),
        ("get_b_dispatched", "private_page_b_ref"),
        ("first_post_dispatched", "private_first_response_ref"),
        ("replay_post_dispatched", "private_replay_response_ref"),
    )
    current = _two_session_terminal()
    assert redacted_terminal_evidence(current) == current
    for dispatched, private_ref in stages:
        current = {**current, dispatched: True}
        assert redacted_terminal_evidence(current) == current
        current = {**current, private_ref: _ref("h1_doppler_share_diagnostic")}
        assert redacted_terminal_evidence(current) == current


def test_two_session_terminal_refuses_out_of_order_or_sensitive_evidence():
    before = _two_session_terminal()
    after_a = {
        **before,
        "get_a_dispatched": True,
        "private_page_a_ref": _ref("h1_doppler_share_diagnostic"),
    }
    after_b = {
        **after_a,
        "get_b_dispatched": True,
        "private_page_b_ref": _ref("h1_doppler_share_diagnostic"),
    }
    after_first = {
        **after_b,
        "first_post_dispatched": True,
        "private_first_response_ref": _ref("h1_doppler_share_diagnostic"),
    }
    for changed in (
        {**before, "get_b_dispatched": True},
        {**after_a, "first_post_dispatched": True},
        {**after_b, "replay_post_dispatched": True},
        {**after_first, "private_replay_response_ref": _ref("h1_doppler_share_diagnostic")},
        {**after_b, "private_page_a_ref": None},
        {**after_b, "private_page_b_ref": "plaintext"},
        {**before, "csrf": "secret"},
        {**before, "schema_version": 1},
        {**before, "source_create_ref": _ref("h1_doppler_share_capture")},
        {**before, "orphaned_owned_state_possible": False},
        {**before, "promotion_authority": True},
    ):
        with pytest.raises(ReceiptStoreError):
            redacted_terminal_evidence(changed)
