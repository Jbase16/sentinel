"""Content-free receipts for a bounded, locally synchronized Share read pair."""

from __future__ import annotations

import pytest

from core.behavior.receipts import (
    ReceiptStoreError,
    redacted_outcome,
    redacted_terminal_evidence,
)


def _ref(prefix: str, digit: str = "a") -> str:
    return f"{prefix}:{digit * 64}"


def _outcome(*, denied: bool = False, b_won: bool = False) -> dict:
    owned = (False, True) if b_won else (True, not denied)
    return {
        "kind": "h1_doppler_share_race_effect",
        "schema_version": 1,
        "status": (
            "paired_read_denied_observed" if denied
            else "concurrent_double_read_candidate_cleanup_unverified"
        ),
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_effect_ref": _ref("h1_doppler_share_race_effect"),
        "source_capture_ref": _ref("h1_doppler_share_capture"),
        "source_create_ref": _ref("h1_doppler_share_trial"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "page_contract_ref": _ref("h1_doppler_receive_page"),
        "private_page_a_ref": _ref("h1_doppler_share_diagnostic", "a"),
        "private_page_b_ref": _ref("h1_doppler_share_diagnostic", "b"),
        "private_post_a_ref": _ref("h1_doppler_share_diagnostic", "c"),
        "private_post_b_ref": _ref("h1_doppler_share_diagnostic", "d"),
        "application_request_count": 4,
        "post_a_owned_canary_verified": owned[0],
        "post_b_owned_canary_verified": owned[1],
        "post_a_denial_observed": not owned[0] if denied else False,
        "post_b_denial_observed": not owned[1] if denied else False,
        "server_overlap_verified": False,
        "cleanup_verified": False,
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


@pytest.mark.parametrize("denied,b_won", [(False, False), (True, False), (True, True)])
def test_race_outcome_only_retains_content_free_consistent_result(denied, b_won):
    value = _outcome(denied=denied, b_won=b_won)
    assert redacted_outcome(value) == value


@pytest.mark.parametrize("change", [
    {"private_link": "https://share.doppler.com/s/private#key"},
    {"server_overlap_verified": True},
    {"finding_authority": True},
    {"application_request_count": 5},
    {"private_post_b_ref": _ref("h1_doppler_share_diagnostic", "c")},
    {"post_a_owned_canary_verified": False},
    {"post_b_denial_observed": True},
    {"status": "replay_effect_observed"},
    {"status": []},
])
def test_race_outcome_rejects_changed_or_private_claims(change):
    with pytest.raises(ReceiptStoreError):
        redacted_outcome({**_outcome(), **change})


def _terminal() -> dict:
    return {
        "kind": "h1_doppler_share_race_effect_terminal",
        "schema_version": 1,
        "target_ref": _ref("h1_doppler_share_target"),
        "reviewed_effect_ref": _ref("h1_doppler_share_race_effect"),
        "source_capture_ref": _ref("h1_doppler_share_capture"),
        "source_create_ref": _ref("h1_doppler_share_trial"),
        "h1_review_ref": _ref("h1_active_review_sha256"),
        "get_a_dispatched": True,
        "get_b_dispatched": True,
        "post_a_dispatched": False,
        "post_b_dispatched": True,
        "private_page_a_ref": _ref("h1_doppler_share_diagnostic", "a"),
        "private_page_b_ref": _ref("h1_doppler_share_diagnostic", "b"),
        "private_post_a_ref": None,
        "private_post_b_ref": _ref("h1_doppler_share_diagnostic", "d"),
        "orphaned_owned_state_possible": True,
        "finding_authority": False,
        "promotion_authority": False,
    }


def test_race_terminal_allows_either_post_to_finish_first_and_preattempt():
    value = _terminal()
    assert redacted_terminal_evidence(value) == value
    before = {
        **value,
        "get_a_dispatched": False, "get_b_dispatched": False,
        "post_b_dispatched": False,
        "private_page_a_ref": None, "private_page_b_ref": None,
        "private_post_b_ref": None,
    }
    assert redacted_terminal_evidence(before) == before


@pytest.mark.parametrize("change", [
    {"private_post_b_ref": "plaintext"},
    {"post_b_dispatched": False},
    {"private_page_a_ref": None},
    {"private_page_b_ref": None},
    {"finding_authority": True},
    {"private_canary": "owned-secret"},
])
def test_race_terminal_refuses_unbound_dispatch_or_private_content(change):
    with pytest.raises(ReceiptStoreError):
        redacted_terminal_evidence({**_terminal(), **change})
