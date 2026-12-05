"""Private, short-lived handoff of ordered native capture material."""

from __future__ import annotations

import json

import pytest

from core.behavior.native_artifact_lineage import (
    PreparedNativeArtifactLineage,
    prepare_native_ordered_artifact_leads,
)
from core.behavior.native_capture_store import (
    NativeCaptureStoreError,
    NativeOrderedCaptureStore,
)


ORIGIN = "https://owned.example.test"
TOKEN = "invite_76c17b8f270e4a9bb92c"
SIGNED_BINDINGS = {
    "target_origin": ORIGIN,
    "source_persona_id": "owner",
    "peer_persona_id": "member",
    "envelope_id": "a" * 32,
    "envelope_signature": "b" * 64,
    "source_session_id": "owner-session",
    "peer_session_id": "member-session",
}
EXPECTED_SIGNED_BINDINGS = {
    f"expected_{key}": value for key, value in SIGNED_BINDINGS.items()
}


def _records(token: str = TOKEN):
    source = [{
        "persona_id": "owner",
        "method": "POST",
        "url": f"{ORIGIN}/api/invites",
        "response_status": 200,
        "response_body": json.dumps({"invite_token": token}),
    }]
    peer = [{
        "persona_id": "member",
        "method": "POST",
        "url": f"{ORIGIN}/api/invites/{token}/accept",
        "response_status": 200,
        "response_body": '{"joined":true}',
    }]
    return source, peer


def _prepared(*, source=None, peer=None, scope_filter=None):
    default_source, default_peer = _records()
    return prepare_native_ordered_artifact_leads(
        source if source is not None else default_source,
        peer if peer is not None else default_peer,
        source_persona_id="owner",
        peer_persona_id="member",
        source_capture_persona_id="owner",
        peer_capture_persona_id="member",
        source_limit_reached=False,
        peer_limit_reached=False,
        scope_filter=scope_filter or (lambda url: url.startswith(f"{ORIGIN}/api/")),
    )


def _remember(store, prepared):
    return store.remember(
        prepared,
        target_origin=ORIGIN,
        source_persona_id="owner",
        peer_persona_id="member",
    )


def _remember_signed(store, prepared):
    return store.remember(prepared, **SIGNED_BINDINGS)


def _lease(store, capture_ref, requested_seconds=14 * 60, **overrides):
    return store.lease(
        capture_ref,
        requested_seconds=requested_seconds,
        **{**EXPECTED_SIGNED_BINDINGS, **overrides},
    )


def test_private_handoff_rebuilds_exact_candidate_without_public_secret():
    store = NativeOrderedCaptureStore()
    prepared = _prepared()
    capture_ref = prepared.summary["capture_ref"]

    assert _remember(store, prepared)
    loaded = store.load(
        capture_ref,
        expected_target_origin=ORIGIN,
        expected_source_persona_id="owner",
        expected_peer_persona_id="member",
    )
    candidate_id = prepared.summary["candidates"][0]["candidate_id"]
    assert loaded.candidate_ids == (candidate_id,)
    assert loaded.select_candidate(candidate_id).candidate_id == candidate_id
    assert len(loaded.ordered_records) == 2
    assert TOKEN in loaded.ordered_records[0]["response_body"]
    assert TOKEN not in repr(loaded)
    assert TOKEN not in repr(prepared)
    assert TOKEN not in json.dumps(prepared.summary)
    with pytest.raises(NativeCaptureStoreError, match="candidate_unavailable"):
        loaded.select_candidate("artifact_lineage_candidate:" + "0" * 64)

    loaded.ordered_records[0]["response_body"] = "tampered"
    fresh = store.load(capture_ref)
    assert TOKEN in fresh.ordered_records[0]["response_body"]


def test_private_handoff_refuses_wrong_origin_or_persona():
    store = NativeOrderedCaptureStore()
    prepared = _prepared()
    _remember(store, prepared)
    capture_ref = prepared.summary["capture_ref"]

    for kwargs in (
        {"expected_target_origin": "https://other.example.test"},
        {"expected_source_persona_id": "other-owner"},
        {"expected_peer_persona_id": "other-member"},
    ):
        with pytest.raises(NativeCaptureStoreError, match="binding_mismatch"):
            store.load(capture_ref, **kwargs)


def test_private_handoff_binds_originating_signed_envelope():
    store = NativeOrderedCaptureStore()
    prepared = _prepared()
    envelope_id = "a" * 32
    signature = "b" * 64
    assert store.remember(
        prepared,
        target_origin=ORIGIN,
        source_persona_id="owner",
        peer_persona_id="member",
        envelope_id=envelope_id,
        envelope_signature=signature,
        source_session_id="source-session",
        peer_session_id="peer-session",
    )
    capture_ref = prepared.summary["capture_ref"]
    loaded = store.load(
        capture_ref,
        expected_envelope_id=envelope_id,
        expected_envelope_signature=signature,
        expected_source_session_id="source-session",
        expected_peer_session_id="peer-session",
    )
    assert loaded.envelope_id == envelope_id
    assert "source-session" not in repr(loaded)
    for kwargs in (
        {"expected_envelope_id": "c" * 32},
        {"expected_envelope_signature": "d" * 64},
        {"expected_source_session_id": "other-source-session"},
        {"expected_peer_session_id": "other-peer-session"},
    ):
        with pytest.raises(NativeCaptureStoreError, match="binding_mismatch"):
            store.load(capture_ref, **kwargs)
    with pytest.raises(NativeCaptureStoreError, match="binding_changed"):
        _remember(store, prepared)

    unbound = NativeOrderedCaptureStore()
    _remember(unbound, prepared)
    with pytest.raises(NativeCaptureStoreError, match="binding_mismatch"):
        unbound.load(capture_ref, expected_envelope_signature=signature)
    with pytest.raises(NativeCaptureStoreError, match="binding_mismatch"):
        unbound.load(capture_ref, expected_source_session_id="source-session")


@pytest.mark.parametrize("source_session,peer_session", [
    ("", "peer-session"),
    ("same-session", "same-session"),
    ("source\ninvalid", "peer-session"),
    ("source-session", None),
])
def test_private_handoff_rejects_invalid_native_session_pair(
    source_session, peer_session,
):
    with pytest.raises(NativeCaptureStoreError, match="binding_invalid"):
        NativeOrderedCaptureStore().remember(
            _prepared(),
            target_origin=ORIGIN,
            source_persona_id="owner",
            peer_persona_id="member",
            source_session_id=source_session,
            peer_session_id=peer_session,
        )


def test_private_handoff_expires_and_evicts_old_entries():
    now = [100.0]
    store = NativeOrderedCaptureStore(
        clock=lambda: now[0], ttl_seconds=5, max_entries=1,
    )
    first = _prepared()
    _remember(store, first)
    second_source, second_peer = _records("invite_11111111111111111111")
    second = _prepared(source=second_source, peer=second_peer)
    _remember(store, second)

    with pytest.raises(NativeCaptureStoreError, match="unavailable"):
        store.load(first.summary["capture_ref"])
    assert store.load(second.summary["capture_ref"]).candidate_ids
    now[0] += 5
    with pytest.raises(NativeCaptureStoreError, match="unavailable"):
        store.load(second.summary["capture_ref"])


def test_signed_capture_lease_extends_live_exact_capture_without_mutating_records():
    now = [100.0]
    store = NativeOrderedCaptureStore(clock=lambda: now[0])
    prepared = _prepared()
    capture_ref = prepared.summary["capture_ref"]
    assert _remember_signed(store, prepared)

    now[0] = 999.0
    assert _lease(store, capture_ref) == 14 * 60
    now[0] = 1000.0  # Original 15-minute expiry.
    loaded = store.load(capture_ref, **EXPECTED_SIGNED_BINDINGS)
    assert loaded.ordered_records == prepared.ordered_records
    assert TOKEN in loaded.ordered_records[0]["response_body"]
    now[0] = 1839.0
    with pytest.raises(NativeCaptureStoreError, match="unavailable"):
        store.load(capture_ref)


@pytest.mark.parametrize("binding", tuple(EXPECTED_SIGNED_BINDINGS))
def test_signed_capture_lease_refuses_each_wrong_binding(binding):
    now = [100.0]
    store = NativeOrderedCaptureStore(clock=lambda: now[0])
    prepared = _prepared()
    capture_ref = prepared.summary["capture_ref"]
    assert _remember_signed(store, prepared)

    with pytest.raises(NativeCaptureStoreError, match="binding_mismatch"):
        _lease(store, capture_ref, **{binding: "different"})
    now[0] = 1000.0
    with pytest.raises(NativeCaptureStoreError, match="unavailable"):
        store.load(capture_ref)


def test_signed_capture_lease_refuses_unbound_or_expired_capture():
    now = [100.0]
    unbound = NativeOrderedCaptureStore(clock=lambda: now[0])
    prepared = _prepared()
    capture_ref = prepared.summary["capture_ref"]
    assert _remember(unbound, prepared)
    with pytest.raises(NativeCaptureStoreError, match="binding_mismatch"):
        _lease(unbound, capture_ref)

    signed = NativeOrderedCaptureStore(clock=lambda: now[0])
    assert _remember_signed(signed, prepared)
    now[0] = 1000.0
    with pytest.raises(NativeCaptureStoreError, match="unavailable"):
        _lease(signed, capture_ref)
    with pytest.raises(NativeCaptureStoreError, match="unavailable"):
        signed.load(capture_ref)


def test_signed_capture_lease_preserves_first_retention_and_full_duration_cap():
    now = [100.0]
    store = NativeOrderedCaptureStore(clock=lambda: now[0])
    prepared = _prepared()
    capture_ref = prepared.summary["capture_ref"]
    assert _remember_signed(store, prepared)

    now[0] = 900.0
    assert _remember_signed(store, prepared)  # Re-remember before the first lease.
    now[0] = 999.0
    assert _lease(store, capture_ref) == 840.0
    now[0] = 1800.0
    assert _remember_signed(store, prepared)  # Identical capture cannot reset first retention.
    assert _lease(store, capture_ref) == 900.0
    now[0] = 2600.0
    with pytest.raises(NativeCaptureStoreError, match="lease_limit_exceeded"):
        _lease(store, capture_ref, requested_seconds=201)
    assert _lease(store, capture_ref, requested_seconds=200) == 200.0
    now[0] = 2750.0
    assert _remember_signed(store, prepared)
    assert store.load(capture_ref, **EXPECTED_SIGNED_BINDINGS).candidate_ids
    now[0] = 2800.0  # First retention + 45 minutes.
    with pytest.raises(NativeCaptureStoreError, match="unavailable"):
        store.load(capture_ref)


@pytest.mark.parametrize("duration", [0, -1, 841, True, float("nan"), float("inf")])
def test_signed_capture_lease_refuses_invalid_duration(duration):
    store = NativeOrderedCaptureStore()
    prepared = _prepared()
    assert _remember_signed(store, prepared)
    with pytest.raises(NativeCaptureStoreError, match="lease_duration_invalid"):
        _lease(store, prepared.summary["capture_ref"], requested_seconds=duration)


def test_signed_capture_lease_refuses_in_flight_operation_claim():
    store = NativeOrderedCaptureStore()
    prepared = _prepared()
    capture_ref = prepared.summary["capture_ref"]
    assert _remember_signed(store, prepared)
    token = store.claim_operation(capture_ref)
    with pytest.raises(NativeCaptureStoreError, match="operation_in_flight"):
        _lease(store, capture_ref)
    store.release_operation(capture_ref, token)
    assert _lease(store, capture_ref) >= 14 * 60


def test_signed_capture_lease_survives_capacity_and_re_remember():
    now = [100.0]
    store = NativeOrderedCaptureStore(clock=lambda: now[0], max_entries=1)
    first = _prepared()
    first_ref = first.summary["capture_ref"]
    assert _remember_signed(store, first)
    assert _lease(store, first_ref) >= 840.0

    second_source, second_peer = _records("invite_11111111111111111111")
    second = _prepared(source=second_source, peer=second_peer)
    with pytest.raises(NativeCaptureStoreError, match="capacity_exceeded"):
        _remember_signed(store, second)
    assert store.load(first_ref, **EXPECTED_SIGNED_BINDINGS).candidate_ids

    now[0] = 200.0
    assert _remember_signed(store, first)
    now[0] = 939.0
    assert store.load(first_ref, **EXPECTED_SIGNED_BINDINGS).candidate_ids
    with pytest.raises(NativeCaptureStoreError, match="capacity_exceeded"):
        _remember_signed(store, second)
    now[0] = 940.0
    assert _remember_signed(store, second)
    with pytest.raises(NativeCaptureStoreError, match="unavailable"):
        store.load(first_ref)


def test_signed_capture_lease_evicts_only_unreserved_entry():
    now = [100.0]
    store = NativeOrderedCaptureStore(clock=lambda: now[0], max_entries=2)
    prepared = []
    for token in (TOKEN, "invite_11111111111111111111", "invite_22222222222222222222"):
        source, peer = _records(token)
        prepared.append(_prepared(source=source, peer=peer))
    first_ref = prepared[0].summary["capture_ref"]
    second_ref = prepared[1].summary["capture_ref"]
    assert _remember_signed(store, prepared[0])
    assert _remember_signed(store, prepared[1])
    assert _lease(store, first_ref) >= 840.0
    assert _remember_signed(store, prepared[2])
    assert store.load(first_ref, **EXPECTED_SIGNED_BINDINGS).candidate_ids
    with pytest.raises(NativeCaptureStoreError, match="unavailable"):
        store.load(second_ref)


def test_private_handoff_rejects_changed_digest_or_order():
    store = NativeOrderedCaptureStore()
    prepared = _prepared()
    wrong_digest = PreparedNativeArtifactLineage(
        {**prepared.summary, "capture_ref": "native_ordered_capture:" + "0" * 64},
        prepared.ordered_records,
    )
    with pytest.raises(NativeCaptureStoreError, match="integrity_invalid"):
        _remember(store, wrong_digest)

    reversed_records = PreparedNativeArtifactLineage(
        prepared.summary, tuple(reversed(prepared.ordered_records)),
    )
    with pytest.raises(NativeCaptureStoreError, match="order_invalid"):
        _remember(store, reversed_records)

    wrong_candidate_ref = PreparedNativeArtifactLineage(
        {
            **prepared.summary,
            "candidates": [
                {
                    **prepared.summary["candidates"][0],
                    "artifact_ref": "derived_artifact:" + "0" * 64,
                }
            ],
        },
        prepared.ordered_records,
    )
    with pytest.raises(NativeCaptureStoreError, match="integrity_invalid"):
        _remember(store, wrong_candidate_ref)


def test_skipped_truncated_or_out_of_scope_capture_never_enters_handoff():
    store = NativeOrderedCaptureStore()
    source, peer = _records()
    source[0]["response_body_truncated"] = True
    truncated = _prepared(source=source, peer=peer)
    assert truncated.summary["reason_code"] == "capture_truncated"
    assert not _remember(store, truncated)

    source, peer = _records()
    excluded = _prepared(
        source=source,
        peer=peer,
        scope_filter=lambda url: not url.endswith("/api/invites"),
    )
    assert excluded.summary["reason_code"] == "complete_in_scope_pair_unavailable"
    assert not _remember(store, excluded)

    prepared = _prepared()
    out_of_origin = dict(prepared.ordered_records[1])
    out_of_origin["url"] = "https://other.example.test/api/invites/accept"
    forged = PreparedNativeArtifactLineage(
        prepared.summary, (prepared.ordered_records[0], out_of_origin),
    )
    with pytest.raises(NativeCaptureStoreError, match="scope_or_truncation_invalid"):
        _remember(store, forged)


def test_capture_operation_claim_serializes_experiment_and_discard():
    store = NativeOrderedCaptureStore()
    prepared = _prepared()
    capture_ref = prepared.summary["capture_ref"]
    envelope_id = "a" * 32
    signature = "b" * 64
    assert store.remember(
        prepared,
        target_origin=ORIGIN,
        source_persona_id="owner",
        peer_persona_id="member",
        envelope_id=envelope_id,
        envelope_signature=signature,
        source_session_id="owner-session",
        peer_session_id="member-session",
    )

    operation_token = store.claim_operation(capture_ref)
    with pytest.raises(NativeCaptureStoreError, match="operation_in_flight"):
        store.claim_operation(capture_ref)
    with pytest.raises(NativeCaptureStoreError, match="operation_in_flight"):
        store.remember(
            prepared,
            target_origin=ORIGIN,
            source_persona_id="owner",
            peer_persona_id="member",
            envelope_id=envelope_id,
            envelope_signature=signature,
            source_session_id="owner-session",
            peer_session_id="member-session",
        )
    with pytest.raises(NativeCaptureStoreError, match="claim_invalid"):
        store.discard(
            capture_ref, operation_token="wrong",
            expected_target_origin=ORIGIN,
            expected_source_persona_id="owner",
            expected_peer_persona_id="member",
            expected_envelope_id=envelope_id,
            expected_envelope_signature=signature,
            expected_source_session_id="owner-session",
            expected_peer_session_id="member-session",
        )
    store.discard(
        capture_ref, operation_token=operation_token,
        expected_target_origin=ORIGIN,
        expected_source_persona_id="owner",
        expected_peer_persona_id="member",
        expected_envelope_id=envelope_id,
        expected_envelope_signature=signature,
        expected_source_session_id="owner-session",
        expected_peer_session_id="member-session",
    )
    store.release_operation(capture_ref, operation_token)
    with pytest.raises(NativeCaptureStoreError, match="unavailable"):
        store.claim_operation(capture_ref)
