"""Durable behavioral execution receipt tests."""

from __future__ import annotations

import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    ABORTED,
    COMPLETED,
    RESERVED,
    BehavioralReceiptStore,
    BehavioralReceiptContext,
    ReceiptStoreError,
    redacted_graph_bound_prerequisite_denial_response,
    redacted_fresh_owned_boundary_outcome,
    redacted_outcome,
    redacted_compiled_outcome,
    redacted_receipt_context,
    request_fingerprint,
)


def _fingerprint():
    return request_fingerprint({"capture": [{"token": "raw-secret", "id": "object-42"}]})


def _context():
    return redacted_receipt_context(
        target_origin="https://api.example.test",
        envelope_id="env-secret",
        source_persona_id="source-secret",
        peer_persona_id="peer-secret",
    )


def _graph_denial_evidence(graph_receipt_id: str):
    cleanup = {
        "status": "uncertain",
        "cleanup_steps_attempted": 1,
        "cleanup_steps_completed": 1,
        "cleanup_verifications_attempted": 1,
        "cleanup_verifications_completed": 1,
        "ownership_grants_removed": 1,
        "cleanup_evidence_refs": [
            f"graph_bound_cleanup_evidence:{'1' * 64}",
            f"graph_bound_cleanup_evidence:{'2' * 64}",
        ],
        "orphaned_owned_state_possible": True,
    }
    payload = {
        "kind": "graph_bound_prerequisite_execution_denial",
        "status": "denied",
        "graph_receipt_id": graph_receipt_id,
        "reason_code": "graph_bound_runtime_value_extraction_failed",
        "category": "lineage",
        "claim_contract_id": (
            f"graph_bound_execution_claim_contract:{'3' * 64}"
        ),
        "capture_freshness_ref": (
            f"graph_bound_capture_freshness:{'5' * 64}"
        ),
        "plan_id": f"graph_bound_prepared_request_plan:{'4' * 64}",
        "family": "omission",
        "cleanup": cleanup,
        "finding_confirmed": False,
        "promotion_authority": False,
        "finding_authority": False,
        "retry_authority": False,
    }
    return {
        "schema_version": 1,
        "denial_evidence_ref": stable_hash(
            "graph_bound_prerequisite_denial_evidence",
            payload,
        ),
        **payload,
    }


def _response():
    return {
        "status": "completed",
        "plan": {
            "selected_proposal_id": "authorization_proposal:" + "a" * 64,
            "ranked": [{"operation_label": "GetPrivateSecret"}],
        },
        "execution": {
            "status": "completed",
            "legacy_verdict": "BOLA_CONFIRMED",
            "legacy_detail": "peer-private-secret",
            "finding_confirmed": True,
            "requests_attempted": 3,
            "requests_sent": 3,
            "policy_denials": 0,
        },
        "finding": {"evidence": "peer-private-secret"},
        "graphql_resolution": {
            "catalog": {
                "artifacts": 1,
                "artifact_bytes": 200,
                "documents": 1,
                "operation_names": 1,
                "dropped": {"artifacts": 0, "artifact_bytes": 0, "documents": 0},
            },
            "assets": {
                "attempted": 1,
                "fetched": 1,
                "failed": 0,
                "documents_added": 1,
            },
            "source": {
                "resolved_operations": 1,
                "unresolved_operations": 0,
                "ambiguous_operations": 0,
            },
            "peer": {
                "resolved_operations": 1,
                "unresolved_operations": 0,
                "ambiguous_operations": 0,
            },
        },
    }


def _fresh_boundary_response():
    return {
        "status": "completed",
        "plan": {
            "selected_proposal_id": None,
            "selected_experiment_id": "owned_experiment:" + "d" * 64,
            "selected_obligation_id": "security_obligation:" + "e" * 64,
        },
        "execution": {
            "kind": "fresh_owned_boundary",
            "boundary_id": "fresh_owned_boundary:" + "a" * 64,
            "experiment_id": "owned_experiment:" + "d" * 64,
            "lifecycle_id": "owned_lifecycle:" + "b" * 64,
            "terminal_operation_id": "action:" + "8" * 64,
            "peer_experiment_id": "owned_experiment:" + "f" * 64,
            "status": "completed",
            "legacy_verdict": "BOLA_CONFIRMED",
            "legacy_detail": "alice-fresh-secret-marker",
            "finding_confirmed": True,
            "requests_attempted": 7,
            "requests_sent": 7,
            "creates_attempted": 2,
            "creates_completed": 2,
            "proof_legs_attempted": 3,
            "proof_legs_sent": 3,
            "cleanup_steps_attempted": 2,
            "cleanup_steps_completed": 2,
            "policy_denials": 0,
            "orphaned_owned_state_possible": False,
            "provenance_root": "c" * 64,
            "budget_snapshot": {
                "total_requests": 7,
                "cross_object_reads": 1,
                "privilege_mutations": 0,
                "creates": 2,
                "endpoints_touched": 2,
            },
            "error_code": None,
            "fresh_object_id": "note_fresh_secret_7fa9f13a2b4c",
        },
        "finding": {"evidence": "alice-fresh-secret-marker"},
        "finding_confirmed": True,
        "graphql_resolution": _response()["graphql_resolution"],
    }


def test_receipt_reservation_is_atomic_and_owner_only(tmp_path):
    store = BehavioralReceiptStore(tmp_path / "receipts")
    fingerprint = _fingerprint()
    context = _context()

    first = store.reserve(fingerprint, context=context)
    second = store.reserve(fingerprint, context=context)

    assert first.created is True
    assert first.reservation_token is not None
    assert first.receipt.state == RESERVED
    assert second.created is False
    assert second.reservation_token is None
    assert second.receipt.receipt_id == first.receipt.receipt_id
    path = tmp_path / "receipts" / f"behavioral-{fingerprint}.json"
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    encoded = path.read_text()
    for secret in ("raw-secret", "object-42", "env-secret", "source-secret", "peer-secret"):
        assert secret not in encoded


def test_receipt_store_uses_isolated_data_root(monkeypatch, tmp_path):
    monkeypatch.delenv("SENTINELFORGE_BEHAVIOR_RECEIPTS", raising=False)
    monkeypatch.setenv("SENTINEL_DATA_DIR", str(tmp_path))
    assert BehavioralReceiptStore()._root() == tmp_path / "behavioral_receipts"


def test_concurrent_reservations_have_exactly_one_owner(tmp_path):
    root = tmp_path / "receipts"
    fingerprint = _fingerprint()
    barrier = Barrier(8)

    def reserve():
        barrier.wait()
        return BehavioralReceiptStore(root).reserve(fingerprint, context=_context())

    with ThreadPoolExecutor(max_workers=8) as pool:
        reservations = list(pool.map(lambda _index: reserve(), range(8)))

    winners = [reservation for reservation in reservations if reservation.created]
    assert len(winners) == 1
    assert winners[0].reservation_token is not None
    assert all(
        reservation.reservation_token is None
        for reservation in reservations
        if not reservation.created
    )
    loaded = BehavioralReceiptStore(root).load(fingerprint)
    assert loaded is not None
    assert loaded.state == RESERVED


def test_completed_receipt_returns_redacted_cached_outcome(tmp_path):
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = _fingerprint()
    reservation = store.reserve(fingerprint, context=_context())
    assert reservation.reservation_token is not None

    completed = store.complete(
        fingerprint,
        reservation_token=reservation.reservation_token,
        outcome=redacted_outcome(_response()),
    )
    duplicate = store.reserve(fingerprint, context=_context())

    assert completed.state == COMPLETED
    assert duplicate.created is False
    assert duplicate.receipt.outcome["finding"] is None
    assert duplicate.receipt.outcome["finding_confirmed"] is True
    assert duplicate.receipt.outcome["execution"] == {
        "status": "completed",
        "legacy_verdict": "BOLA_CONFIRMED",
        "finding_confirmed": True,
        "requests_attempted": 3,
        "requests_sent": 3,
        "policy_denials": 0,
    }
    assert "peer-private-secret" not in json.dumps(duplicate.receipt.to_dict())
    assert "GetPrivateSecret" not in json.dumps(duplicate.receipt.to_dict())


def test_native_artifact_leads_survive_receipt_replay_without_raw_material(tmp_path):
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = request_fingerprint({"native_pair": "owned-capture"})
    reservation = store.reserve(fingerprint, context=_context())
    response = _response()
    response["native_artifact_lineage"] = {
        "schema_version": 1,
        "mode": "native_ordered_artifact_lineage_shadow_v1",
        "status": "analyzed",
        "reason_code": None,
        "capture_ref": "native_ordered_capture:" + "a" * 64,
        "candidate_count": 1,
        "candidates": [{
            "candidate_id": "artifact_lineage_candidate:" + "b" * 64,
            "artifact_ref": "derived_artifact:" + "c" * 64,
            "dependency_chain_status": "bound",
            "required_source_refs": [
                "source_ref:" + "d" * 64,
                "source_ref:" + "e" * 64,
            ],
            "raw_debug_value": "raw-secret-must-not-persist",
        }],
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
    }
    store.complete(
        fingerprint,
        reservation_token=reservation.reservation_token,
        outcome=redacted_outcome(response),
    )
    replay = store.reserve(fingerprint, context=_context())

    assert replay.created is False
    leads = replay.receipt.outcome["native_artifact_lineage"]
    assert leads["candidate_count"] == 1
    assert leads["candidates"][0]["required_source_refs"] == [
        "source_ref:" + "d" * 64, "source_ref:" + "e" * 64,
    ]
    assert "raw-secret-must-not-persist" not in json.dumps(replay.receipt.to_dict())


def test_native_artifact_receipt_rejects_authority_or_raw_source_ref():
    response = _response()
    summary = {
        "schema_version": 1,
        "mode": "native_ordered_artifact_lineage_shadow_v1",
        "status": "analyzed",
        "reason_code": None,
        "capture_ref": "native_ordered_capture:" + "a" * 64,
        "candidate_count": 1,
        "candidates": [{
            "candidate_id": "artifact_lineage_candidate:" + "b" * 64,
            "artifact_ref": "derived_artifact:" + "c" * 64,
            "dependency_chain_status": "bound",
            "required_source_refs": ["source_ref:" + "d" * 64, "source_ref:" + "e" * 64],
        }],
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
    }
    response["native_artifact_lineage"] = summary
    summary["finding_authority"] = True
    with pytest.raises(ReceiptStoreError, match="native artifact lineage summary"):
        redacted_outcome(response)
    summary["finding_authority"] = False
    summary["candidates"][0]["required_source_refs"][0] = "raw-token"
    with pytest.raises(ReceiptStoreError, match="native artifact lineage candidate"):
        redacted_outcome(response)


def test_read_exploration_receipt_persists_only_bounded_counters(tmp_path):
    response = _response()
    response["read_exploration"] = {
        "status": "completed",
        "pairs_attempted": 1,
        "pairs_completed": 1,
        "requests_attempted": 2,
        "requests_sent": 2,
        "successful_responses": 2,
        "policy_denials": 0,
        "failed_requests": 0,
        "candidates_discovered": 2,
        "selected_after_pair": 1,
        "frontier_exhausted": False,
        "raw_urls": ["https://api.example.test/private/raw-secret"],
    }
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = _fingerprint()
    reservation = store.reserve(fingerprint, context=_context())
    assert reservation.reservation_token is not None

    completed = store.complete(
        fingerprint,
        reservation_token=reservation.reservation_token,
        outcome=redacted_outcome(response),
    )

    assert completed.outcome is not None
    assert completed.outcome["read_exploration"] == {
        "status": "completed",
        "pairs_attempted": 1,
        "pairs_completed": 1,
        "requests_attempted": 2,
        "requests_sent": 2,
        "successful_responses": 2,
        "policy_denials": 0,
        "failed_requests": 0,
        "candidates_discovered": 2,
        "selected_after_pair": 1,
        "frontier_exhausted": False,
    }
    assert "raw-secret" not in json.dumps(completed.to_dict())


def test_fresh_boundary_receipt_is_exact_redacted_and_reloadable(tmp_path):
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = request_fingerprint({"mode": "fresh-boundary", "secret": "raw"})
    reservation = store.reserve(fingerprint, context=_context())
    assert reservation.reservation_token is not None

    outcome = redacted_outcome(_fresh_boundary_response())
    completed = store.complete(
        fingerprint,
        reservation_token=reservation.reservation_token,
        outcome=outcome,
    )
    reloaded = store.load(fingerprint)

    assert completed.outcome == outcome
    assert reloaded is not None
    assert reloaded.outcome == outcome
    assert outcome["kind"] == "fresh_owned_boundary"
    assert outcome["plan"]["selected_obligation_id"].startswith(
        "security_obligation:"
    )
    encoded = json.dumps(completed.to_dict(), sort_keys=True)
    assert "alice-fresh-secret-marker" not in encoded
    assert "note_fresh_secret" not in encoded
    assert "fresh_object_id" not in encoded


def test_fresh_boundary_receipt_rejects_counter_over_fixed_package_bound():
    response = _fresh_boundary_response()
    response["execution"]["creates_attempted"] = 3
    response["execution"]["requests_attempted"] = 8

    with pytest.raises(ReceiptStoreError, match="counters are inconsistent"):
        redacted_fresh_owned_boundary_outcome(response)


def test_aborted_or_reserved_receipt_cannot_refresh_budget(tmp_path):
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = _fingerprint()
    reservation = store.reserve(fingerprint, context=_context())
    assert reservation.reservation_token is not None
    aborted = store.abort(
        fingerprint,
        reservation_token=reservation.reservation_token,
        reason="transport_failure",
    )

    assert aborted.state == ABORTED
    assert store.reserve(fingerprint, context=_context()).created is False
    with pytest.raises(ReceiptStoreError, match="already terminal"):
        store.complete(
            fingerprint,
            reservation_token=reservation.reservation_token,
            outcome=redacted_outcome(_response()),
        )


def test_aborted_receipt_persists_strict_graph_denial_evidence(tmp_path):
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = _fingerprint()
    reservation = store.reserve(fingerprint, context=_context())
    assert reservation.reservation_token is not None
    evidence = _graph_denial_evidence(reservation.receipt.receipt_id)

    aborted = store.abort(
        fingerprint,
        reservation_token=reservation.reservation_token,
        reason="graph_bound_experiment_execution_failed",
        terminal_evidence=evidence,
    )
    reloaded = store.load(fingerprint)

    assert aborted.state == ABORTED
    assert aborted.terminal_evidence == evidence
    assert reloaded is not None
    assert reloaded.terminal_evidence == evidence
    response = redacted_graph_bound_prerequisite_denial_response(
        reloaded,
        reused=False,
    )
    assert response["graph_receipt"] == {
        "receipt_id": reservation.receipt.receipt_id,
        "state": ABORTED,
    }
    assert response["orchestration_receipt"]["state"] == ABORTED
    assert response["reused"] is False
    assert response["denial"]["retry_authority"] is False


def test_graph_denial_evidence_rejects_unredacted_fields(tmp_path):
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = _fingerprint()
    reservation = store.reserve(fingerprint, context=_context())
    assert reservation.reservation_token is not None
    evidence = _graph_denial_evidence(reservation.receipt.receipt_id)
    evidence["raw_response"] = {"exportToken": "must-not-persist"}

    with pytest.raises(
        ReceiptStoreError,
        match="denial evidence fields are invalid",
    ):
        store.abort(
            fingerprint,
            reservation_token=reservation.reservation_token,
            reason="graph_bound_experiment_execution_failed",
            terminal_evidence=evidence,
        )

    loaded = store.load(fingerprint)
    assert loaded is not None
    assert loaded.state == RESERVED
    assert "must-not-persist" not in json.dumps(loaded.to_dict())


def test_only_reserving_process_can_finalize_receipt(tmp_path):
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = _fingerprint()
    reservation = store.reserve(fingerprint, context=_context())
    assert reservation.reservation_token is not None

    with pytest.raises(ReceiptStoreError, match="token mismatch"):
        store.complete(
            fingerprint,
            reservation_token="not-the-reservation-token",
            outcome=redacted_outcome(_response()),
        )

    loaded = store.load(fingerprint)
    assert loaded is not None
    assert loaded.state == RESERVED


def test_corrupt_existing_receipt_fails_closed(tmp_path):
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = _fingerprint()
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / f"behavioral-{fingerprint}.json"
    path.write_text("not-json")
    path.chmod(0o600)

    with pytest.raises(ReceiptStoreError, match="cannot be read safely"):
        store.reserve(fingerprint, context=_context())


def test_receipt_store_rejects_duplicate_json_keys_at_any_depth(tmp_path):
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = _fingerprint()
    store.reserve(fingerprint, context=_context())
    path = tmp_path / f"behavioral-{fingerprint}.json"
    serialized = path.read_text(encoding="utf-8")
    serialized = serialized.replace(
        '"target_ref":',
        '"target_ref":"behavioral_receipt_target:' + "0" * 64 + '","target_ref":',
        1,
    )
    path.write_text(serialized, encoding="utf-8")

    with pytest.raises(ReceiptStoreError, match="cannot be read safely"):
        store.load(fingerprint)


def test_receipt_with_unsafe_permissions_fails_closed(tmp_path):
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = _fingerprint()
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / f"behavioral-{fingerprint}.json"
    path.write_text("{}")
    path.chmod(0o644)

    with pytest.raises(ReceiptStoreError, match="attributes are unsafe"):
        store.reserve(fingerprint, context=_context())


def test_raw_context_cannot_be_constructed_or_persisted():
    with pytest.raises(ReceiptStoreError, match="context is not redacted"):
        BehavioralReceiptContext(
            target_ref="https://api.example.test",
            envelope_ref="secret-envelope",
            source_persona_ref="source-secret",
            peer_persona_ref="peer-secret",
        )


def test_fingerprint_is_deterministic_but_order_sensitive():
    first = request_fingerprint({"records": [{"a": 1}, {"b": 2}]})
    same = request_fingerprint({"records": [{"a": 1}, {"b": 2}]})
    reordered = request_fingerprint({"records": [{"b": 2}, {"a": 1}]})

    assert first == same
    assert first != reordered

    with pytest.raises(ValueError, match="Out of range float values"):
        request_fingerprint({"records": [float("nan")]})


def _compiled_outcome():
    return {
        "sequence_id": "controlled_runtime_sequence:" + "b" * 64,
        "status": "completed",
        "main_steps_attempted": 2,
        "main_steps_completed": 2,
        "cleanup_steps_attempted": 1,
        "cleanup_steps_completed": 1,
        "policy_denials": 0,
        "runtime_values_bound": 2,
        "orphaned_owned_state_possible": False,
        "provenance_root": "c" * 64,
        "budget_snapshot": {
            "total_requests": 3,
            "cross_object_reads": 0,
            "privilege_mutations": 0,
            "creates": 1,
            "endpoints_touched": 2,
        },
        "error_code": None,
        "fresh_id": "note_secret_runtime_id",
    }


def test_compiled_receipt_persists_only_strict_redacted_summary(tmp_path):
    store = BehavioralReceiptStore(tmp_path)
    fingerprint = request_fingerprint({"mode": "compiled", "recipe": "secret"})
    reservation = store.reserve(fingerprint, context=_context())
    assert reservation.reservation_token is not None

    outcome = redacted_compiled_outcome(_compiled_outcome())
    completed = store.complete(
        fingerprint,
        reservation_token=reservation.reservation_token,
        outcome=outcome,
    )

    assert completed.outcome == outcome
    encoded = (tmp_path / f"behavioral-{fingerprint}.json").read_text()
    assert "note_secret_runtime_id" not in encoded
    assert "fresh_id" not in encoded


def test_compiled_receipt_rejects_inconsistent_success_state():
    outcome = _compiled_outcome()
    outcome["orphaned_owned_state_possible"] = True

    with pytest.raises(ReceiptStoreError, match="completed receipt is inconsistent"):
        redacted_compiled_outcome(outcome)


def test_compiled_receipt_rejects_arbitrary_error_text():
    outcome = _compiled_outcome()
    outcome["status"] = "aborted"
    outcome["error_code"] = "runtime_transport_secret_token"

    with pytest.raises(ReceiptStoreError, match="error code is invalid"):
        redacted_compiled_outcome(outcome)


def test_new_receipt_root_creation_fsyncs_each_parent(tmp_path, monkeypatch):
    root = tmp_path / "nested" / "receipts"
    original_fsync = os.fsync
    synchronized_directories: set[tuple[int, int]] = set()

    def recording_fsync(descriptor: int) -> None:
        metadata = os.fstat(descriptor)
        if stat.S_ISDIR(metadata.st_mode):
            synchronized_directories.add((metadata.st_dev, metadata.st_ino))
        original_fsync(descriptor)

    monkeypatch.setattr("core.behavior.receipts.os.fsync", recording_fsync)

    BehavioralReceiptStore(root)._prepare_root()

    expected = {
        (directory.stat().st_dev, directory.stat().st_ino)
        for directory in (tmp_path, root.parent)
    }
    assert expected <= synchronized_directories


def test_missing_receipt_lookup_closes_open_root_descriptor(tmp_path, monkeypatch):
    store = BehavioralReceiptStore(tmp_path)
    store._prepare_root()
    root_descriptor = os.open(tmp_path, store._directory_flags())
    monkeypatch.setattr(
        store,
        "_open_root",
        lambda *, create=True: root_descriptor,
    )

    assert store.load("a" * 64) is None
    with pytest.raises(OSError):
        os.fstat(root_descriptor)
