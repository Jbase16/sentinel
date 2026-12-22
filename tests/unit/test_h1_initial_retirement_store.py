"""Durable retirement claims, receipt revalidation, and restart reconciliation."""

from __future__ import annotations

import asyncio
import copy
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    BehavioralReceiptStore, ReceiptStoreError, h1_initial_retirement_receipt_input,
    redacted_outcome, redacted_receipt_context, request_fingerprint,
)
from core.data.h1_owned_cleanup_obligations import (
    H1OwnedCleanupObligationDenied, H1OwnedCleanupObligationStore,
)


SCAN = "8986e4ed-bba2-41fd-9575-0edbe49e01e3"
GUIDED = "h1_guided_artifact_session:" + "a" * 64
CAPTURE = "native_ordered_capture:" + "b" * 64
CANDIDATE = "artifact_lineage_candidate:" + "c" * 64
ORIGIN = "https://owned.example.test"
MANIFEST = "d" * 64
MIGRATIONS = Path(__file__).parents[2] / "core/data/migrations"


def _database(tmp_path, *, upgrade=True):
    path = tmp_path / "sentinel.db"
    names = ["009_add_h1_owned_cleanup_obligations.sql",
             "011_add_h1_vulnerable_exemplar_cleanup.sql",
             "012_add_h1_initial_scan_cleanup.sql"]
    if upgrade:
        names.append("013_add_h1_initial_retirement.sql")
    with sqlite3.connect(path) as connection:
        for name in names:
            connection.executescript((MIGRATIONS / name).read_text())

    async def init():
        return None

    return SimpleNamespace(db_path=str(path), init=init)


def _outcome(obligation_ref):
    return {
        "kind": "h1_initial_retirement", "schema_version": 1,
        "scan_id": SCAN, "manifest_digest": MANIFEST,
        "capture_ref": CAPTURE, "candidate_id": CANDIDATE,
        "cleanup_obligation_ref": obligation_ref,
        "program_handle": "owned_program", "review_digest": "f" * 64,
        "target_origin": ORIGIN, "source_persona_id": "owner", "peer_persona_id": "member",
        "source_session_id": "owner-native-session", "peer_session_id": "member-native-session",
        "original_envelope_id": "1" * 32, "envelope_id": "2" * 32,
        "envelope_signature": "3" * 64, "selection_digest": "4" * 64,
        "resource_ref": "h1_retirement_resource:" + "5" * 64,
        "marker_ref": "h1_retirement_marker:" + "6" * 64,
        "capture_digest": "capture_set:" + "7" * 64,
        "phase_evidence": [
            {"index": index, "actor_ref": stable_hash("world", "owner"),
             "source_ref": "source_ref:" + char * 64, "method": method, "status": status}
            for index, char, method, status in ((0, "8", "GET", 200),
                                               (1, "9", "DELETE", 204),
                                               (2, "a", "GET", 404))
        ],
        "cleanup_verified": True, "finding": None, "finding_confirmed": False,
        "finding_authority": False, "promotion_authority": False,
    }


def _reserve(receipts, outcome):
    fingerprint = request_fingerprint(h1_initial_retirement_receipt_input(outcome))
    reservation = receipts.reserve(fingerprint, context=redacted_receipt_context(
        target_origin=outcome["target_origin"], envelope_id=outcome["envelope_id"],
        source_persona_id=outcome["source_persona_id"], peer_persona_id=outcome["peer_persona_id"],
    ))
    return fingerprint, reservation


async def _opened(tmp_path):
    database = _database(tmp_path)
    receipts = BehavioralReceiptStore(tmp_path / "receipts")
    store = H1OwnedCleanupObligationStore(database=database, receipt_store=receipts)
    ref = await store.open_obligation(
        guided_session_ref=GUIDED, capture_role="initial_scan_lead", source_scan_id=SCAN,
        h1_program_handle="owned_program", target_origin=ORIGIN,
        owner_persona_id="owner", member_persona_id="member", h1_review_digest="f" * 64,
        envelope_id="1" * 32,
    )
    await store.bind_capture(guided_session_ref=GUIDED, capture_ref=CAPTURE, candidate_id=CANDIDATE)
    outcome = _outcome(ref)
    fingerprint, reservation = _reserve(receipts, outcome)
    return database, receipts, store, outcome, fingerprint, reservation


async def _claim(store, reservation):
    return await store.claim_initial_retirement(
        source_scan_id=SCAN, capture_ref=CAPTURE, candidate_id=CANDIDATE,
        receipt_id=reservation.receipt.receipt_id, manifest_digest=MANIFEST,
    )


def test_retirement_claim_survives_restart_and_blocks_new_envelope(tmp_path):
    async def exercise():
        database, receipts, store, outcome, _, reservation = await _opened(tmp_path)
        assert await _claim(store, reservation) is True
        restarted = H1OwnedCleanupObligationStore(database=database, receipt_store=receipts)
        assert await _claim(restarted, reservation) is False
        assert await restarted.verified_initial_cleanup_proof(SCAN) is None
        outcome["envelope_id"] = "4" * 32
        _, another = _reserve(receipts, outcome)
        with pytest.raises(H1OwnedCleanupObligationDenied, match="retirement_claim_changed"):
            await _claim(restarted, another)
        row = await restarted.get_for_source_scan(SCAN)
        assert row["retirement_receipt_id"] == reservation.receipt.receipt_id
        with pytest.raises(H1OwnedCleanupObligationDenied, match="retirement_receipt_binding_changed"):
            await restarted.close_initial_verified(source_scan_id=SCAN, receipt_id=reservation.receipt.receipt_id)
    asyncio.run(exercise())


def test_concurrent_retirement_claim_has_only_one_winner(tmp_path):
    async def exercise():
        database, receipts, store, _, _, reservation = await _opened(tmp_path)
        second = H1OwnedCleanupObligationStore(database=database, receipt_store=receipts)
        claimed = await asyncio.gather(_claim(store, reservation), _claim(second, reservation))
        assert sorted(claimed) == [False, True]
    asyncio.run(exercise())


@pytest.mark.parametrize("invalid", ["missing", "wrong_context", "original_envelope"])
def test_claim_requires_persisted_receipt_in_fresh_owner_context(tmp_path, invalid):
    async def exercise():
        _, receipts, store, outcome, fingerprint, reservation = await _opened(tmp_path)
        if invalid == "missing":
            (tmp_path / "receipts" / receipts._filename(fingerprint)).unlink()
        else:
            outcome["source_persona_id" if invalid == "wrong_context" else "envelope_id"] = (
                "different-owner" if invalid == "wrong_context" else outcome["original_envelope_id"]
            )
            _, reservation = _reserve(receipts, outcome)
        with pytest.raises(H1OwnedCleanupObligationDenied):
            await _claim(store, reservation)
        assert (await store.get_for_source_scan(SCAN))["retirement_receipt_id"] is None
    asyncio.run(exercise())


def test_completed_retirement_reconciles_after_database_write_failure(tmp_path):
    async def exercise():
        database, receipts, store, outcome, fingerprint, reservation = await _opened(tmp_path)
        assert await _claim(store, reservation)
        receipt = receipts.complete(fingerprint, reservation_token=reservation.reservation_token, outcome=outcome)

        class FailSecondConnection:
            db_path = database.db_path
            calls = 0

            async def init(self):
                self.calls += 1
                if self.calls == 2:
                    raise OSError("write unavailable")

        failed = H1OwnedCleanupObligationStore(database=FailSecondConnection(), receipt_store=receipts)
        with pytest.raises(H1OwnedCleanupObligationDenied, match="persist_failed"):
            await failed.close_initial_verified(source_scan_id=SCAN, receipt_id=receipt.receipt_id)
        assert (await store.get_for_source_scan(SCAN))["state"] == "open"
        assert receipts.load(fingerprint).state == "completed"
        restarted = H1OwnedCleanupObligationStore(database=database, receipt_store=receipts)
        proof = await restarted.close_initial_verified(source_scan_id=SCAN, receipt_id=receipt.receipt_id)
        assert proof["cleanup_verified"] is True
        assert proof["phase_refs"] == [step["source_ref"] for step in outcome["phase_evidence"]]
        assert proof == await restarted.close_initial_verified(source_scan_id=SCAN, receipt_id=receipt.receipt_id)
        assert proof == await restarted.verified_initial_cleanup_proof(SCAN, manifest_digest=MANIFEST)
        assert await _claim(restarted, reservation) is False
        assert await restarted.list_pending() == []
        with pytest.raises(H1OwnedCleanupObligationDenied, match="retirement_binding_changed"):
            await restarted.verified_initial_cleanup_proof(SCAN, manifest_digest="0" * 64)
        assert receipts.load(fingerprint).outcome == outcome
    asyncio.run(exercise())


@pytest.mark.parametrize("mutation", ["phase", "capture", "session", "context", "missing_receipt"])
def test_report_read_revalidates_receipt_after_closure(tmp_path, mutation):
    async def exercise():
        _, receipts, store, outcome, fingerprint, reservation = await _opened(tmp_path)
        await _claim(store, reservation)
        receipt = receipts.complete(fingerprint, reservation_token=reservation.reservation_token, outcome=outcome)
        await store.close_initial_verified(source_scan_id=SCAN, receipt_id=receipt.receipt_id)
        path = tmp_path / "receipts" / receipts._filename(fingerprint)
        payload = json.loads(path.read_text())
        if mutation == "phase":
            payload["outcome"]["phase_evidence"][2]["source_ref"] = "source_ref:" + "0" * 64
        elif mutation == "capture":
            payload["outcome"]["capture_digest"] = "capture_set:" + "0" * 64
        elif mutation == "session":
            payload["outcome"]["source_session_id"] = "different-native-session"
        elif mutation == "context":
            payload["context"]["envelope_ref"] = stable_hash("behavioral_receipt_envelope", "0" * 32)
        if mutation == "missing_receipt":
            path.unlink()
        else:
            path.write_text(json.dumps(payload))
        with pytest.raises(H1OwnedCleanupObligationDenied):
            await store.verified_initial_cleanup_proof(SCAN, manifest_digest=MANIFEST)
    asyncio.run(exercise())


@pytest.mark.parametrize("field,replacement", [
    ("scan_id", "aa6c052e-2666-4d19-b7f8-a9f8837328b4"),
    ("manifest_digest", "0" * 64),
    ("capture_ref", "native_ordered_capture:" + "0" * 64),
    ("candidate_id", "artifact_lineage_candidate:" + "0" * 64),
    ("cleanup_obligation_ref", "h1_owned_cleanup_obligation:" + "0" * 64),
    ("review_digest", "0" * 64), ("source_persona_id", "different-owner"),
    ("peer_persona_id", "different-member"), ("original_envelope_id", "0" * 32),
    ("source_session_id", "different-session"),
])
def test_wrong_binding_cannot_close_claimed_obligation(tmp_path, field, replacement):
    async def exercise():
        _, receipts, store, outcome, fingerprint, reservation = await _opened(tmp_path)
        await _claim(store, reservation)
        outcome[field] = replacement
        if field == "source_persona_id":
            for step in outcome["phase_evidence"]:
                step["actor_ref"] = stable_hash("world", replacement)
        receipts.complete(fingerprint, reservation_token=reservation.reservation_token, outcome=outcome)
        with pytest.raises(H1OwnedCleanupObligationDenied, match="retirement_receipt_binding_changed"):
            await store.close_initial_verified(source_scan_id=SCAN, receipt_id=reservation.receipt.receipt_id)
        assert (await store.get_for_source_scan(SCAN))["state"] == "open"
    asyncio.run(exercise())


@pytest.mark.parametrize("mutation", ["authority", "raw_url", "same_envelope", "same_session",
                                      "same_source", "member_actor", "wrong_status", "wrong_order"])
def test_retirement_outcome_is_strict_inert_and_content_free(mutation):
    outcome = _outcome("h1_owned_cleanup_obligation:" + "e" * 64)
    assert redacted_outcome(outcome) == outcome
    changed = copy.deepcopy(outcome)
    if mutation == "authority":
        changed["finding_authority"] = True
    elif mutation == "raw_url":
        changed["resource_url"] = ORIGIN + "/private-owned-resource"
    elif mutation == "same_envelope":
        changed["envelope_id"] = changed["original_envelope_id"]
    elif mutation == "same_session":
        changed["source_session_id"] = changed["peer_session_id"]
    elif mutation == "same_source":
        changed["phase_evidence"][2]["source_ref"] = changed["phase_evidence"][0]["source_ref"]
    elif mutation == "member_actor":
        changed["phase_evidence"][2]["actor_ref"] = stable_hash("world", "member")
    elif mutation == "wrong_status":
        changed["phase_evidence"][2]["status"] = 403
    elif mutation == "wrong_order":
        changed["phase_evidence"].reverse()
    with pytest.raises(ReceiptStoreError):
        redacted_outcome(changed)


def test_migration_preserves_every_v12_row_and_rejects_unclaimed_initial_closure(tmp_path):
    database = _database(tmp_path, upgrade=False)
    with sqlite3.connect(database.db_path) as connection:
        for index, role, state in (
            (1, "secure_exemplar", "open"), (2, "vulnerable_exemplar", "verified"),
            (3, "fresh_for_experiment", "verified"), (4, "initial_scan_lead", "abandoned"),
        ):
            connection.execute(
                "INSERT INTO h1_owned_cleanup_obligations "
                "(obligation_ref,guided_session_ref,capture_role,source_scan_id,h1_program_handle,"
                "target_origin,owner_persona_id,member_persona_id,h1_review_digest,envelope_id,state,"
                "verified_receipt_id,verified_exemplar_ref,owner_absence_source_ref,exemplar_capture_digest) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (f"obligation-{index}", f"guided-{index}", role, SCAN if index == 4 else None,
                 "owned_program", ORIGIN, "owner", "member", "f" * 64, "1" * 32, state,
                 "behavioral-" + "b" * 64 if index == 3 else None,
                 "h1_exemplar_cleanup_proof:" + "e" * 64 if index == 2 else None,
                 "source_ref:" + "c" * 64 if index == 2 else None,
                 "capture_set:" + "d" * 64 if index == 2 else None),
            )
        connection.commit()
        connection.row_factory = sqlite3.Row
        before = [dict(row) for row in connection.execute("SELECT * FROM h1_owned_cleanup_obligations ORDER BY id")]
        connection.executescript((MIGRATIONS / "013_add_h1_initial_retirement.sql").read_text())
        after = [dict(row) for row in connection.execute("SELECT * FROM h1_owned_cleanup_obligations ORDER BY id")]
        for old, new in zip(before, after, strict=True):
            for key in ("retirement_receipt_id", "retirement_manifest_digest", "retirement_outcome_digest"):
                assert new.pop(key) is None
            assert old == new
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("UPDATE h1_owned_cleanup_obligations SET state='verified', verified_receipt_id=? WHERE source_scan_id=?",
                               ("behavioral-" + "a" * 64, SCAN))
