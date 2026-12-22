"""Durable, non-replayable cleanup reminders for guided H1 captures."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.behavior.receipts import BehavioralReceiptStore
from core.data.h1_owned_cleanup_obligations import (
    H1OwnedCleanupObligationDenied,
    H1OwnedCleanupObligationStore,
)
from core.server.routers import derived_artifact
from tests.unit.test_derived_artifact_router import _harness


GUIDED_SESSION = "h1_guided_artifact_session:" + "a" * 64
CAPTURE = "native_ordered_capture:" + "b" * 64
CANDIDATE = "artifact_lineage_candidate:" + "c" * 64
PROPOSAL = "derived_exemplar_profile_proposal:" + "d" * 64
PROFILE = "derived_experiment_profile:" + "e" * 64
ORIGIN = "https://owned.example.test"


def _database(tmp_path):
    path = tmp_path / "sentinel.db"
    migrations = Path(__file__).parents[2] / "core/data/migrations"
    with sqlite3.connect(path) as connection:
        for name in (
            "009_add_h1_owned_cleanup_obligations.sql",
            "011_add_h1_vulnerable_exemplar_cleanup.sql",
            "012_add_h1_initial_scan_cleanup.sql",
            "013_add_h1_initial_retirement.sql",
        ):
            connection.executescript((migrations / name).read_text())

    async def init():
        return None

    return SimpleNamespace(db_path=str(path), init=init)


def test_vulnerable_cleanup_migration_preserves_existing_obligations(tmp_path):
    path = tmp_path / "upgraded.db"
    migrations = Path(__file__).parents[2] / "core/data/migrations"
    with sqlite3.connect(path) as connection:
        connection.executescript(
            (migrations / "009_add_h1_owned_cleanup_obligations.sql").read_text()
        )
        for suffix, state, receipt in (
            ("a", "open", None),
            ("b", "verified", "behavioral-" + "b" * 64),
        ):
            connection.execute(
                "INSERT INTO h1_owned_cleanup_obligations "
                "(obligation_ref, guided_session_ref, capture_role, "
                "h1_program_handle, target_origin, owner_persona_id, "
                "member_persona_id, h1_review_digest, envelope_id, state, "
                "verified_receipt_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    "h1_owned_cleanup_obligation:" + suffix * 64,
                    "h1_guided_artifact_session:" + suffix * 64,
                    "secure_exemplar", "owned_program", ORIGIN, "owner", "member",
                    "f" * 64, "1" * 32, state, receipt,
                ),
            )
        connection.commit()
        connection.executescript(
            (migrations / "011_add_h1_vulnerable_exemplar_cleanup.sql").read_text()
        )
        rows = connection.execute(
            "SELECT capture_role, state, verified_receipt_id, "
            "verified_exemplar_ref FROM h1_owned_cleanup_obligations ORDER BY id"
        ).fetchall()
        assert rows == [
            ("secure_exemplar", "open", None, None),
            ("secure_exemplar", "verified", "behavioral-" + "b" * 64, None),
        ]
        connection.execute(
            "INSERT INTO h1_owned_cleanup_obligations "
            "(obligation_ref, guided_session_ref, capture_role, "
            "h1_program_handle, target_origin, owner_persona_id, "
            "member_persona_id, h1_review_digest, envelope_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "h1_owned_cleanup_obligation:" + "c" * 64,
                "h1_guided_artifact_session:" + "c" * 64,
                "vulnerable_exemplar", "owned_program", ORIGIN, "owner", "member",
                "f" * 64, "1" * 32,
            ),
        )


def _open_fields(*, guided_session_ref=GUIDED_SESSION, capture_role="fresh_for_experiment", owner="owner"):
    return {
        "guided_session_ref": guided_session_ref,
        "capture_role": capture_role,
        "h1_program_handle": "owned_program",
        "target_origin": ORIGIN,
        "owner_persona_id": owner,
        "member_persona_id": "member",
        "h1_review_digest": "f" * 64,
        "envelope_id": "1" * 32,
    }


def test_open_binding_and_pending_obligation_survive_restart(tmp_path):
    database = _database(tmp_path)
    store = H1OwnedCleanupObligationStore(database=database)

    async def exercise():
        obligation_ref = await store.open_obligation(**_open_fields())
        assert obligation_ref.startswith("h1_owned_cleanup_obligation:")
        assert await store.open_obligation(**_open_fields()) == obligation_ref
        with pytest.raises(H1OwnedCleanupObligationDenied, match="open_binding_changed"):
            await store.open_obligation(**_open_fields(owner="other-owner"))

        restarted = H1OwnedCleanupObligationStore(database=database)
        pending = await restarted.list_pending()
        assert len(pending) == 1
        assert pending[0]["obligation_ref"] == obligation_ref
        assert pending[0]["state"] == "open"
        assert pending[0]["capture_ref"] is None

        await restarted.bind_capture(
            guided_session_ref=GUIDED_SESSION,
            capture_ref=CAPTURE, candidate_id=CANDIDATE,
        )
        await restarted.bind_capture(
            guided_session_ref=GUIDED_SESSION,
            capture_ref=CAPTURE, candidate_id=CANDIDATE,
        )
        with pytest.raises(H1OwnedCleanupObligationDenied, match="capture_binding_changed"):
            await restarted.bind_capture(
                guided_session_ref=GUIDED_SESSION,
                capture_ref="native_ordered_capture:" + "0" * 64,
                candidate_id=CANDIDATE,
            )
        assert await restarted.bind_proposal(
            capture_ref="native_ordered_capture:" + "0" * 64,
            candidate_id=CANDIDATE, proposal_ref=PROPOSAL, profile_ref=PROFILE,
        ) is False
        with pytest.raises(H1OwnedCleanupObligationDenied, match="proposal_binding_changed"):
            await restarted.bind_proposal(
                capture_ref=CAPTURE,
                candidate_id="artifact_lineage_candidate:" + "0" * 64,
                proposal_ref=PROPOSAL, profile_ref=PROFILE,
            )
        assert await restarted.bind_proposal(
            capture_ref=CAPTURE, candidate_id=CANDIDATE,
            proposal_ref=PROPOSAL, profile_ref=PROFILE,
        ) is True
        assert await restarted.bind_proposal(
            capture_ref=CAPTURE, candidate_id=CANDIDATE,
            proposal_ref=PROPOSAL, profile_ref=PROFILE,
        ) is True
        assert await restarted.mark_abandoned_proposal(
            capture_ref=CAPTURE, candidate_id=CANDIDATE,
            proposal_ref=PROPOSAL, profile_ref=PROFILE,
        ) == {"state": "abandoned", "verified_receipt_id": None}

        after_second_restart = H1OwnedCleanupObligationStore(database=database)
        pending = await after_second_restart.list_pending(limit=1)
        assert len(pending) == 1
        assert pending[0]["state"] == "abandoned"
        assert pending[0]["capture_ref"] == CAPTURE
        assert pending[0]["candidate_id"] == CANDIDATE
        assert pending[0]["profile_ref"] == PROFILE
        assert await after_second_restart.list_pending(before_id=pending[0]["id"]) == []

    asyncio.run(exercise())
    persisted = Path(database.db_path).read_bytes()
    assert b"owned_program" in persisted
    assert b"synthetic-private-handle" not in persisted


def test_pre_action_write_failure_is_closed_and_pre_create_cancel_is_honest(tmp_path):
    database = _database(tmp_path)
    store = H1OwnedCleanupObligationStore(database=database)

    async def exercise():
        assert await store.mark_abandoned_guided(
            guided_session_ref=GUIDED_SESSION,
        ) == {"state": "not_opened", "verified_receipt_id": None}
        with pytest.raises(H1OwnedCleanupObligationDenied, match="receipt_invalid"):
            await store.close_verified(
                capture_ref=CAPTURE, candidate_id=CANDIDATE,
                receipt_id="not-a-receipt",
            )
        assert await store.close_verified(
            capture_ref=CAPTURE, candidate_id=CANDIDATE,
            receipt_id="behavioral-" + "0" * 64,
        ) is False

        class FailingDatabase:
            db_path = database.db_path

            async def init(self):
                raise OSError("database unavailable")

        failed = H1OwnedCleanupObligationStore(database=FailingDatabase())
        with pytest.raises(H1OwnedCleanupObligationDenied, match="persist_failed"):
            await failed.open_obligation(**_open_fields())
        assert await store.list_pending() == []

    asyncio.run(exercise())


def test_secure_original_remains_pending_after_abandonment(tmp_path):
    store = H1OwnedCleanupObligationStore(database=_database(tmp_path))

    async def exercise():
        await store.open_obligation(**_open_fields(capture_role="secure_exemplar"))
        await store.bind_capture(
            guided_session_ref=GUIDED_SESSION,
            capture_ref=CAPTURE, candidate_id=CANDIDATE,
        )
        assert await store.mark_abandoned_guided(
            guided_session_ref=GUIDED_SESSION,
        ) == {"state": "abandoned", "verified_receipt_id": None}
        assert len(await store.list_pending()) == 1
        with pytest.raises(H1OwnedCleanupObligationDenied, match="close_binding_changed"):
            await store.close_verified(
                capture_ref=CAPTURE, candidate_id=CANDIDATE,
                receipt_id="behavioral-" + "0" * 64,
            )

    asyncio.run(exercise())


def test_vulnerable_exemplar_closure_is_durable_and_bound(tmp_path):
    database = _database(tmp_path)
    store = H1OwnedCleanupObligationStore(database=database)
    source = "source_ref:" + "3" * 64
    digest = "capture_set:" + "4" * 64

    async def exercise():
        await store.open_obligation(**_open_fields(capture_role="vulnerable_exemplar"))
        await store.bind_capture(
            guided_session_ref=GUIDED_SESSION,
            capture_ref=CAPTURE, candidate_id=CANDIDATE,
        )
        assert store.verified_exemplar_proof(
            capture_ref=CAPTURE, candidate_id=CANDIDATE,
        ) is None
        with pytest.raises(H1OwnedCleanupObligationDenied, match="source_invalid"):
            await store.close_exemplar_verified(
                capture_ref=CAPTURE, candidate_id=CANDIDATE,
                owner_absence_source_ref="not-a-source", exemplar_digest=digest,
            )
        with pytest.raises(H1OwnedCleanupObligationDenied, match="binding_changed"):
            await store.close_exemplar_verified(
                capture_ref=CAPTURE,
                candidate_id="artifact_lineage_candidate:" + "0" * 64,
                owner_absence_source_ref=source, exemplar_digest=digest,
            )
        proof = await store.close_exemplar_verified(
            capture_ref=CAPTURE, candidate_id=CANDIDATE,
            owner_absence_source_ref=source, exemplar_digest=digest,
        )
        assert proof.startswith("h1_exemplar_cleanup_proof:")
        restarted = H1OwnedCleanupObligationStore(database=database)
        assert restarted.verified_exemplar_proof(
            capture_ref=CAPTURE, candidate_id=CANDIDATE,
        ) == proof
        assert await restarted.close_exemplar_verified(
            capture_ref=CAPTURE, candidate_id=CANDIDATE,
            owner_absence_source_ref=source, exemplar_digest=digest,
        ) == proof
        assert await restarted.list_pending() == []
        with pytest.raises(H1OwnedCleanupObligationDenied, match="binding_changed"):
            await restarted.close_exemplar_verified(
                capture_ref=CAPTURE, candidate_id=CANDIDATE,
                owner_absence_source_ref="source_ref:" + "5" * 64,
                exemplar_digest=digest,
            )

    asyncio.run(exercise())
    with sqlite3.connect(database.db_path) as connection:
        connection.execute(
            "UPDATE h1_owned_cleanup_obligations "
            "SET owner_absence_source_ref = ? WHERE capture_ref = ?",
            ("source_ref:" + "6" * 64, CAPTURE),
        )
    with pytest.raises(H1OwnedCleanupObligationDenied, match="binding_changed"):
        store.verified_exemplar_proof(capture_ref=CAPTURE, candidate_id=CANDIDATE)


def test_exact_persisted_owner_verified_receipt_closes_only_fresh_row(
    tmp_path, monkeypatch,
):
    database = _database(tmp_path)
    receipts = BehavioralReceiptStore(root=tmp_path / "production-receipts")
    store = H1OwnedCleanupObligationStore(database=database, receipt_store=receipts)

    async def exercise():
        harness = await _harness(tmp_path, monkeypatch, independent=True)
        try:
            fields = _open_fields()
            fields["target_origin"] = harness.request.target_origin
            await store.open_obligation(**fields)
            await store.bind_capture(
                guided_session_ref=GUIDED_SESSION,
                capture_ref=harness.request.capture_ref,
                candidate_id=harness.request.candidate_id,
            )
            assert await store.bind_proposal(
                capture_ref=harness.request.capture_ref,
                candidate_id=harness.request.candidate_id,
                proposal_ref=PROPOSAL,
                profile_ref=harness.request.reviewed_profile_ref,
            ) is True
            result = await derived_artifact.run_derived_artifact_experiment_endpoint(
                harness.request, _=True,
            )
            assert result["cleanup_verified"] is True
            with pytest.raises(H1OwnedCleanupObligationDenied, match="close_binding_changed"):
                await store.close_verified(
                    capture_ref=harness.request.capture_ref,
                    candidate_id="artifact_lineage_candidate:" + "0" * 64,
                    receipt_id=result["receipt_id"],
                )
            assert len(await store.list_pending()) == 1
            receipt_path = next((tmp_path / "production-receipts").glob("behavioral-*.json"))
            original_receipt = receipt_path.read_text()
            tampered = json.loads(original_receipt)
            tampered["outcome"]["phase_evidence"]["steps"][8]["status"] = 200
            receipt_path.write_text(json.dumps(tampered))
            with pytest.raises(H1OwnedCleanupObligationDenied, match="receipt_unavailable"):
                await store.close_verified(
                    capture_ref=harness.request.capture_ref,
                    candidate_id=harness.request.candidate_id,
                    receipt_id=result["receipt_id"],
                )
            assert len(await store.list_pending()) == 1
            receipt_path.write_text(original_receipt)
            assert await store.close_verified(
                capture_ref=harness.request.capture_ref,
                candidate_id=harness.request.candidate_id,
                receipt_id=result["receipt_id"],
            ) is True
            assert await store.close_verified(
                capture_ref=harness.request.capture_ref,
                candidate_id=harness.request.candidate_id,
                receipt_id=result["receipt_id"],
            ) is True
            assert await store.list_pending() == []
            assert await store.mark_abandoned_proposal(
                capture_ref=harness.request.capture_ref,
                candidate_id=harness.request.candidate_id,
                proposal_ref=PROPOSAL,
                profile_ref=harness.request.reviewed_profile_ref,
            ) == {"state": "verified", "verified_receipt_id": result["receipt_id"]}
        finally:
            await harness.client.aclose()

    asyncio.run(exercise())


def test_initial_scan_obligation_is_one_attempt_across_restart(tmp_path):
    import uuid

    database = _database(tmp_path)
    scan_id = str(uuid.uuid4())
    fields = {**_open_fields(capture_role="initial_scan_lead"), "source_scan_id": scan_id}
    async def exercise():
        store = H1OwnedCleanupObligationStore(database=database)
        ref = await store.open_obligation(**fields)
        restarted = H1OwnedCleanupObligationStore(database=database)
        row = await restarted.get_for_source_scan(scan_id)
        assert row["obligation_ref"] == ref and row["state"] == "open"
        assert row["source_scan_id"] == scan_id
        assert (await restarted.list_pending())[0]["source_scan_id"] == scan_id
        with pytest.raises(H1OwnedCleanupObligationDenied, match="persist_failed"):
            await restarted.open_obligation(**{
                **fields, "guided_session_ref": "h1_guided_artifact_session:" + "f" * 64,
            })
        await restarted.mark_abandoned_guided(guided_session_ref=GUIDED_SESSION)
        assert (await restarted.get_for_source_scan(scan_id))["state"] == "abandoned"
        with pytest.raises(H1OwnedCleanupObligationDenied, match="open_binding_changed"):
            await restarted.open_obligation(**fields)
        assert await restarted.get_for_source_scan(str(uuid.uuid4())) is None
    asyncio.run(exercise())
    with sqlite3.connect(database.db_path) as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "UPDATE h1_owned_cleanup_obligations SET state='verified', verified_receipt_id=? WHERE source_scan_id=?",
                ("behavioral-" + "c" * 64, scan_id),
            )


@pytest.mark.parametrize("role,scan_id", [
    ("initial_scan_lead", None), ("initial_scan_lead", "not-a-scan"),
    ("secure_exemplar", "8986e4ed-bba2-41fd-9575-0edbe49e01e3"),
])
def test_source_scan_binding_required_only_for_initial_role(tmp_path, role, scan_id):
    store = H1OwnedCleanupObligationStore(database=_database(tmp_path))
    with pytest.raises(H1OwnedCleanupObligationDenied, match="source_scan_invalid"):
        asyncio.run(store.open_obligation(**{
            **_open_fields(capture_role=role), "source_scan_id": scan_id,
        }))


def test_initial_scan_migration_preserves_verified_vulnerable_cleanup(tmp_path):
    path = tmp_path / "upgrade.db"
    migrations = Path(__file__).parents[2] / "core/data/migrations"
    with sqlite3.connect(path) as connection:
        for name in ("009_add_h1_owned_cleanup_obligations.sql", "011_add_h1_vulnerable_exemplar_cleanup.sql"):
            connection.executescript((migrations / name).read_text())
        connection.execute(
            "INSERT INTO h1_owned_cleanup_obligations "
            "(obligation_ref,guided_session_ref,capture_role,h1_program_handle,target_origin,owner_persona_id,member_persona_id,h1_review_digest,envelope_id,state,verified_exemplar_ref,owner_absence_source_ref,exemplar_capture_digest) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("h1_owned_cleanup_obligation:" + "1" * 64, GUIDED_SESSION,
             "vulnerable_exemplar", "owned_program", ORIGIN, "owner", "member", "f" * 64,
             "1" * 32, "verified", "h1_exemplar_cleanup_proof:" + "2" * 64,
             "source_ref:" + "3" * 64, "capture_set:" + "4" * 64),
        )
        connection.commit()
        connection.row_factory = sqlite3.Row
        before = dict(connection.execute("SELECT * FROM h1_owned_cleanup_obligations").fetchone())
        connection.executescript((migrations / "012_add_h1_initial_scan_cleanup.sql").read_text())
        after = dict(connection.execute("SELECT * FROM h1_owned_cleanup_obligations").fetchone())
        assert after.pop("source_scan_id") is None
        assert after == before
