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
    migration = (
        Path(__file__).parents[2] / "core/data/migrations"
        / "009_add_h1_owned_cleanup_obligations.sql"
    )
    with sqlite3.connect(path) as connection:
        connection.executescript(migration.read_text())

    async def init():
        return None

    return SimpleNamespace(db_path=str(path), init=init)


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
