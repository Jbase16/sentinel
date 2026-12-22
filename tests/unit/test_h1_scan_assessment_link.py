"""Durable parent-scan links never impersonate a child's canonical finding."""

from __future__ import annotations

import json
import sqlite3
import stat
import uuid
from dataclasses import replace
from types import SimpleNamespace

import pytest

from core.base import config as config_module
from core.base.config import SentinelConfig, StorageConfig
from core.behavior.receipts import (
    BehavioralExecutionReceipt, BehavioralReceiptContext,
    BehavioralReceiptStore, COMPLETED,
)
from core.bounty import h1_scan_assessment_link as link_module
from core.bounty.h1_scan_assessment_link import (
    H1ScanAssessmentLinkDenied, H1ScanAssessmentLinkStore,
)
from core.data.db import Database


ORIGIN = "https://pilot.example.test"
TARGET = ORIGIN + "/owned/resource"
REVIEW_DIGEST = "a" * 64
MANIFEST_DIGEST = "b" * 64
CANDIDATE_ID = "artifact_lineage_candidate:" + "e" * 64
RECEIPT_ID = "behavioral-" + "c" * 64
FINDING_ID = "find-" + "d" * 64


def _review(digest=REVIEW_DIGEST):
    return {
        "schema_version": 1, "source": "h1_active_scope",
        "review_digest": digest, "report_prohibitions_count": 0,
        "report_hold": False, "automatic_report_eligible": False,
        "automatic_submission_eligible": False,
    }


def _receipt(*, verdict="vulnerable_stale_artifact_effect"):
    context = BehavioralReceiptContext(
        target_ref="behavioral_receipt_target:" + "1" * 64,
        envelope_ref="behavioral_receipt_envelope:" + "2" * 64,
        source_persona_ref="behavioral_receipt_persona:" + "3" * 64,
        peer_persona_ref="behavioral_receipt_persona:" + "4" * 64,
    )
    return BehavioralExecutionReceipt(
        receipt_id=RECEIPT_ID, fingerprint="c" * 64,
        state=COMPLETED, context=context,
        created_at=1.0, updated_at=2.0,
        outcome={
            "kind": "derived_artifact_experiment", "verdict": verdict,
            "cleanup_verified": True, "orphaned_owned_state_possible": False,
            "independent_evidence": {},
        },
    )


async def _setup(tmp_path, monkeypatch, *, parent_review=None):
    config = SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "canonical"))
    monkeypatch.setattr(config_module, "_config", config)
    monkeypatch.setattr(
        "core.data.blackbox.BlackBox.instance",
        lambda: SimpleNamespace(start=lambda: None),
    )
    database = Database()
    parent_id = str(uuid.uuid4())
    child_id = str(uuid.uuid4())
    await database.init()
    await database._save_session_impl({
        "id": parent_id, "target": TARGET, "status": "completed",
        "start_time": "2026-01-01T00:00:00Z", "end_time": "2026-01-01T00:00:01Z",
        "logs": [], "h1_report_review": parent_review or _review(),
    })
    await database.insert_h1_assessment_session(
        session_id=child_id, target_origin=ORIGIN, report_review=_review(),
    )
    receipt = _receipt()
    receipt_store = BehavioralReceiptStore(root=tmp_path / "receipts")
    monkeypatch.setattr(
        receipt_store, "load",
        lambda fingerprint: receipt if fingerprint == "c" * 64 else None,
    )
    def canonical(session_id, *, receipt_store):
        assert receipt_store is store.receipt_store
        return SimpleNamespace(findings=(SimpleNamespace(
            id=FINDING_ID, session_id=session_id,
            metadata={"finding_class": "derived_artifact_stale_effect_v1"},
            active_proof=(SimpleNamespace(receipt_id=RECEIPT_ID),),
        ),))
    store = H1ScanAssessmentLinkStore(
        database=database, receipt_store=receipt_store,
    )
    monkeypatch.setattr(link_module, "load_canonical_session_read_model", canonical)
    return database, config.storage.db_path, store, parent_id, child_id, receipt


def _binding(parent_id, child_id):
    return {
        "parent_scan_id": parent_id,
        "child_assessment_session_id": child_id,
        "lead_manifest_digest": MANIFEST_DIGEST,
        "original_candidate_id": CANDIDATE_ID,
        "effect_receipt_id": RECEIPT_ID,
        "canonical_finding_id": FINDING_ID,
        "h1_review_digest": REVIEW_DIGEST,
        "target_origin": ORIGIN,
    }


@pytest.mark.asyncio
async def test_link_commits_private_immutable_parent_child_relation(
    tmp_path, monkeypatch,
):
    db, path, store, parent, child, _ = await _setup(tmp_path, monkeypatch)
    try:
        link = await store.bind(**_binding(parent, child))
        assert link.parent_scan_id == parent
        assert link.child_assessment_session_id == child
        assert link.effect_receipt_id == RECEIPT_ID
        assert link.link_ref.startswith("h1_scan_assessment_link:")
        assert await store.list_verified(
            parent, admitted_manifest_digests={MANIFEST_DIGEST},
        ) == (link,)
        with sqlite3.connect(path) as connection:
            row = connection.execute(
                "SELECT * FROM h1_scan_assessment_links WHERE parent_scan_id = ?",
                (parent,),
            ).fetchone()
        assert row is not None
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        with pytest.raises(H1ScanAssessmentLinkDenied, match="replayed"):
            await store.bind(**_binding(parent, child))
        assert await store.list_verified(
            parent, admitted_manifest_digests={MANIFEST_DIGEST},
        ) == (link,)
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_link_refuses_wrong_parent_review_before_insert(tmp_path, monkeypatch):
    db, path, store, parent, child, _ = await _setup(
        tmp_path, monkeypatch, parent_review=_review("f" * 64),
    )
    try:
        with pytest.raises(H1ScanAssessmentLinkDenied, match="sessions_changed"):
            await store.bind(**_binding(parent, child))
        with sqlite3.connect(path) as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM h1_scan_assessment_links",
            ).fetchone()[0]
        assert count == 0
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_distinct_candidates_in_one_scan_can_link_distinct_assessments(
    tmp_path, monkeypatch,
):
    db, _, store, parent, child, first_receipt = await _setup(
        tmp_path, monkeypatch,
    )
    second_child = str(uuid.uuid4())
    second_receipt_id = "behavioral-" + "f" * 64
    second_finding_id = "find-" + "f" * 64
    second_receipt = replace(
        first_receipt, receipt_id=second_receipt_id,
        fingerprint="f" * 64,
    )
    try:
        await db.insert_h1_assessment_session(
            session_id=second_child, target_origin=ORIGIN,
            report_review=_review(),
        )
        monkeypatch.setattr(
            store.receipt_store, "load",
            lambda fingerprint: {
                "c" * 64: first_receipt, "f" * 64: second_receipt,
            }.get(fingerprint),
        )
        def canonical(session_id, *, receipt_store):
            assert receipt_store is store.receipt_store
            finding_id, receipt_id = (
                (FINDING_ID, RECEIPT_ID) if session_id == child
                else (second_finding_id, second_receipt_id)
            )
            return SimpleNamespace(findings=(SimpleNamespace(
                id=finding_id, session_id=session_id,
                metadata={"finding_class": "derived_artifact_stale_effect_v1"},
                active_proof=(SimpleNamespace(receipt_id=receipt_id),),
            ),))
        monkeypatch.setattr(
            link_module, "load_canonical_session_read_model", canonical,
        )
        first = await store.bind(**_binding(parent, child))
        second = await store.bind(**{
            **_binding(parent, second_child),
            "original_candidate_id": "artifact_lineage_candidate:" + "f" * 64,
            "effect_receipt_id": second_receipt_id,
            "canonical_finding_id": second_finding_id,
        })
        assert first.link_ref != second.link_ref
        linked = await store.list_verified(
            parent, admitted_manifest_digests={MANIFEST_DIGEST},
        )
        assert {item.link_ref for item in linked} == {
            first.link_ref, second.link_ref,
        }
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_link_refuses_secure_effect_and_missing_canonical_finding(
    tmp_path, monkeypatch,
):
    db, path, store, parent, child, _ = await _setup(tmp_path, monkeypatch)
    try:
        monkeypatch.setattr(
            store.receipt_store, "load", lambda fingerprint: _receipt(
                verdict="secure_revocation_honored"
            ),
        )
        with pytest.raises(H1ScanAssessmentLinkDenied, match="receipt_unavailable"):
            await store.bind(**_binding(parent, child))
        monkeypatch.setattr(
            store.receipt_store, "load", lambda fingerprint: _receipt(),
        )
        monkeypatch.setattr(
            link_module, "load_canonical_session_read_model",
            lambda session_id, *, receipt_store: SimpleNamespace(findings=()),
        )
        with pytest.raises(H1ScanAssessmentLinkDenied, match="finding_unavailable"):
            await store.bind(**_binding(parent, child))
        with sqlite3.connect(path) as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM h1_scan_assessment_links",
            ).fetchone()[0]
        assert count == 0
    finally:
        await db.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("tamper", [
    "parent_review", "child_target", "link_ref", "receipt_digest",
    "manifest_admission", "receipt_content",
])
async def test_read_refuses_changed_link_or_proof(tmp_path, monkeypatch, tamper):
    db, path, store, parent, child, _ = await _setup(tmp_path, monkeypatch)
    try:
        await store.bind(**_binding(parent, child))
        admitted = {MANIFEST_DIGEST}
        if tamper == "manifest_admission":
            admitted = {"e" * 64}
        elif tamper == "receipt_content":
            changed = _receipt()
            changed.outcome["independent_evidence"]["changed"] = True
            monkeypatch.setattr(store.receipt_store, "load", lambda fingerprint: changed)
        else:
            with sqlite3.connect(path) as connection:
                if tamper == "parent_review":
                    connection.execute(
                        "UPDATE sessions SET h1_report_review = ? WHERE id = ?",
                        (json.dumps(_review("e" * 64)), parent),
                    )
                elif tamper == "child_target":
                    connection.execute(
                        "UPDATE sessions SET target = ? WHERE id = ?",
                        ("https://wrong.example.test", child),
                    )
                elif tamper == "link_ref":
                    connection.execute(
                        "UPDATE h1_scan_assessment_links SET link_ref = ?",
                        ("h1_scan_assessment_link:" + "f" * 64,),
                    )
                elif tamper == "receipt_digest":
                    connection.execute(
                        "UPDATE h1_scan_assessment_links "
                        "SET effect_receipt_digest = ?",
                        ("h1_scan_assessment_receipt:" + "f" * 64,),
                    )
        with pytest.raises(H1ScanAssessmentLinkDenied):
            await store.list_verified(
                parent, admitted_manifest_digests=admitted,
            )
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_saved_child_session_resolves_immutable_parent_relation(tmp_path, monkeypatch):
    db, _, store, parent, child, _ = await _setup(tmp_path, monkeypatch)
    try:
        assert (await db.get_session(parent))["h1_parent_scan_id"] is None
        assert (await db.get_session(child))["h1_parent_scan_id"] is None
        await store.bind(**_binding(parent, child))
        assert (await db.get_session(child))["h1_parent_scan_id"] == parent
        assert (await db.get_session(parent))["h1_parent_scan_id"] is None
        assert await db.get_session(str(uuid.uuid4())) is None
    finally:
        await db.close()
