"""An H1 derived finding needs a durable, current report review first."""

from __future__ import annotations

import json
import sqlite3
from types import SimpleNamespace

import pytest

from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.bounty.h1_client import (
    H1ProgramSnapshot, H1ScopeDTO, H1ScopeElement, H1ScopeExclusion,
    H1ScopeExclusionsSnapshot,
)
from core.bounty.h1_report_review import require_h1_report_review_clear
from core.bounty.h1_derived_assessment_session import (
    H1DerivedAssessmentSessionDenied,
    create_h1_derived_assessment_session,
)
from core.data.db import Database
from core.foundry.authorization import AuthorizationEnvelope
from tests.unit.test_h1_active_admission import (
    HANDLE, ORIGIN, TARGET, _client, _envelope, _exclusions, _program,
)


def _database(tmp_path, monkeypatch):
    path = tmp_path / "assessment.db"
    config = SimpleNamespace(storage=SimpleNamespace(db_path=path))
    monkeypatch.setattr("core.data.db.get_config", lambda: config)
    monkeypatch.setattr(
        "core.data.blackbox.BlackBox.instance",
        lambda: SimpleNamespace(start=lambda: None),
    )
    return Database(), path


def _stored_review(path, session_id):
    with sqlite3.connect(path) as conn:
        row = conn.execute(
            "SELECT target, h1_report_review FROM sessions WHERE id = ?",
            (session_id,),
        ).fetchone()
    return (row[0], json.loads(row[1])) if row is not None else None


@pytest.mark.asyncio
async def test_derived_assessment_commits_current_review_before_return(
    tmp_path, monkeypatch
):
    client = _client(monkeypatch)
    snapshot = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    envelope = _envelope(snapshot.required_basis_marker)
    db, path = _database(tmp_path, monkeypatch)
    session_id = "reviewed-derived-assessment"
    try:
        result = await create_h1_derived_assessment_session(
            session_id=session_id, target_origin=ORIGIN,
            snapshot=snapshot, reviewed_envelope=envelope,
            client=client, database=db,
        )
        assert result.session_id == session_id
        assert result.review_digest == snapshot.review_digest
        assert result.report_hold is False
        assert result.admission.allows(TARGET)
        target, review = _stored_review(path, session_id)
        assert target == ORIGIN
        assert review == {
            "schema_version": 1,
            "source": "h1_active_scope",
            "review_digest": snapshot.review_digest,
            "report_prohibitions_count": 0,
            "report_hold": False,
            "automatic_report_eligible": False,
            "automatic_submission_eligible": False,
        }
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_derived_assessment_rejects_wrong_origin_or_review_before_fetch(
    tmp_path, monkeypatch
):
    client = _client(monkeypatch)
    snapshot = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    db, path = _database(tmp_path, monkeypatch)
    try:
        for origin, envelope in (
            ("https://other.example.test", _envelope(snapshot.required_basis_marker)),
            (ORIGIN, _envelope("wrong-marker")),
        ):
            with pytest.raises(H1DerivedAssessmentSessionDenied):
                await create_h1_derived_assessment_session(
                    session_id="refused-assessment", target_origin=origin,
                    snapshot=snapshot, reviewed_envelope=envelope,
                    client=client, database=db,
                )
        assert not path.exists()
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_derived_assessment_refuses_drift_before_database_write(
    tmp_path, monkeypatch
):
    client = _client(monkeypatch)
    snapshot = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    envelope = _envelope(snapshot.required_basis_marker)
    monkeypatch.setattr(client, "fetch_program_via_api", lambda _handle: _program(policy="Changed"))
    db, path = _database(tmp_path, monkeypatch)
    try:
        with pytest.raises(H1DerivedAssessmentSessionDenied, match="h1_active_review_drift"):
            await create_h1_derived_assessment_session(
                session_id="drifted-assessment", target_origin=ORIGIN,
                snapshot=snapshot, reviewed_envelope=envelope,
                client=client, database=db,
            )
        assert not path.exists()
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_derived_assessment_preserves_report_prohibition_hold(
    tmp_path, monkeypatch
):
    handle = "flickr"
    origin = "https://www.flickr.com"
    client = _client(monkeypatch)
    monkeypatch.setattr(client, "fetch_via_api", lambda _handle: H1ScopeDTO(
        handle=handle,
        in_scope=[H1ScopeElement("*.flickr.com", "WILDCARD", True, None)],
        out_of_scope=[H1ScopeElement(
            "Zero Day Vulnerabilities/Security Upgrades", "OTHER", False, None,
        )],
    ))
    monkeypatch.setattr(
        client, "fetch_program_via_api",
        lambda _handle: H1ProgramSnapshot(handle, "Owned accounts", "open", "a" * 64),
    )
    monkeypatch.setattr(
        client, "fetch_scope_exclusions_via_api",
        lambda _handle: H1ScopeExclusionsSnapshot(handle, (), "b" * 64),
    )
    snapshot = fetch_h1_active_snapshot(
        client, handle=handle, target_url=origin + "/photos/owned",
    )
    envelope = AuthorizationEnvelope(
        envelope_id="b" * 32, researcher_identity="owned researcher",
        target_handle=handle, authorized_origins=[origin],
        authorization_basis=f"Reviewed {snapshot.required_basis_marker}",
        disclosure_attestation=True,
    )
    envelope.sign()
    db, path = _database(tmp_path, monkeypatch)
    try:
        result = await create_h1_derived_assessment_session(
            session_id="held-assessment", target_origin=origin,
            snapshot=snapshot, reviewed_envelope=envelope,
            client=client, database=db,
        )
        assert result.report_hold is True
        _, review = _stored_review(path, "held-assessment")
        assert review["report_prohibitions_count"] == 1
        assert review["report_hold"] is True
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_derived_assessment_category_exclusion_holds_canonical_report(
    tmp_path, monkeypatch
):
    client = _client(monkeypatch, exclusions=_exclusions(H1ScopeExclusion(
        "1332", "Subscription model bypass", "Not bounty eligible", None, None,
    )))
    snapshot = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    db, path = _database(tmp_path, monkeypatch)
    try:
        result = await create_h1_derived_assessment_session(
            session_id="category-held-assessment", target_origin=ORIGIN,
            snapshot=snapshot,
            reviewed_envelope=_envelope(snapshot.required_basis_marker),
            client=client, database=db,
        )
        assert result.admission.allows(TARGET)
        assert result.report_hold is True
        _, review = _stored_review(path, result.session_id)
        assert review["review_digest"] == snapshot.review_digest
        assert review["report_prohibitions_count"] == 1
        assert review["report_hold"] is True
        monkeypatch.setattr(
            "core.bounty.h1_report_review.get_config",
            lambda: SimpleNamespace(storage=SimpleNamespace(db_path=path)),
        )
        with pytest.raises(ValueError, match="report prohibitions require review"):
            require_h1_report_review_clear(
                result.session_id, expected_review_digest=snapshot.review_digest,
            )
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_derived_assessment_collision_cannot_clear_existing_hold(
    tmp_path, monkeypatch
):
    client = _client(monkeypatch)
    snapshot = fetch_h1_active_snapshot(client, handle=HANDLE, target_url=TARGET)
    db, path = _database(tmp_path, monkeypatch)
    held_review = {
        "schema_version": 1, "source": "h1_active_scope",
        "review_digest": "f" * 64, "report_prohibitions_count": 1,
        "report_hold": True, "automatic_report_eligible": False,
        "automatic_submission_eligible": False,
    }
    try:
        await db.insert_h1_assessment_session(
            session_id="colliding-assessment", target_origin=ORIGIN,
            report_review=held_review,
        )
        with pytest.raises(H1DerivedAssessmentSessionDenied, match="collision"):
            await create_h1_derived_assessment_session(
                session_id="colliding-assessment", target_origin=ORIGIN,
                snapshot=snapshot,
                reviewed_envelope=_envelope(snapshot.required_basis_marker),
                client=client, database=db,
            )
        _, review = _stored_review(path, "colliding-assessment")
        assert review == held_review
    finally:
        await db.close()
