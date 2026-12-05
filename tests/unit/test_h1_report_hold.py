"""A reviewed H1 report prohibition holds every report platform's draft route."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
from types import SimpleNamespace

import pytest

from core.identity.scanner_adapter import scan_admission_binding
from core.reporting.submission_candidate import resolve_submission_candidate
from core.server.routers import scans
from core.server.state import ApplicationState
from tests.unit.test_ocb_s19_candidate_assembly import (
    _assert_four_refuse,
    _deny_target_requests,
    _family_d,
    _family_r,
    _verify_shell,
    _wire_surfaces,
)


def _review_record(digest: str, *, prohibited: bool = False) -> dict:
    return {
        "schema_version": 1,
        "source": "h1_active_scope",
        "review_digest": digest,
        "report_prohibitions_count": int(prohibited),
        "report_hold": prohibited,
        "automatic_report_eligible": False,
        "automatic_submission_eligible": False,
    }


def _write_review(db_path, session_id: str, review: dict | None) -> None:
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, h1_report_review TEXT)")
        conn.execute(
            "INSERT INTO sessions (id, h1_report_review) VALUES (?, ?) "
            "ON CONFLICT(id) DO UPDATE SET h1_report_review=excluded.h1_report_review",
            (session_id, json.dumps(review) if review is not None else None),
        )


def test_scan_admission_binding_carries_exact_h1_review_digest():
    material = {
        "session_id": "h1-reviewed-scan",
        "target": "https://app.example.test/path",
        "request_material": {"mode": "standard"},
        "policy_material": {"scope": "approved"},
    }
    ordinary_id, ordinary_ref = scan_admission_binding(**material)
    assert ordinary_id.startswith("scan_admission:")
    assert ordinary_ref == f"authorization_envelope:{ordinary_id.rsplit(':', 1)[-1]}"

    digest = "a" * 64
    reviewed_id, reviewed_ref = scan_admission_binding(
        **material, h1_active_review_digest=digest,
    )
    assert reviewed_id.startswith(f"h1_active_review_sha256:{digest}:")
    assert reviewed_ref == (
        f"authorization_envelope:{hashlib.sha256(reviewed_id.encode()).hexdigest()}"
    )
    assert reviewed_id != ordinary_id
    with pytest.raises(ValueError, match="review digest is invalid"):
        scan_admission_binding(**material, h1_active_review_digest="A" * 64)


def test_canonical_h1_scan_marker_requires_matching_durable_review(tmp_path, monkeypatch):
    from core.ghost import identity_adapter

    digest = "a" * 64
    marker_id, marker_ref = scan_admission_binding(
        session_id="ocb-s19-captured-proof",
        target="https://app.example.test",
        request_material={"mode": "standard"},
        policy_material={"scope": "approved"},
        h1_active_review_digest=digest,
    )
    monkeypatch.setattr(
        identity_adapter, "authorization_envelope_binding",
        lambda _envelope, *, target_origin: (marker_id, marker_ref),
    )
    proof = _family_r(tmp_path, monkeypatch)
    read_model = proof.read_model()
    store = proof.store()
    finding_id = read_model.findings[0].id
    db_path = proof.config.storage.db_path

    def draft():
        return resolve_submission_candidate(
            read_model, finding_id=finding_id, workbench_store=store,
        )

    with pytest.raises(ValueError, match="report review is unavailable"):
        draft()
    with sqlite3.connect(db_path):
        pass
    with pytest.raises(ValueError, match="report review is unavailable"):
        draft()
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY, h1_report_review TEXT)")
    with pytest.raises(ValueError, match="report review is unavailable"):
        draft()
    _write_review(db_path, read_model.session_id, None)
    with pytest.raises(ValueError, match="report review is unavailable"):
        draft()
    _write_review(db_path, read_model.session_id, _review_record("b" * 64))
    with pytest.raises(ValueError, match="report review digest mismatch"):
        draft()
    _write_review(db_path, read_model.session_id, _review_record(digest, prohibited=True))
    with pytest.raises(ValueError, match="report prohibitions require review"):
        draft()
    _write_review(db_path, read_model.session_id, _review_record(digest))
    assert draft().finding_id == finding_id


def test_foundry_h1_basis_requires_review_and_retained_signed_authority(tmp_path, monkeypatch):
    from core.foundry import authorization
    from core.ghost.canonical_evidence import GhostCanonicalEvidenceAdapter

    digest = "c" * 64
    envelope_id = "1" * 32
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authorizations"))
    original_record_flow = GhostCanonicalEvidenceAdapter.record_flow

    def reviewed_record_flow(self, flow, *, session_id, envelope):
        envelope.envelope_id = envelope_id
        envelope.authorization_basis += f" h1_active_review_sha256:{digest}"
        authorization.save_envelope(envelope)
        return original_record_flow(self, flow, session_id=session_id, envelope=envelope)

    monkeypatch.setattr(GhostCanonicalEvidenceAdapter, "record_flow", reviewed_record_flow)
    proof = _family_r(tmp_path, monkeypatch)
    read_model = proof.read_model()
    store = proof.store()
    finding_id = read_model.findings[0].id

    def draft():
        return resolve_submission_candidate(
            read_model, finding_id=finding_id, workbench_store=store,
        )

    with pytest.raises(ValueError, match="report review is unavailable"):
        draft()
    _write_review(proof.config.storage.db_path, read_model.session_id, _review_record(digest))
    assert draft().finding_id == finding_id
    (tmp_path / "authorizations" / f"envelope-{envelope_id}.json").unlink()
    with pytest.raises(ValueError, match="Foundry authorization is unavailable"):
        draft()


def test_non_h1_foundry_candidate_retains_signed_authority(tmp_path, monkeypatch):
    from core.foundry import authorization
    from core.ghost.canonical_evidence import GhostCanonicalEvidenceAdapter

    envelope_id = "2" * 32
    monkeypatch.setenv("SENTINELFORGE_AUTHZ_STORE", str(tmp_path / "authorizations"))
    original_record_flow = GhostCanonicalEvidenceAdapter.record_flow

    def retained_record_flow(self, flow, *, session_id, envelope):
        envelope.envelope_id = envelope_id
        authorization.save_envelope(envelope)
        return original_record_flow(self, flow, session_id=session_id, envelope=envelope)

    monkeypatch.setattr(GhostCanonicalEvidenceAdapter, "record_flow", retained_record_flow)
    proof = _family_r(tmp_path, monkeypatch)
    read_model = proof.read_model()
    store = proof.store()
    finding_id = read_model.findings[0].id
    assert resolve_submission_candidate(
        read_model, finding_id=finding_id, workbench_store=store,
    ).finding_id == finding_id


def test_persisted_h1_report_prohibition_holds_candidate_route(tmp_path, monkeypatch):
    proof = _family_r(tmp_path, monkeypatch)
    read_model = proof.read_model()
    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)

    async def get_session(session_id):
        assert session_id == read_model.session_id
        return {
            "target": "https://app.example.test",
            "h1_report_review": {
                "schema_version": 1,
                "source": "h1_active_scope",
                "review_digest": "a" * 64,
                "report_prohibitions_count": 1,
                "report_hold": True,
                "automatic_report_eligible": False,
                "automatic_submission_eligible": False,
            },
        }

    monkeypatch.setattr(scans.Database, "instance", lambda: SimpleNamespace(
        get_session=get_session,
    ))
    from core.epistemic import ledger as ledger_module
    from core.reporting import submission_candidate

    monkeypatch.setattr(
        ledger_module, "load_canonical_session_read_model", lambda _id: read_model,
    )
    monkeypatch.setattr(
        submission_candidate, "resolve_submission_candidate",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("held report must not assemble candidates")
        ),
    )

    for platform in ("hackerone", "bugcrowd", "intigriti"):
        report = asyncio.run(scans.get_session_bounty_report(
            read_model.session_id, platform=platform,
        ))
        assert report["count"] == 0
        assert report["reports"] == []
        assert report["candidate_digests"] == []
        assert report["triage"]["hold"] == len(read_model.findings)
        assert report["triage"]["h1_review_digest"] == "a" * 64
        assert "held" in report["markdown"]


def test_shared_candidate_builder_refuses_durable_h1_report_hold(tmp_path, monkeypatch):
    proof = _family_r(tmp_path, monkeypatch)
    read_model = proof.read_model()
    finding_id = read_model.findings[0].id
    db_path = tmp_path / "h1-review.sqlite3"
    from core.bounty import h1_report_review

    monkeypatch.setattr(
        h1_report_review, "get_config",
        lambda: SimpleNamespace(storage=SimpleNamespace(db_path=db_path)),
    )
    store = proof.store()
    assert resolve_submission_candidate(
        read_model, finding_id=finding_id, workbench_store=store,
    ).finding_id == finding_id


    review = {
        "schema_version": 1,
        "source": "h1_active_scope",
        "review_digest": "a" * 64,
        "report_prohibitions_count": 1,
        "report_hold": True,
        "automatic_report_eligible": False,
        "automatic_submission_eligible": False,
    }
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE sessions (id TEXT PRIMARY KEY, h1_report_review TEXT)")
        conn.execute(
            "INSERT INTO sessions (id, h1_report_review) VALUES (?, ?)",
            (read_model.session_id, json.dumps(review)),
        )
    with pytest.raises(ValueError, match="report prohibitions require review"):
        resolve_submission_candidate(
            read_model, finding_id=finding_id, workbench_store=store,
        )

    review["report_hold"] = False
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE sessions SET h1_report_review = ? WHERE id = ?",
            (json.dumps(review), read_model.session_id),
        )
    with pytest.raises(ValueError, match="report review is invalid"):
        resolve_submission_candidate(
            read_model, finding_id=finding_id, workbench_store=store,
        )

    review["report_prohibitions_count"] = 0
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE sessions SET h1_report_review = ? WHERE id = ?",
            (json.dumps(review), read_model.session_id),
        )
    with pytest.raises(ValueError, match="report review binding is missing"):
        resolve_submission_candidate(
            read_model, finding_id=finding_id, workbench_store=store,
        )


def test_durable_h1_hold_closes_verify_cortex_ai_and_scan_routes(tmp_path, monkeypatch):
    proof = _family_d(tmp_path, monkeypatch)
    origin = _wire_surfaces(proof, monkeypatch)
    _deny_target_requests(monkeypatch)
    verify_session = _verify_shell(proof)
    db_path = proof.config.storage.db_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS sessions "
            "(id TEXT PRIMARY KEY, h1_report_review TEXT)"
        )
        columns = {row[1] for row in conn.execute("PRAGMA table_info(sessions)")}
        if "h1_report_review" not in columns:
            conn.execute("ALTER TABLE sessions ADD COLUMN h1_report_review TEXT")
        conn.execute(
            "INSERT INTO sessions (id, target, start_time, h1_report_review) "
            "VALUES (?, ?, datetime('now'), ?) "
            "ON CONFLICT(id) DO UPDATE SET h1_report_review=excluded.h1_report_review",
            (proof.session_id, origin, json.dumps({
                "schema_version": 1,
                "source": "h1_active_scope",
                "review_digest": "a" * 64,
                "report_prohibitions_count": 1,
                "report_hold": True,
                "automatic_report_eligible": False,
                "automatic_submission_eligible": False,
            })),
        )
    asyncio.run(_assert_four_refuse(proof, verify_session, origin))
