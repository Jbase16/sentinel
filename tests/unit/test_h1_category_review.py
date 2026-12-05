"""A signed decision may release one exact finding, never a whole H1 session."""

from __future__ import annotations

import copy
import hashlib
import json
import sqlite3
import time
from types import SimpleNamespace

import pytest
from fastapi import HTTPException, Response

from core.behavior.receipts import BehavioralReceiptStore
from core.bounty.h1_client import (
    H1ProgramSnapshot, H1ScopeDTO, H1ScopeElement, H1ScopeExclusion,
    H1ScopeExclusionsSnapshot, HackerOneClient,
)
from core.bounty.h1_report_review import require_h1_report_review_clear
from core.data.migrations import MigrationRunner
from core.epistemic import ledger as ledger_module
from core.epistemic.ledger import EvidenceLedger
from core.foundry import authorization as foundry_authorization
from core.reporting.submission_candidate import (
    render_submission_candidate, resolve_submission_candidate,
)
from core.server.routers import derived_artifact as derived_route
from core.server.routers import derived_artifact_one_use as one_use_route
from core.server.routers import h1_category_review as review_route
from core.server.routers import scans
from core.verify import workbench as workbench_module
from core.verify.workbench import CandidateWorkbenchStore
from tests.unit.test_h1_derived_canonical_integration import _reviewed_twin
from tests.unit.test_derived_artifact_one_use_route_integration import (
    _harness as _one_use_harness,
)


@pytest.mark.asyncio
async def test_migration_preserves_existing_held_review_and_adds_append_only_table(
    tmp_path, monkeypatch,
):
    path = tmp_path / "pre-category-review.db"
    old_review = {
        "schema_version": 1, "source": "h1_active_scope",
        "review_digest": "a" * 64, "report_prohibitions_count": 1,
        "report_hold": True, "automatic_report_eligible": False,
        "automatic_submission_eligible": False,
    }
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE schema_version "
            "(version INTEGER PRIMARY KEY, applied_at TEXT, description TEXT)"
        )
        conn.execute("INSERT INTO schema_version(version) VALUES (7)")
        conn.execute(
            "CREATE TABLE sessions (id TEXT PRIMARY KEY, target TEXT, h1_report_review TEXT)"
        )
        conn.execute(
            "INSERT INTO sessions (id, target, h1_report_review) VALUES (?, ?, ?)",
            ("old-held-session", "https://example.test", json.dumps(old_review)),
        )
    await MigrationRunner(str(path), enable_backups=False).run_migrations()
    with sqlite3.connect(path) as conn:
        assert json.loads(conn.execute(
            "SELECT h1_report_review FROM sessions WHERE id = ?",
            ("old-held-session",),
        ).fetchone()[0]) == old_review
        assert conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
            ("h1_report_category_reviews",),
        ).fetchone() == ("h1_report_category_reviews",)
    from core.bounty import h1_report_review

    monkeypatch.setattr(
        h1_report_review, "get_config",
        lambda: SimpleNamespace(storage=SimpleNamespace(db_path=path)),
    )
    with pytest.raises(ValueError, match="report prohibitions require review"):
        require_h1_report_review_clear(
            "old-held-session", expected_review_digest="a" * 64,
        )


async def _finding(tmp_path, monkeypatch):
    harness, request, snapshot, database, config = await _reviewed_twin(
        tmp_path, monkeypatch, vulnerable=True, category_exclusion=True,
    )
    # The local ASGI twin uses HTTP; production H1 attribution requires HTTPS.
    monkeypatch.setattr(
        derived_route, "required_per_request_header", lambda *_args, **_kwargs: None,
    )
    response = await derived_route.run_derived_artifact_experiment_endpoint(
        request, _=True,
    )
    promotion = response["canonical_promotion"]
    assert promotion["state"] == "promoted"
    receipts = BehavioralReceiptStore(root=tmp_path / "production-receipts")
    read_model = EvidenceLedger(config, receipt_store=receipts).session_read_model(
        promotion["assessment_session_id"]
    )
    def read_canonical(session_id):
        return EvidenceLedger(config, receipt_store=receipts).session_read_model(
            session_id
        )

    monkeypatch.setattr(review_route, "load_canonical_session_read_model", read_canonical)
    monkeypatch.setattr(ledger_module, "load_canonical_session_read_model", read_canonical)
    store = CandidateWorkbenchStore(
        tmp_path / "workbenches", config=config, receipt_store=receipts,
    )
    monkeypatch.setattr(
        workbench_module, "CandidateWorkbenchStore", lambda *args, **kwargs: store,
    )
    return harness, request, snapshot, database, config, promotion, read_model, store


def _review_request(promotion, *, applicability="inapplicable"):
    return review_route.H1CategoryReviewProposalRequest(
        session_id=promotion["assessment_session_id"],
        finding_id=promotion["canonical_finding_id"],
        h1_program_handle="pilot",
        decisions=[{
            "exclusion_id": "1332", "applicability": applicability,
            "reason": "This confirmed stale export effect does not bypass a subscription.",
        }],
    )


def _operator_envelope(
    monkeypatch, request, review_ref, *, identity=None, envelope_id="e" * 32,
):
    original_get = foundry_authorization.get_envelope
    original = original_get(request.reviewed_profile_envelope_id)
    operator = copy.deepcopy(original)
    operator.envelope_id = envelope_id
    operator.created_at = time.time()
    operator.expires_at = operator.created_at + 3600
    operator.allowed_workflows = [review_ref]
    if identity is not None:
        operator.researcher_identity = identity
    operator.sign()

    def get_envelope(envelope_id):
        return operator if envelope_id == operator.envelope_id else original_get(envelope_id)

    monkeypatch.setattr(foundry_authorization, "get_envelope", get_envelope)
    monkeypatch.setattr(review_route, "get_envelope", get_envelope)
    return operator


@pytest.mark.asyncio
async def test_signed_inapplicable_category_releases_only_matching_finding_draft(
    tmp_path, monkeypatch,
):
    harness, request, snapshot, database, config, promotion, read_model, store = (
        await _finding(tmp_path, monkeypatch)
    )
    try:
        finding_id = promotion["canonical_finding_id"]
        with pytest.raises(ValueError, match="report prohibitions require review"):
            resolve_submission_candidate(
                read_model, finding_id=finding_id, workbench_store=store,
            )
        before_report = await scans.get_session_bounty_report(
            promotion["assessment_session_id"], platform="hackerone",
        )
        assert before_report["count"] == 0
        assert before_report["triage"]["hold"] == 1
        monkeypatch.setattr(review_route, "get_envelope", foundry_authorization.get_envelope)
        proposed = await review_route.propose_h1_category_review(
            _review_request(promotion), Response(), _=True,
        )
        assert proposed["report_hold_if_recorded"] is False
        assert proposed["decisions"][0]["category"] == "Subscription model bypass"
        assert proposed["review_digest"] == snapshot.review_digest
        assert proposed["target_origin"] == request.target_origin
        assert proposed["h1_program_handle"] == "pilot"
        assert proposed["required_authorization_basis_marker"] == (
            snapshot.required_basis_marker
        )
        operator = _operator_envelope(monkeypatch, request, proposed["review_ref"])
        committed = await review_route.record_h1_category_review(
            review_route.H1CategoryReviewCommitRequest(
                **_review_request(promotion).model_dump(),
                review_ref=proposed["review_ref"],
                operator_envelope_id=operator.envelope_id,
            ),
            Response(), _=True,
        )
        assert committed["report_hold"] is False
        assert resolve_submission_candidate(
            read_model, finding_id=finding_id, workbench_store=store,
        ).finding_id == finding_id
        after_report = await scans.get_session_bounty_report(
            promotion["assessment_session_id"], platform="hackerone",
        )
        assert after_report["count"] == 1, after_report["triage"]
        finding = read_model.findings[0]
        with pytest.raises(ValueError, match="report prohibitions require review"):
            require_h1_report_review_clear(
                promotion["assessment_session_id"],
                expected_review_digest=snapshot.review_digest,
                finding_id="find-" + "0" * 64,
                finding_commitment=finding.commitment,
                original_envelope_id=request.reviewed_profile_envelope_id,
            )
        with pytest.raises(ValueError, match="category review is invalid"):
            require_h1_report_review_clear(
                promotion["assessment_session_id"],
                expected_review_digest=snapshot.review_digest,
                finding_id=finding_id,
                finding_commitment="evidence_finding:" + "0" * 64,
                original_envelope_id=request.reviewed_profile_envelope_id,
            )
        with pytest.raises(HTTPException, match="h1_category_review_record_refused"):
            await review_route.record_h1_category_review(
                review_route.H1CategoryReviewCommitRequest(
                    **_review_request(promotion).model_dump(),
                    review_ref=proposed["review_ref"],
                    operator_envelope_id=operator.envelope_id,
                ),
                Response(), _=True,
            )
        # Category review and drafting add no traffic after the 13-request proof.
        assert len(harness.calls) == 13
    finally:
        await database.close()
        await harness.client.aclose()


@pytest.mark.asyncio
async def test_one_use_finding_source_can_receive_exact_category_review(
    tmp_path, monkeypatch,
):
    from core.base import config as config_module
    from core.base.config import SentinelConfig, StorageConfig
    from core.bounty.h1_active_admission import fetch_h1_active_snapshot
    from core.data.db import Database

    config = SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "canonical"))
    monkeypatch.setattr(config_module, "_config", config)
    monkeypatch.setattr(
        "core.data.blackbox.BlackBox.instance",
        lambda: type("QuietBlackBox", (), {"start": lambda self: None})(),
    )
    database = Database()
    monkeypatch.setattr(Database, "instance", staticmethod(lambda: database))
    harness = await _one_use_harness(tmp_path, monkeypatch, vulnerable=True)
    try:
        handle = "pilot"
        policy = "Owned hermetic one-use test"
        monkeypatch.setattr(
            HackerOneClient, "fetch_program_via_api",
            lambda _self, _handle: H1ProgramSnapshot(
                handle, policy, "open", hashlib.sha256(policy.encode()).hexdigest(),
            ),
        )
        monkeypatch.setattr(
            HackerOneClient, "fetch_via_api",
            lambda _self, _handle: H1ScopeDTO(
                handle=handle,
                in_scope=[H1ScopeElement("127.0.0.1/32", "CIDR", True, None)],
                out_of_scope=[],
            ),
        )
        monkeypatch.setattr(
            HackerOneClient, "fetch_scope_exclusions_via_api",
            lambda _self, _handle: H1ScopeExclusionsSnapshot(
                handle, (H1ScopeExclusion(
                    "1332", "Subscription model bypass", "Not bounty eligible",
                    None, None,
                ),), "b" * 64,
            ),
        )
        monkeypatch.setattr(
            HackerOneClient, "credential_username", lambda _self: "synthetic",
        )
        request = harness.request
        snapshot = fetch_h1_active_snapshot(
            HackerOneClient(api_username="synthetic", api_token="synthetic"),
            handle=handle, target_url=request.identity_url,
        )
        harness.capture_envelope.researcher_identity = "synthetic"
        harness.capture_envelope.target_handle = handle
        harness.capture_envelope.authorization_basis += (
            " " + snapshot.required_basis_marker
        )
        harness.capture_envelope.sign()
        harness.reviewed_envelope.researcher_identity = "synthetic"
        harness.reviewed_envelope.target_handle = handle
        harness.reviewed_envelope.authorization_basis = (
            harness.capture_envelope.authorization_basis
        )
        harness.reviewed_envelope.sign()
        request = request.model_copy(update={"h1_program_handle": handle})
        original_get = foundry_authorization.get_envelope
        def get_envelope(envelope_id):
            return {
                harness.capture_envelope.envelope_id: harness.capture_envelope,
                harness.reviewed_envelope.envelope_id: harness.reviewed_envelope,
            }.get(envelope_id) or original_get(envelope_id)

        monkeypatch.setattr(foundry_authorization, "get_envelope", get_envelope)
        monkeypatch.setattr(review_route, "get_envelope", get_envelope)
        class NoWaitPacer:
            def __init__(self, *, minimum_interval_seconds):
                assert minimum_interval_seconds >= 0.25

            async def before_request(self):
                pass

        monkeypatch.setattr(one_use_route, "H1RequestPacer", NoWaitPacer)
        from core.wraith.bola_replay import ReplayResponse, SessionBoundReplayResponse

        base_transport = one_use_route.SNDReplayTransport

        class H1IdentityTransport(base_transport):
            async def send_bound(
                self, persona_id, session_id, replay_request, **native_mode,
            ):
                if replay_request.url == request.identity_url:
                    assert session_id == f"native-{persona_id}"
                    assert self.scope_filter(replay_request.url)
                    assert replay_request.method == "GET"
                    assert replay_request.redirect_mode == "manual"
                    assert native_mode.get("provisioned_identity_verification") is True
                    anonymous = native_mode.get("omit_credentials") is True
                    assert replay_request.max_response_chars == (
                        1024 if anonymous else 32_768
                    )
                    harness.calls.append((persona_id, "GET", replay_request.url))
                    email = (
                        "owner@owned.test" if persona_id == "owner"
                        else "bob@owned.test"
                    )
                    return SessionBoundReplayResponse(
                        ReplayResponse(
                            403 if anonymous else 200,
                            "denied" if anonymous else (
                                "<html><dl><dt>Email</dt><dd>"
                                + email + "</dd></dl></html>"
                            ),
                        ),
                        persona_id, session_id,
                        auth_mode=(
                            "provisioned_anonymous_cookie_omit" if anonymous
                            else "provisioned_cookie_only"
                        ),
                    )
                assert native_mode == {}
                return await super().send_bound(
                    persona_id, session_id, replay_request,
                )

        monkeypatch.setattr(one_use_route, "SNDReplayTransport", H1IdentityTransport)
        response = await one_use_route.run_one_use_artifact_endpoint(
            request, _token="test",
        )
        promotion = response["canonical_promotion"]
        assert response["verdict"] == "vulnerable_one_use_replay_effect"
        assert promotion["state"] == "promoted"
        assert len(harness.calls) == 18
        receipts = BehavioralReceiptStore(root=tmp_path / "route-receipts")
        ledger = EvidenceLedger(config, receipt_store=receipts)
        read_model = ledger.session_read_model(promotion["assessment_session_id"])
        finding = read_model.findings[0]
        observation = read_model.observations[0]
        assert finding.id == promotion["canonical_finding_id"]
        assert finding.metadata["finding_class"] == "derived_artifact_one_use_replay_v1"
        assert observation.tool.name == "derived_artifact_one_use_canonical_evidence"
        monkeypatch.setattr(
            review_route, "load_canonical_session_read_model",
            lambda session_id: ledger.session_read_model(session_id),
        )
        review_request = _review_request(promotion)
        store = CandidateWorkbenchStore(
            tmp_path / "workbenches", config=config, receipt_store=receipts,
        )
        with pytest.raises(ValueError, match="report prohibitions require review"):
            resolve_submission_candidate(
                read_model, finding_id=finding.id, workbench_store=store,
            )
        proposed = await review_route.propose_h1_category_review(
            review_request, Response(), _=True,
        )
        assert proposed["finding_id"] == finding.id
        assert proposed["review_digest"] == snapshot.review_digest
        assert proposed["report_hold_if_recorded"] is False
        operator = _operator_envelope(monkeypatch, request, proposed["review_ref"])
        committed = await review_route.record_h1_category_review(
            review_route.H1CategoryReviewCommitRequest(
                **review_request.model_dump(),
                review_ref=proposed["review_ref"],
                operator_envelope_id=operator.envelope_id,
            ), Response(), _=True,
        )
        assert committed["report_hold"] is False
        draft = resolve_submission_candidate(
            read_model, finding_id=finding.id, workbench_store=store,
        )
        rendered = render_submission_candidate(draft)
        assert draft.finding_id == finding.id
        assert harness.plan.marker not in rendered.markdown
        assert len(harness.calls) == 18

        wrong_tool = SimpleNamespace(**vars(observation))
        wrong_tool.tool = SimpleNamespace(name="derived_artifact_canonical_evidence")
        monkeypatch.setattr(
            review_route, "load_canonical_session_read_model",
            lambda _session_id: SimpleNamespace(
                findings=(finding,), observations=(wrong_tool,),
            ),
        )
        with pytest.raises(HTTPException, match="context_unavailable"):
            await review_route.propose_h1_category_review(
                review_request, Response(), _=True,
            )
    finally:
        await database.close()
        await harness.client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize("applicability", ["applicable", "unknown"])
async def test_applicable_or_unknown_decision_stays_held(
    tmp_path, monkeypatch, applicability,
):
    harness, request, _snapshot, database, _config, promotion, read_model, store = (
        await _finding(tmp_path, monkeypatch)
    )
    try:
        monkeypatch.setattr(review_route, "get_envelope", foundry_authorization.get_envelope)
        review_request = _review_request(promotion, applicability=applicability)
        proposed = await review_route.propose_h1_category_review(
            review_request, Response(), _=True,
        )
        assert proposed["report_hold_if_recorded"] is True
        operator = _operator_envelope(monkeypatch, request, proposed["review_ref"])
        committed = await review_route.record_h1_category_review(
            review_route.H1CategoryReviewCommitRequest(
                **review_request.model_dump(), review_ref=proposed["review_ref"],
                operator_envelope_id=operator.envelope_id,
            ), Response(), _=True,
        )
        assert committed["report_hold"] is True
        with pytest.raises(ValueError, match="report prohibitions require review"):
            resolve_submission_candidate(
                read_model, finding_id=promotion["canonical_finding_id"],
                workbench_store=store,
            )
        corrected_request = _review_request(promotion)
        corrected = await review_route.propose_h1_category_review(
            corrected_request, Response(), _=True,
        )
        second_operator = _operator_envelope(
            monkeypatch, request, corrected["review_ref"], envelope_id="d" * 32,
        )
        second = await review_route.record_h1_category_review(
            review_route.H1CategoryReviewCommitRequest(
                **corrected_request.model_dump(), review_ref=corrected["review_ref"],
                operator_envelope_id=second_operator.envelope_id,
            ), Response(), _=True,
        )
        assert second["report_hold"] is False
        assert resolve_submission_candidate(
            read_model, finding_id=promotion["canonical_finding_id"],
            workbench_store=store,
        ).finding_id == promotion["canonical_finding_id"]
    finally:
        await database.close()
        await harness.client.aclose()


@pytest.mark.asyncio
async def test_review_rejects_drift_wrong_signature_and_tampered_stored_decision(
    tmp_path, monkeypatch,
):
    harness, request, snapshot, database, config, promotion, read_model, store = (
        await _finding(tmp_path, monkeypatch)
    )
    try:
        monkeypatch.setattr(review_route, "get_envelope", foundry_authorization.get_envelope)
        review_request = _review_request(promotion)
        proposed = await review_route.propose_h1_category_review(
            review_request, Response(), _=True,
        )
        with pytest.raises(HTTPException, match="context_unavailable"):
            await review_route.propose_h1_category_review(
                review_request.model_copy(update={"decisions": []}),
                Response(), _=True,
            )
        current_program = HackerOneClient.fetch_program_via_api
        monkeypatch.setattr(
            HackerOneClient, "fetch_program_via_api",
            lambda self, handle: H1ProgramSnapshot(
                handle, "Changed H1 policy", "open", "0" * 64,
            ),
        )
        with pytest.raises(HTTPException, match="context_unavailable"):
            await review_route.record_h1_category_review(
                review_route.H1CategoryReviewCommitRequest(
                    **review_request.model_dump(), review_ref=proposed["review_ref"],
                    operator_envelope_id="f" * 32,
                ), Response(), _=True,
            )
        monkeypatch.setattr(HackerOneClient, "fetch_program_via_api", current_program)
        wrong = _operator_envelope(
            monkeypatch, request, proposed["review_ref"], identity="other researcher",
        )
        commit = review_route.H1CategoryReviewCommitRequest(
            **review_request.model_dump(), review_ref=proposed["review_ref"],
            operator_envelope_id=wrong.envelope_id,
        )
        with pytest.raises(HTTPException, match="h1_category_review_record_refused"):
            await review_route.record_h1_category_review(commit, Response(), _=True)

        original_get = foundry_authorization.get_envelope
        base = original_get(request.reviewed_profile_envelope_id)
        proper = copy.deepcopy(base)
        proper.envelope_id = "d" * 32
        proper.created_at = time.time()
        proper.expires_at = proper.created_at + 3600
        proper.allowed_workflows = [proposed["review_ref"]]
        proper.sign()
        monkeypatch.setattr(
            foundry_authorization, "get_envelope",
            lambda envelope_id: proper if envelope_id == proper.envelope_id else original_get(envelope_id),
        )
        monkeypatch.setattr(review_route, "get_envelope", foundry_authorization.get_envelope)
        wrong_ref = commit.model_copy(update={
            "review_ref": "h1_report_category_review:" + "0" * 64,
            "operator_envelope_id": proper.envelope_id,
        })
        with pytest.raises(HTTPException, match="signature_unavailable"):
            await review_route.record_h1_category_review(wrong_ref, Response(), _=True)

        good = commit.model_copy(update={"operator_envelope_id": proper.envelope_id})
        committed = await review_route.record_h1_category_review(
            good, Response(), _=True,
        )
        assert committed["report_hold"] is False
        with sqlite3.connect(config.storage.db_path) as conn:
            row = conn.execute(
                "SELECT id, review_json FROM h1_report_category_reviews "
                "WHERE session_id = ?",
                (promotion["assessment_session_id"],),
            ).fetchone()
            record = json.loads(row[1])
            record["material"]["finding_commitment"] = "evidence_finding:" + "0" * 64
            conn.execute(
                "UPDATE h1_report_category_reviews SET review_json = ? WHERE id = ?",
                (json.dumps(record), row[0]),
            )
        with pytest.raises(ValueError, match="category review is invalid"):
            resolve_submission_candidate(
                read_model, finding_id=promotion["canonical_finding_id"],
                workbench_store=store,
            )
        assert snapshot.review_digest == proposed["review_digest"]
    finally:
        await database.close()
        await harness.client.aclose()
