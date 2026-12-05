"""The H1 derived route promotes only an admitted, durably reviewed twin effect."""

from __future__ import annotations

import copy
import hashlib
import json
import sqlite3

import pytest
from fastapi import HTTPException, Response

from core.base import config as config_module
from core.base.config import SentinelConfig, StorageConfig
from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.bounty.h1_client import (
    H1ProgramSnapshot, H1ScopeDTO, H1ScopeElement, H1ScopeExclusion,
    H1ScopeExclusionsSnapshot, HackerOneClient,
)
from core.data.db import Database
from core.epistemic.ledger import EvidenceLedger
from core.foundry import authorization as foundry_authorization
from core.reporting.submission_candidate import (
    render_submission_candidate, resolve_submission_candidate,
)
from core.verify.workbench import CandidateWorkbenchStore
from core.behavior.receipts import BehavioralReceiptStore
from core.behavior.derived_artifact_promotion import DerivedArtifactPromotionDenied
from core.bounty.h1_derived_assessment_session import H1DerivedAssessmentSessionDenied
from core.server.routers import derived_artifact as route
from tests.unit.test_derived_artifact_router import _harness


async def _reviewed_twin(
    tmp_path, monkeypatch, *, vulnerable: bool, held: bool = False,
    category_exclusion: bool = False, drift_on_recheck: bool = False,
):
    config = SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "canonical"))
    monkeypatch.setattr(config_module, "_config", config)
    monkeypatch.setattr(
        "core.data.blackbox.BlackBox.instance",
        lambda: type("QuietBlackBox", (), {"start": lambda self: None})(),
    )
    database = Database()
    monkeypatch.setattr(Database, "instance", staticmethod(lambda: database))
    harness = await _harness(
        tmp_path, monkeypatch, vulnerable=vulnerable,
        independent=True, json_identity=True,
    )
    request = harness.request
    handle = "flickr" if held else "pilot"
    program_fetches = {"count": 0}

    def program(_handle):
        assert _handle == handle
        program_fetches["count"] += 1
        policy = (
            "Changed owned twin policy"
            if drift_on_recheck and program_fetches["count"] >= 3
            else "Owned local twin accounts only"
        )
        return H1ProgramSnapshot(
            handle, policy, "open", hashlib.sha256(policy.encode()).hexdigest(),
        )

    def scope(_handle):
        assert _handle == handle
        return H1ScopeDTO(
            handle=handle,
            in_scope=[H1ScopeElement("127.0.0.1/32", "CIDR", True, None)],
            out_of_scope=([
                H1ScopeElement(
                    "Zero Day Vulnerabilities/Security Upgrades",
                    "OTHER", False, None,
                ),
            ] if held else []),
        )

    def exclusions(_handle):
        assert _handle == handle
        return H1ScopeExclusionsSnapshot(
            handle,
            (H1ScopeExclusion(
                "1332", "Subscription model bypass", "Not bounty eligible",
                None, None,
            ),) if category_exclusion else (),
            "b" * 64,
        )

    monkeypatch.setattr(HackerOneClient, "fetch_program_via_api", lambda self, h: program(h))
    monkeypatch.setattr(HackerOneClient, "fetch_via_api", lambda self, h: scope(h))
    monkeypatch.setattr(HackerOneClient, "credential_username", lambda self: "synthetic")
    monkeypatch.setattr(
        HackerOneClient, "fetch_scope_exclusions_via_api",
        lambda self, h: exclusions(h),
    )
    snapshot = fetch_h1_active_snapshot(
        HackerOneClient(api_username="synthetic", api_token="synthetic"),
        handle=handle, target_url=request.identity_url,
    )
    capture_envelope = harness.envelope
    capture_envelope.researcher_identity = "synthetic"
    capture_envelope.target_handle = handle
    capture_envelope.authorization_basis += " " + snapshot.required_basis_marker
    capture_envelope.sign()
    reviewed_envelope = copy.deepcopy(capture_envelope)
    reviewed_envelope.envelope_id = "f" * 32
    reviewed_envelope.allowed_workflows.append(
        f"{route.DERIVED_ARTIFACT_WORKFLOW}:{request.capture_ref}:"
        f"{request.reviewed_profile_ref}"
    )
    reviewed_envelope.sign()
    monkeypatch.setattr(route, "_controlled_origin", lambda _origin: False)

    # This H1 integration fixture uses a local HTTP twin. Keep the policy
    # classifier's URL validation in production while testing the downstream
    # H1 admission and canonical promotion path against that twin.
    def no_required_header(policy, *, target_url):
        assert policy in {
            "Owned local twin accounts only", "Changed owned twin policy",
        }
        assert target_url == request.identity_url
        return None

    monkeypatch.setattr(route, "required_per_request_header", no_required_header)

    def get_envelope(envelope_id):
        return {
            capture_envelope.envelope_id: capture_envelope,
            reviewed_envelope.envelope_id: reviewed_envelope,
        }.get(envelope_id)

    monkeypatch.setattr(route, "get_envelope", get_envelope)
    monkeypatch.setattr(foundry_authorization, "get_envelope", get_envelope)

    class NoWaitPacer:
        def __init__(self, *, minimum_interval_seconds):
            assert minimum_interval_seconds >= 0.25

        async def before_request(self):
            pass

    monkeypatch.setattr(route, "H1RequestPacer", NoWaitPacer)
    reviewed_request = request.model_copy(update={
        "h1_program_handle": handle,
        "reviewed_profile_envelope_id": reviewed_envelope.envelope_id,
        "promote_confirmed_effect": True,
    })
    return harness, reviewed_request, snapshot, database, config


def _stored_reviews(config):
    with sqlite3.connect(config.storage.db_path) as conn:
        return [
            (session_id, target, json.loads(review))
            for session_id, target, review in conn.execute(
                "SELECT id, target, h1_report_review FROM sessions"
            )
        ]


@pytest.mark.asyncio
async def test_confirmed_h1_twin_effect_promotes_and_renders_only_matching_review(
    tmp_path, monkeypatch,
):
    harness, request, snapshot, database, config = await _reviewed_twin(
        tmp_path, monkeypatch, vulnerable=True,
    )
    try:
        response_headers = Response()
        response = await route.run_derived_artifact_experiment_endpoint(
            request, response=response_headers, _=True,
        )
        assert response_headers.headers["Cache-Control"] == "no-store"
        promotion = response["canonical_promotion"]
        assert response["verdict"] == "vulnerable_stale_artifact_effect"
        assert promotion["state"] == "promoted"
        assert len(harness.calls) == 13
        assert _stored_reviews(config) == [(
            promotion["assessment_session_id"], request.target_origin,
            {
                "schema_version": 1,
                "source": "h1_active_scope",
                "review_digest": snapshot.review_digest,
                "report_prohibitions_count": 0,
                "report_hold": False,
                "automatic_report_eligible": False,
                "automatic_submission_eligible": False,
            },
        )]

        receipts = BehavioralReceiptStore(root=tmp_path / "production-receipts")
        read_model = EvidenceLedger(config, receipt_store=receipts).session_read_model(
            promotion["assessment_session_id"]
        )
        assert [finding.id for finding in read_model.findings] == [
            promotion["canonical_finding_id"]
        ]
        store = CandidateWorkbenchStore(
            tmp_path / "workbenches", config=config, receipt_store=receipts,
        )
        draft = resolve_submission_candidate(
            read_model, finding_id=promotion["canonical_finding_id"],
            workbench_store=store,
        )
        rendered = render_submission_candidate(draft)
        assert "Reviewer Validation with Fresh Owned Objects" in rendered.markdown
        assert request.profile.marker not in rendered.markdown

        with sqlite3.connect(config.storage.db_path) as conn:
            conn.execute(
                "UPDATE sessions SET h1_report_review = ? WHERE id = ?",
                (json.dumps({
                    **_stored_reviews(config)[0][2],
                    "review_digest": "0" * 64,
                }), promotion["assessment_session_id"]),
            )
        with pytest.raises(ValueError, match="HackerOne report review digest mismatch"):
            resolve_submission_candidate(
                read_model, finding_id=promotion["canonical_finding_id"],
                workbench_store=store,
            )
    finally:
        await database.close()
        await harness.client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("vulnerable", "drift", "expected"),
    [
        (False, False, "secure_revocation_honored"),
        (True, True, "h1_active_review_drift"),
    ],
)
async def test_h1_twin_secure_or_changed_review_cannot_promote(
    tmp_path, monkeypatch, vulnerable, drift, expected,
):
    harness, request, _snapshot, database, config = await _reviewed_twin(
        tmp_path, monkeypatch, vulnerable=vulnerable,
        drift_on_recheck=drift,
    )
    try:
        if drift:
            response = await route.run_derived_artifact_experiment_endpoint(
                request, _=True,
            )
            assert response["verdict"] == "vulnerable_stale_artifact_effect"
            assert response["receipt_state"] == "completed"
            assert response["receipt_id"].startswith("behavioral-")
            assert response["canonical_promotion"]["state"] == "blocked"
            assert response["canonical_promotion"]["reason"] == expected
            retried = await route.reconcile_derived_artifact_promotion_endpoint(
                route.ReconcileDerivedArtifactPromotionRequest(
                    receipt_id=response["receipt_id"],
                ), Response(), None,
            )
            assert retried["canonical_promotion"]["state"] == "blocked"
            assert retried["target_traffic_sent"] is False
        else:
            response = await route.run_derived_artifact_experiment_endpoint(request, _=True)
            assert response["verdict"] == expected
            assert response["canonical_promotion"]["state"] == "ineligible"
            with pytest.raises(HTTPException, match="h1_promotion_private_witness_unavailable"):
                await route.reconcile_derived_artifact_promotion_endpoint(
                    route.ReconcileDerivedArtifactPromotionRequest(
                        receipt_id=response["receipt_id"],
                    ), Response(), None,
                )
        if config.storage.db_path.exists():
            assert _stored_reviews(config) == []
        assert len(harness.calls) == 13
    finally:
        await database.close()
        await harness.client.aclose()


@pytest.mark.asyncio
async def test_h1_receipt_only_reconciliation_promotes_after_assessment_write_recovers(
    tmp_path, monkeypatch,
):
    harness, request, _snapshot, database, config = await _reviewed_twin(
        tmp_path, monkeypatch, vulnerable=True,
    )
    original = route.create_h1_derived_assessment_session
    calls = {"count": 0}

    async def transient(**kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            raise H1DerivedAssessmentSessionDenied(
                "h1_derived_assessment_persist_failed"
            )
        return await original(**kwargs)

    monkeypatch.setattr(route, "create_h1_derived_assessment_session", transient)
    try:
        first = await route.run_derived_artifact_experiment_endpoint(request, _=True)
        assert first["receipt_state"] == "completed"
        assert first["cleanup_verified"] is True
        assert first["canonical_promotion"] == {
            "state": "blocked",
            "reason": "h1_derived_assessment_persist_failed",
            "reconciliation_route": "/v1/foundry/behavioral-derived-artifact-promotion-reconcile",
        }
        assert len(harness.calls) == 13
        assert _stored_reviews(config) == []

        body = route.ReconcileDerivedArtifactPromotionRequest(
            receipt_id=first["receipt_id"],
        )
        recovered = await route.reconcile_derived_artifact_promotion_endpoint(
            body, Response(), None,
        )
        assert recovered["canonical_promotion"]["state"] == "promoted"
        assert recovered["target_traffic_sent"] is False
        assert len(harness.calls) == 13
        repeated = await route.reconcile_derived_artifact_promotion_endpoint(
            body, Response(), None,
        )
        assert repeated == recovered
        assert len(harness.calls) == 13
        session_id = recovered["canonical_promotion"]["assessment_session_id"]
        assert _stored_reviews(config)[0][0] == session_id
        read_model = EvidenceLedger(
            config, receipt_store=BehavioralReceiptStore(
                root=tmp_path / "production-receipts",
            ),
        ).session_read_model(session_id)
        assert len(read_model.findings) == 1
    finally:
        await database.close()
        await harness.client.aclose()


@pytest.mark.asyncio
async def test_h1_reconciliation_reuses_exact_assessment_after_promotion_failure(
    tmp_path, monkeypatch,
):
    harness, request, _snapshot, database, config = await _reviewed_twin(
        tmp_path, monkeypatch, vulnerable=True,
    )
    original = route.DerivedArtifactPromotionService.promote
    calls = {"count": 0}

    def transient(self, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            raise DerivedArtifactPromotionDenied("synthetic_promotion_write_failed")
        return original(self, **kwargs)

    monkeypatch.setattr(route.DerivedArtifactPromotionService, "promote", transient)
    try:
        first = await route.run_derived_artifact_experiment_endpoint(request, _=True)
        assert first["canonical_promotion"]["state"] == "blocked"
        assert first["canonical_promotion"]["reason"] == "synthetic_promotion_write_failed"
        assert len(_stored_reviews(config)) == 1
        recovered = await route.reconcile_derived_artifact_promotion_endpoint(
            route.ReconcileDerivedArtifactPromotionRequest(
                receipt_id=first["receipt_id"],
            ), Response(), None,
        )
        assert recovered["canonical_promotion"]["state"] == "promoted"
        assert len(_stored_reviews(config)) == 1
        assert len(harness.calls) == 13
    finally:
        await database.close()
        await harness.client.aclose()


@pytest.mark.asyncio
async def test_h1_reconciliation_refuses_wrong_receipt_and_changed_envelope(
    tmp_path, monkeypatch,
):
    harness, request, _snapshot, database, _config = await _reviewed_twin(
        tmp_path, monkeypatch, vulnerable=True,
    )

    async def unavailable(**_kwargs):
        raise H1DerivedAssessmentSessionDenied(
            "h1_derived_assessment_persist_failed"
        )

    monkeypatch.setattr(route, "create_h1_derived_assessment_session", unavailable)
    try:
        first = await route.run_derived_artifact_experiment_endpoint(request, _=True)
        assert first["canonical_promotion"]["state"] == "blocked"
        with pytest.raises(HTTPException, match="h1_promotion_private_witness_unavailable"):
            await route.reconcile_derived_artifact_promotion_endpoint(
                route.ReconcileDerivedArtifactPromotionRequest(
                    receipt_id="behavioral-" + "0" * 64,
                ), Response(), None,
            )
        prior = route.get_envelope
        monkeypatch.setattr(
            route, "get_envelope",
            lambda envelope_id: (
                None if envelope_id == request.reviewed_profile_envelope_id
                else prior(envelope_id)
            ),
        )
        with pytest.raises(HTTPException, match="h1_promotion_envelope_binding_changed"):
            await route.reconcile_derived_artifact_promotion_endpoint(
                route.ReconcileDerivedArtifactPromotionRequest(
                    receipt_id=first["receipt_id"],
                ), Response(), None,
            )
        monkeypatch.setattr(route, "get_envelope", prior)
        original_load = BehavioralReceiptStore.load

        def changed_receipt(self, fingerprint):
            receipt = original_load(self, fingerprint)
            if receipt is not None and receipt.receipt_id == first["receipt_id"]:
                receipt.outcome["verdict"] = "secure_revocation_honored"
            return receipt

        monkeypatch.setattr(BehavioralReceiptStore, "load", changed_receipt)
        with pytest.raises(HTTPException, match="h1_promotion_receipt_binding_changed"):
            await route.reconcile_derived_artifact_promotion_endpoint(
                route.ReconcileDerivedArtifactPromotionRequest(
                    receipt_id=first["receipt_id"],
                ), Response(), None,
            )
        context = route._load_h1_recovery((
            str(tmp_path / "production-receipts"), first["receipt_id"],
        ))
        context.expires_at = 0
        with pytest.raises(HTTPException, match="h1_promotion_private_witness_unavailable"):
            await route.reconcile_derived_artifact_promotion_endpoint(
                route.ReconcileDerivedArtifactPromotionRequest(
                    receipt_id=first["receipt_id"],
                ), Response(), None,
            )
        assert len(harness.calls) == 13
    finally:
        await database.close()
        await harness.client.aclose()


@pytest.mark.asyncio
async def test_h1_journal_failure_still_returns_spent_receipt_and_promotion(
    tmp_path, monkeypatch,
):
    harness, request, _snapshot, database, _config = await _reviewed_twin(
        tmp_path, monkeypatch, vulnerable=True,
    )

    class UnavailableJournal:
        async def close_verified(self, **_kwargs):
            raise RuntimeError("local journal unavailable")

    monkeypatch.setattr(
        route, "H1_OWNED_CLEANUP_OBLIGATIONS", UnavailableJournal(),
    )
    try:
        result = await route.run_derived_artifact_experiment_endpoint(request, _=True)
        assert result["receipt_state"] == "completed"
        assert result["verdict"] == "vulnerable_stale_artifact_effect"
        assert result["cleanup_verified"] is True
        assert result["cleanup_obligation_reconciliation_required"] is True
        assert result["cleanup_obligation_reconciliation_reason"] == (
            "h1_cleanup_obligation_journal_unavailable"
        )
        assert result["canonical_promotion"]["state"] == "promoted"
        assert len(harness.calls) == 13
    finally:
        await database.close()
        await harness.client.aclose()


@pytest.mark.asyncio
@pytest.mark.parametrize(("held", "category_exclusion"), [(True, False), (False, True)])
async def test_confirmed_h1_effect_is_recorded_while_report_remains_held(
    tmp_path, monkeypatch, held, category_exclusion,
):
    harness, request, snapshot, database, config = await _reviewed_twin(
        tmp_path, monkeypatch, vulnerable=True, held=held,
        category_exclusion=category_exclusion,
    )
    try:
        response = await route.run_derived_artifact_experiment_endpoint(request, _=True)
        promotion = response["canonical_promotion"]
        assert response["verdict"] == "vulnerable_stale_artifact_effect"
        assert promotion["state"] == "promoted"
        assert len(harness.calls) == 13
        assert _stored_reviews(config)[0][2]["report_hold"] is True
        assert _stored_reviews(config)[0][2]["review_digest"] == snapshot.review_digest
        receipts = BehavioralReceiptStore(root=tmp_path / "production-receipts")
        read_model = EvidenceLedger(config, receipt_store=receipts).session_read_model(
            promotion["assessment_session_id"]
        )
        store = CandidateWorkbenchStore(
            tmp_path / "workbenches", config=config, receipt_store=receipts,
        )
        with pytest.raises(ValueError, match="report prohibitions require review"):
            resolve_submission_candidate(
                read_model, finding_id=promotion["canonical_finding_id"],
                workbench_store=store,
            )
    finally:
        await database.close()
        await harness.client.aclose()
