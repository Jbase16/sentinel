"""Parent scan reports admit only verified, exact child assessments."""

from __future__ import annotations

from types import SimpleNamespace
import copy

import pytest
from fastapi import HTTPException

from core.behavior.normalize import stable_hash
from core.server.routers import scans


SCAN_ID = "11111111-1111-4111-8111-111111111111"
CHILD_ID = "22222222-2222-4222-8222-222222222222"
TARGET = "https://pilot.example.test/owned/resource"
ORIGIN = "https://pilot.example.test"
CAPTURE_REF = "native_ordered_capture:" + "a" * 64
CANDIDATE_ID = "artifact_lineage_candidate:" + "b" * 64
SHAPE_REF = "h1_operation_shape:" + "c" * 64
MANIFEST_DIGEST = "d" * 64
REVIEW_DIGEST = "e" * 64
FINDING_ID = "find-" + "f" * 64


def _saved(*, target=TARGET, manifest_digest=MANIFEST_DIGEST, shape_ref=SHAPE_REF):
    return {
        "id": SCAN_ID, "target": target,
        "h1_report_review": {
            "source": "h1_active_scope", "review_digest": REVIEW_DIGEST,
            "report_hold": False,
        },
        "behavioral_one_click": {
            "native_artifact_lineage": {
                "status": "analyzed", "capture_ref": CAPTURE_REF,
                "lead_manifest_digest": manifest_digest,
                "candidate_count": 1,
                "candidates": [{
                    "candidate_id": CANDIDATE_ID,
                    "shape_ref": shape_ref,
                    "required_source_refs": ["source_ref:" + "0" * 64],
                }],
            },
        },
    }


def _manifest():
    return SimpleNamespace(
        scan_id=SCAN_ID,
        scan_target_ref=stable_hash("h1_scan_target", TARGET),
        capture_ref=CAPTURE_REF,
        lead_manifest_digest=MANIFEST_DIGEST,
        leads=(SimpleNamespace(
            candidate_id=CANDIDATE_ID, shape_ref=SHAPE_REF,
            target_origin=ORIGIN, review_digest=REVIEW_DIGEST,
        ),),
    )


@pytest.mark.asyncio
async def test_parent_link_loader_checks_persisted_scan_and_admitted_manifest(monkeypatch):
    from core.behavior import native_scan_lead_store
    from core.bounty import h1_scan_assessment_link

    saved = _saved()
    link = SimpleNamespace(
        child_assessment_session_id=CHILD_ID,
        original_candidate_id=CANDIDATE_ID,
    )
    calls = []

    class Database:
        async def get_session(self, session_id):
            assert session_id == SCAN_ID
            return saved

    class Links:
        async def list_verified(self, session_id, *, admitted_manifest_digests):
            calls.append((session_id, admitted_manifest_digests))
            return (link,)

    monkeypatch.setattr(scans.Database, "instance", staticmethod(lambda: Database()))
    monkeypatch.setattr(
        native_scan_lead_store,
        "load_h1_scan_lead_manifest_optional",
        lambda _id: _manifest(),
    )
    monkeypatch.setattr(h1_scan_assessment_link, "H1ScanAssessmentLinkStore", Links)
    assert await scans._verified_h1_scan_evidence(SCAN_ID) == (_manifest(), (link,))
    assert calls == [(SCAN_ID, {MANIFEST_DIGEST})]

    for changed in (
        _saved(target=ORIGIN + "/other"),
        _saved(manifest_digest="0" * 64),
        _saved(shape_ref="h1_operation_shape:" + "0" * 64),
    ):
        saved = changed
        with pytest.raises(HTTPException) as error:
            await scans._verified_h1_scan_evidence(SCAN_ID)
        assert error.value.status_code == 409
    assert calls == [(SCAN_ID, {MANIFEST_DIGEST})]

    saved = _saved()
    link = SimpleNamespace(
        child_assessment_session_id=CHILD_ID,
        original_candidate_id="artifact_lineage_candidate:" + "0" * 64,
    )
    with pytest.raises(HTTPException) as error:
        await scans._verified_h1_scan_evidence(SCAN_ID)
    assert error.value.status_code == 409

    link = SimpleNamespace(
        child_assessment_session_id=CHILD_ID,
        original_candidate_id=CANDIDATE_ID,
    )
    saved = _saved()
    saved["behavioral_one_click"] = None
    assert await scans._verified_h1_scan_evidence(SCAN_ID) == (_manifest(), (link,))
    monkeypatch.setattr(
        native_scan_lead_store,
        "load_h1_scan_lead_manifest_optional",
        lambda _id: None,
    )
    assert await scans._verified_h1_scan_evidence(SCAN_ID) == (None, ())


@pytest.mark.asyncio
async def test_parent_report_renders_only_linked_child_finding_and_holds_on_review(
    monkeypatch,
):
    from core.epistemic import ledger
    from core.behavior import h1_scan_effect_outcome_store
    from core.reporting import submission_candidate
    from core.verify import workbench

    link = SimpleNamespace(
        link_ref="h1_scan_assessment_link:" + "1" * 64,
        child_assessment_session_id=CHILD_ID,
        canonical_finding_id=FINDING_ID,
        original_candidate_id=CANDIDATE_ID,
    )
    child_hold = False

    async def links(session_id):
        return (_manifest(), (link,)) if session_id == SCAN_ID else (None, ())

    class Database:
        async def get_session(self, session_id):
            return {
                "target": TARGET if session_id == SCAN_ID else ORIGIN,
                "h1_report_review": {
                    "report_hold": child_hold if session_id == CHILD_ID else False,
                    "review_digest": REVIEW_DIGEST,
                },
            }

    async def no_active_session(_session_id):
        return None

    monkeypatch.setattr(scans, "_verified_h1_scan_evidence", links)
    monkeypatch.setattr(
        h1_scan_effect_outcome_store,
        "load_h1_scan_effect_outcome",
        lambda *, lead: None,
    )
    monkeypatch.setattr(scans.Database, "instance", staticmethod(lambda: Database()))
    monkeypatch.setattr(scans, "get_state", lambda: SimpleNamespace(get_session=no_active_session))
    monkeypatch.setattr(
        ledger, "load_canonical_session_read_model",
        lambda session_id: SimpleNamespace(
            session_id=session_id, revision=f"revision:{session_id}", findings=(
                (SimpleNamespace(id=FINDING_ID),) if session_id == CHILD_ID else ()
            ),
        ),
    )
    monkeypatch.setattr(workbench, "CandidateWorkbenchStore", lambda: object())
    monkeypatch.setattr(
        submission_candidate, "resolve_submission_candidate",
        lambda _model, *, finding_id, workbench_store: SimpleNamespace(
            finding_id=finding_id, severity="HIGH", canonical_session_id=_model.session_id,
        ),
    )
    monkeypatch.setattr(submission_candidate, "render_submission_candidate", lambda _candidate: object())
    monkeypatch.setattr(
        submission_candidate, "candidate_report_payload",
        lambda candidate, *, rendered: {
            "finding_id": candidate.finding_id,
            "canonical_session_id": candidate.canonical_session_id,
            "target": ORIGIN,
            "candidate_digest": "submission_candidate:" + "2" * 64,
            "markdown": "# Verified child finding\n",
        },
    )

    report = await scans.get_session_bounty_report(SCAN_ID)
    assert report["count"] == 1
    assert [item["finding_id"] for item in report["reports"]] == [FINDING_ID]
    assert report["session_id"] == SCAN_ID
    assert report["reports"][0]["canonical_session_id"] == CHILD_ID
    assert report["reports"][0]["source_revision"] == f"revision:{CHILD_ID}"
    assert report["linked_assessments"][0]["report_state"] == "eligible"
    assert "Verified child finding" in report["markdown"]

    child_hold = True
    held = await scans.get_session_bounty_report(SCAN_ID)
    assert held["count"] == 0
    assert held["linked_assessments"][0]["report_state"] == "held_for_review"
    assert held["triage"]["held_for_review"][0]["finding_id"] == FINDING_ID


@pytest.mark.asyncio
async def test_parent_report_names_bounded_secure_effect_without_finding(monkeypatch):
    from core.behavior import h1_scan_effect_outcome_store
    from core.epistemic import ledger
    from core.verify import workbench

    async def evidence(_session_id):
        return _manifest(), ()

    async def no_active_session(_session_id):
        return None

    class Database:
        async def get_session(self, _session_id):
            return {
                "target": TARGET,
                "h1_report_review": {"report_hold": False},
            }

    monkeypatch.setattr(scans, "_verified_h1_scan_evidence", evidence)
    monkeypatch.setattr(scans.Database, "instance", staticmethod(lambda: Database()))
    monkeypatch.setattr(scans, "get_state", lambda: SimpleNamespace(get_session=no_active_session))
    monkeypatch.setattr(
        ledger, "load_canonical_session_read_model",
        lambda _session_id: SimpleNamespace(revision="revision", findings=()),
    )
    monkeypatch.setattr(workbench, "CandidateWorkbenchStore", lambda: object())
    monkeypatch.setattr(
        h1_scan_effect_outcome_store, "load_h1_scan_effect_outcome",
        lambda *, lead: SimpleNamespace(
            outcome_ref="h1_scan_effect_outcome:" + "1" * 64,
            parent_candidate_id=lead.candidate_id,
            effect_receipt_id="behavioral-" + "2" * 64,
            verdict="secure_revocation_honored",
            cleanup_verified=True,
            cleanup_evidence_ref="derived_artifact_phase_evidence:" + "3" * 64,
        ),
    )

    report = await scans.get_session_bounty_report(SCAN_ID)
    assert report["count"] == 0
    assert report["linked_assessments"] == []
    assert report["scan_effect_outcomes"][0]["verdict"] == "secure_revocation_honored"
    assert report["scan_effect_outcomes"][0]["cleanup_verified"] is True
    assert "bounded derived-artifact experiment(s) honored revocation" in report["markdown"]


@pytest.mark.asyncio
async def test_guided_v2_keeps_original_zero_summary_and_rejects_drift(monkeypatch):
    from core.behavior import native_scan_lead_store as leads
    from core.bounty import h1_scan_assessment_link

    lineage = {"status": "analyzed", "capture_ref": CAPTURE_REF,
               "candidate_count": 0, "candidates": [], "executable": False,
               "finding_authority": False, "promotion_authority": False}
    receipt_id = "behavioral-" + "4" * 64
    original = _saved()
    original["status"] = "completed"
    original["behavioral_one_click"] = {
        "status": "completed_no_finding", "receipt_state": "completed",
        "receipt_reused": False, "receipt_id": receipt_id,
        "native_artifact_lineage": lineage,
    }
    saved = copy.deepcopy(original)
    manifest = _manifest()
    manifest.schema_version = 2
    manifest.capture_ref = "native_ordered_capture:" + "5" * 64
    manifest.original_capture_ref = CAPTURE_REF
    manifest.original_witness_receipt_id = receipt_id
    manifest.original_lineage_digest = leads.h1_zero_lineage_digest(lineage)

    class Database:
        async def get_session(self, _session_id):
            return saved

    class Links:
        async def list_verified(self, *_args, **_kwargs):
            return ()

    monkeypatch.setattr(scans.Database, "instance", staticmethod(lambda: Database()))
    monkeypatch.setattr(leads, "load_h1_scan_lead_manifest_optional", lambda _id: manifest)
    monkeypatch.setattr(h1_scan_assessment_link, "H1ScanAssessmentLinkStore", Links)
    assert await scans._verified_h1_scan_evidence(SCAN_ID) == (manifest, ())
    assert saved == original
    for key, value in (
        ("receipt_id", "behavioral-" + "6" * 64), ("receipt_reused", True),
        ("status", "confirmed_finding"), ("receipt_state", "pending"),
    ):
        saved = copy.deepcopy(original)
        saved["behavioral_one_click"][key] = value
        with pytest.raises(HTTPException):
            await scans._verified_h1_scan_evidence(SCAN_ID)
    for change in (
        {"candidate_count": 1, "candidates": [{"candidate_id": CANDIDATE_ID}]},
        {"capture_ref": manifest.capture_ref}, {"lead_manifest_digest": MANIFEST_DIGEST},
    ):
        saved = copy.deepcopy(original)
        saved["behavioral_one_click"]["native_artifact_lineage"].update(change)
        with pytest.raises(HTTPException):
            await scans._verified_h1_scan_evidence(SCAN_ID)
    saved = copy.deepcopy(original)
    saved["status"] = "running"
    with pytest.raises(HTTPException):
        await scans._verified_h1_scan_evidence(SCAN_ID)


@pytest.mark.asyncio
async def test_guided_lead_read_retains_pending_cleanup_without_promoting(monkeypatch):
    from core.data.h1_owned_cleanup_obligations import H1_OWNED_CLEANUP_OBLIGATIONS

    class Database:
        async def get_session(self, _id):
            return _saved()

    async def evidence(_id):
        return None, ()

    async def obligation(_id):
        return {"obligation_ref": "h1_owned_cleanup_obligation:" + "1" * 64,
                "source_scan_id": SCAN_ID, "state": "abandoned",
                "capture_ref": None, "candidate_id": None}

    monkeypatch.setattr(scans.Database, "instance", staticmethod(lambda: Database()))
    monkeypatch.setattr(scans, "_verified_h1_scan_evidence", evidence)
    monkeypatch.setattr(H1_OWNED_CLEANUP_OBLIGATIONS, "get_for_source_scan", obligation)
    result = await scans.get_session_h1_guided_leads(SCAN_ID)
    assert result["status"] == "cleanup_pending"
    assert result["leads"] == []
    assert result["cleanup_obligation"]["state"] == "abandoned"
    assert result["finding_authority"] is result["promotion_authority"] is False


@pytest.mark.asyncio
async def test_initial_cleanup_holds_descendant_before_loading_child(monkeypatch):
    from core.behavior import h1_scan_effect_outcome_store
    from core.epistemic import ledger
    from core.verify import workbench

    manifest = _manifest()
    manifest.schema_version = 2
    link = SimpleNamespace(
        link_ref="h1_scan_assessment_link:" + "1" * 64,
        child_assessment_session_id=CHILD_ID, canonical_finding_id=FINDING_ID,
    )

    async def evidence(_id):
        assert _id == SCAN_ID, "held descendant must not be rendered"
        return manifest, (link,)

    async def cleanup(_id, _manifest):
        return {"obligation_ref": "h1_owned_cleanup_obligation:" + "1" * 64,
                "state": "open"}

    async def no_active(_id):
        return None

    class Database:
        async def get_session(self, _id):
            return _saved()

    monkeypatch.setattr(scans, "_verified_h1_scan_evidence", evidence)
    monkeypatch.setattr(scans, "_h1_initial_scan_cleanup", cleanup)
    monkeypatch.setattr(scans.Database, "instance", staticmethod(lambda: Database()))
    monkeypatch.setattr(scans, "get_state", lambda: SimpleNamespace(get_session=no_active))
    monkeypatch.setattr(h1_scan_effect_outcome_store, "load_h1_scan_effect_outcome", lambda **_kw: None)
    monkeypatch.setattr(ledger, "load_canonical_session_read_model",
                        lambda _id: SimpleNamespace(revision="revision", findings=()))
    monkeypatch.setattr(workbench, "CandidateWorkbenchStore", lambda: object())
    result = await scans.get_session_bounty_report(SCAN_ID)
    assert result["count"] == 0
    assert result["reports"] == []
    assert result["linked_assessments"][0]["report_state"] == "held_for_initial_cleanup"
    assert result["triage"]["held_for_review"][0]["finding_id"] == FINDING_ID


@pytest.mark.asyncio
@pytest.mark.parametrize("platform", ["hackerone", "bugcrowd", "intigriti"])
async def test_direct_child_report_also_holds_initial_resource_cleanup(monkeypatch, platform):
    from core.epistemic import ledger
    from core.verify import workbench

    link = SimpleNamespace(child_assessment_session_id=CHILD_ID)
    manifest = _manifest()
    manifest.schema_version = 2

    async def evidence(session_id):
        return (manifest, (link,)) if session_id == SCAN_ID else (None, ())

    async def cleanup(parent_id, value):
        assert parent_id == SCAN_ID and value is manifest
        return {"state": "abandoned", "obligation_ref": "h1_owned_cleanup_obligation:" + "1" * 64}

    async def no_active(_id):
        return None

    class Database:
        async def get_session(self, _id):
            return {"target": ORIGIN, "h1_parent_scan_id": SCAN_ID,
                    "h1_report_review": {"report_hold": False}}

    monkeypatch.setattr(scans, "_verified_h1_scan_evidence", evidence)
    monkeypatch.setattr(scans, "_h1_initial_scan_cleanup", cleanup)
    monkeypatch.setattr(scans.Database, "instance", staticmethod(lambda: Database()))
    monkeypatch.setattr(scans, "get_state", lambda: SimpleNamespace(get_session=no_active))
    monkeypatch.setattr(ledger, "load_canonical_session_read_model", lambda _id: SimpleNamespace(
        revision="revision", findings=(SimpleNamespace(id=FINDING_ID),),
    ))
    monkeypatch.setattr(workbench, "CandidateWorkbenchStore", lambda: object())
    report = await scans.get_session_bounty_report(CHILD_ID, platform=platform)
    assert report["count"] == 0 and report["reports"] == []
    assert report["triage"]["held_for_review"][0]["finding_id"] == FINDING_ID
    assert report["parent_initial_cleanup_obligation"]["state"] == "abandoned"
