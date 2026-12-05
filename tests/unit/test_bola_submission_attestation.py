"""A completed legacy BOLA receipt can produce only an exact, redacted draft."""

from __future__ import annotations

import asyncio
import json

import pytest

from core.base.config import SentinelConfig, StorageConfig
from core.behavior.receipts import (
    BehavioralReceiptStore, ReceiptStoreError, redacted_receipt_context,
    request_fingerprint,
)
from core.epistemic.ledger import ActiveProofCitation, Citation, EvidenceLedger
from core.identity import scanner_evidence_context
from core.reporting.bola_attestation import (
    BolaEvidenceAttestation, bola_finding_claim_sha256,
)
from core.reporting.submission_candidate import (
    candidate_report_payload, render_submission_candidate,
    resolve_submission_candidate,
)
from core.verify.workbench import CandidateWorkbenchStore
from core.wraith.bola import BolaFinding
from tests.unit.test_active_finding_promotion_seam import _confirmed_outcome


ORIGIN = "https://owned.example.test"
SESSION = "bola-report-session"
SOURCE = "bola-owned-source"
PEER = "bola-owned-peer"
MARKER = "private-lab-marker-5"


def _attestation(receipt_id: str, raw: dict, *, cleanup_verified=True) -> dict:
    return {
        "schema_version": 1,
        "kind": "legacy_bola_receipt_attestation",
        "source_receipt_id": receipt_id,
        "assessment_session_id": SESSION,
        "provenance_root": "c" * 64,
        "selected_proposal_id": f"authorization_proposal:{'b' * 64}",
        "finding_claim_sha256": bola_finding_claim_sha256(raw),
        "proof_evidence_ref": f"bola_proof_evidence:{'d' * 64}",
        "owner_baseline_verified": True,
        "cross_principal_private_marker_verified": True,
        "independent_witness_verified": True,
        "cleanup_evidence_ref": f"bola_cleanup_evidence:{'e' * 64}",
        "cleanup_verified": cleanup_verified,
        "orphaned_owned_state_possible": False,
    }


def _raw_finding(object_path="/api/documents/owner-only-123") -> dict:
    target = f"GET {ORIGIN}{object_path} [owner document read]"
    raw = BolaFinding(
        object_ref=target,
        method="GET",
        leaked=[MARKER],
        evidence=f"HTTP 200; peer response carried {MARKER}",
        victim="owned account",
    ).to_finding()
    raw["metadata"]["behavioral_closed_loop_resolver"] = {
        "resolution_kind": "authorization_proposal",
        "resolution_ref": f"authorization_proposal:{'b' * 64}",
    }
    raw["metadata"]["sentinel_provenance_root"] = "c" * 64
    return raw


def _cleanup_summary(*, opaque: bool = False) -> dict:
    return {
        "verified": True,
        "account_binding_verified": True,
        "orphaned_owned_state_possible": False,
        "evidence_ref": f"bola_cleanup_evidence:{'e' * 64}",
        "provenance_root": "9" * 64,
        "requests_attempted": 6,
        "delete_statuses": [0, 0] if opaque else [303, 303],
        "verification_statuses": [404, 404],
        "delete_dispatched": [True, True],
        "policy_skips": 0,
        "opaque_redirects_verified": opaque,
    }


def _canonical_case(
    tmp_path, *, attested=True, forged_claim=False, attestation_changes=None,
    cleanup_changes=None, execution_changes=None, forged_observation=False,
    opaque_cleanup=False, legacy_cleanup=False,
    legacy_cleanup_verified=False,
    object_path="/api/documents/owner-only-123",
):
    config = SentinelConfig(storage=StorageConfig(base_dir=tmp_path / "evidence"))
    receipts = BehavioralReceiptStore(tmp_path / "receipts")
    ledger = EvidenceLedger(config, receipt_store=receipts)
    raw = _raw_finding(object_path)
    fingerprint = request_fingerprint({"case": "bola-report-attestation"})
    receipt_id = f"behavioral-{fingerprint}"
    outcome = _confirmed_outcome()
    outcome["execution"]["requests_attempted"] = 4
    outcome["execution"]["requests_sent"] = 4
    outcome["execution"]["independent_witness_attempted"] = True
    outcome["execution"]["independent_witness_sent"] = True
    outcome["execution"]["independent_witness_valid"] = True
    outcome["execution"].update(execution_changes or {})
    outcome["finding"] = raw
    if attested:
        outcome["bola_evidence_attestation"] = {
            **_attestation(receipt_id, raw),
            **(attestation_changes or {}),
        }
    if attested or legacy_cleanup:
        cleanup = {
            **_cleanup_summary(opaque=opaque_cleanup),
            **(cleanup_changes or {}),
        }
        if legacy_cleanup:
            for key in (
                "delete_dispatched", "policy_skips", "opaque_redirects_verified",
            ):
                cleanup.pop(key)
            if not legacy_cleanup_verified:
                cleanup.update({
                    "verified": False,
                    "orphaned_owned_state_possible": True,
                    "delete_statuses": [None, None],
                })
        outcome["val_owned_cleanup"] = cleanup
    envelope_id = "bola-report-envelope"
    reservation = receipts.reserve(
        fingerprint,
        context=redacted_receipt_context(
            target_origin=ORIGIN,
            envelope_id=envelope_id,
            source_persona_id=SOURCE,
            peer_persona_id=PEER,
        ),
    )
    receipt = receipts.complete(
        fingerprint,
        reservation_token=reservation.reservation_token,
        outcome=outcome,
    )
    assert receipt.outcome is not None
    assert MARKER not in json.dumps(receipt.outcome)
    scanner = scanner_evidence_context(
        session_id=SESSION,
        authorization_envelope_id=envelope_id,
        authorization_envelope_ref=f"authorization_envelope:{'a' * 64}",
        target=f"{ORIGIN}/capture/document-create-use",
        tool_name="behavioral_proof",
        exec_id=receipt_id,
        exit_code=0,
        world_id=SOURCE,
    )
    from dataclasses import replace

    identity = replace(scanner.identity, persona_id=SOURCE, world_id=SOURCE)
    stdout = json.dumps(
        {
            "schema_version": 1,
            "receipt_id": receipt.receipt_id,
            "state": receipt.state,
            "outcome": receipt.outcome,
        },
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    if forged_observation:
        stdout += b" "
    observation = ledger.record_canonical_observation(
        tool_name="behavioral_proof",
        tool_args=[receipt.receipt_id],
        target=f"{ORIGIN}/capture/document-create-use",
        raw_output=stdout,
        identity=identity,
        operation_family=scanner.operation_family,
        operation_instance=scanner.operation_instance,
    )
    canonical_raw = dict(raw)
    if forged_claim:
        canonical_raw = json.loads(json.dumps(raw))
        canonical_raw["metadata"]["leaked_markers"] = ["different-marker"]
    finding = ledger.promote_canonical_finding(
        title=canonical_raw["type"],
        severity=canonical_raw["severity"],
        description=canonical_raw["message"],
        remediation=None,
        confirmation_level="confirmed",
        citations=[Citation(observation_id=observation.id)],
        active_proof=[ActiveProofCitation(
            observation_id=observation.id,
            receipt_id=receipt.receipt_id,
            provenance_root="c" * 64,
        )],
        metadata={
            "tool": "behavioral_proof",
            "type": canonical_raw["type"],
            "scanner_finding": canonical_raw,
            "session_id": SESSION,
        },
    )
    return (
        ledger.session_read_model(SESSION),
        finding.id,
        CandidateWorkbenchStore(
            tmp_path / "workbench", receipt_store=receipts, config=config,
        ),
    )


@pytest.mark.parametrize("opaque_cleanup", [False, True])
def test_bola_attestation_builds_redacted_nonreplayable_report(
    tmp_path, monkeypatch, opaque_cleanup,
):
    read_model, finding_id, store = _canonical_case(
        tmp_path, opaque_cleanup=opaque_cleanup,
    )
    candidate = resolve_submission_candidate(
        read_model, finding_id=finding_id, workbench_store=store,
    )
    report = candidate_report_payload(candidate)
    render = render_submission_candidate(candidate)
    assert candidate.reproduction_kind == "evidence_attestation"
    assert candidate.steps == ()
    assert report["attestation"]["cleanup_verified"] is True
    assert report["attestation"]["independent_witness_verified"] is True
    assert report["replayable"] is False
    assert report["steps_to_reproduce"] == []
    assert report["effect_class"] == "confidentiality: cross-account private-object read"
    assert "one private document" in report["impact"]
    assert "other users' data" in report["impact"]
    assert "authenticated account's ownership" in report["remediation"]
    assert report["attestation"]["observed_operation_template"] == (
        "GET /api/documents/{OWNER_DOCUMENT_ID}"
    )
    assert len(report["reviewer_validation_guidance"]) == 4
    assert "GET /api/documents/{OWNER_DOCUMENT_ID}" in render.markdown
    assert "The proof objects were removed after validation" in render.markdown
    assert MARKER not in json.dumps(report)
    assert MARKER not in render.markdown
    assert "owner-only-123" not in json.dumps(report)
    assert "No replayable request" in render.markdown
    if opaque_cleanup:
        assert "opaque manual redirect" in render.markdown
        assert "HTTP 303" not in render.markdown
    else:
        assert "HTTP 303" in render.markdown
    from core.epistemic import ledger as ledger_module
    from core.server.routers import scans
    from core.verify import workbench as workbench_module

    monkeypatch.setattr(
        ledger_module, "load_canonical_session_read_model",
        lambda _session_id: read_model,
    )
    monkeypatch.setattr(
        workbench_module, "CandidateWorkbenchStore", lambda: store,
    )
    bounty = asyncio.run(scans.get_session_bounty_report(SESSION))
    assert bounty["count"] == 1
    assert bounty["reports"][0]["reproduction_kind"] == "evidence_attestation"
    assert bounty["reports"][0]["candidate_digest"] == candidate.candidate_digest
    assert MARKER not in json.dumps(bounty)


def test_bola_report_does_not_invent_val_route_for_other_object_paths(tmp_path):
    read_model, finding_id, store = _canonical_case(
        tmp_path, object_path="/api/invoices/owned-456",
    )
    candidate = resolve_submission_candidate(
        read_model, finding_id=finding_id, workbench_store=store,
    )
    report = candidate_report_payload(candidate)
    assert "observed_operation_template" not in report["attestation"]
    assert "same object-read operation" in report["reviewer_validation_guidance"][2]
    assert "/api/documents/" not in report["markdown"]
    assert "one private object" in report["impact"]
    assert "one private document" not in report["impact"]
    assert "owned-456" not in json.dumps(report)


@pytest.mark.parametrize("changed", [
    {"assessment_session_id": "other-session"},
    {"provenance_root": "f" * 64},
    {"selected_proposal_id": f"authorization_proposal:{'f' * 64}"},
    {"finding_claim_sha256": "f" * 64},
    {"cleanup_verified": False},
    {"orphaned_owned_state_possible": True},
    {"independent_witness_verified": False},
])
def test_bola_attestation_rejects_unverified_or_mismatched_receipt_fields(
    tmp_path, changed,
):
    raw = _raw_finding()
    fingerprint = request_fingerprint({"case": "bola-report-attestation"})
    receipt_id = f"behavioral-{fingerprint}"
    value = {**_attestation(receipt_id, raw), **changed}
    if changed.keys() & {
        "cleanup_verified", "orphaned_owned_state_possible",
        "independent_witness_verified",
    }:
        with pytest.raises(ValueError, match="unverified"):
            BolaEvidenceAttestation.from_mapping(value)
        with pytest.raises(ReceiptStoreError, match="attestation is invalid"):
            _canonical_case(tmp_path, attestation_changes=changed)
        return
    if "assessment_session_id" in changed:
        read_model, finding_id, store = _canonical_case(
            tmp_path, attestation_changes=changed,
        )
        with pytest.raises(ValueError, match="differs from canonical proof"):
            resolve_submission_candidate(
                read_model, finding_id=finding_id, workbench_store=store,
            )
    else:
        with pytest.raises(ReceiptStoreError, match="does not match execution"):
            _canonical_case(tmp_path, attestation_changes=changed)


def test_bola_report_holds_legacy_receipt_without_attestation(tmp_path):
    read_model, finding_id, store = _canonical_case(tmp_path, attested=False)
    with pytest.raises(ValueError, match="not attested"):
        resolve_submission_candidate(
            read_model, finding_id=finding_id, workbench_store=store,
        )


def test_historical_eight_field_cleanup_loads_but_cannot_attest(tmp_path):
    read_model, finding_id, store = _canonical_case(
        tmp_path, attested=False, legacy_cleanup=True,
    )
    receipt_id = read_model.findings[0].active_proof[0].receipt_id
    loaded = store.receipt_store.load(receipt_id.removeprefix("behavioral-"))
    cleanup = loaded.outcome["val_owned_cleanup"]
    assert set(cleanup) == {
        "verified", "account_binding_verified", "orphaned_owned_state_possible",
        "evidence_ref", "provenance_root", "requests_attempted",
        "delete_statuses", "verification_statuses",
    }
    assert cleanup["verified"] is False
    assert cleanup["delete_statuses"] == [None, None]
    with pytest.raises(ValueError, match="not attested"):
        resolve_submission_candidate(
            read_model, finding_id=finding_id, workbench_store=store,
        )


def test_historical_cleanup_cannot_backfill_new_bola_attestation(tmp_path):
    with pytest.raises(ReceiptStoreError, match="attestation does not match"):
        _canonical_case(
            tmp_path, attested=True, legacy_cleanup=True,
            legacy_cleanup_verified=True,
        )


def test_bola_report_refuses_forged_scanner_claim(tmp_path):
    read_model, finding_id, store = _canonical_case(tmp_path, forged_claim=True)
    with pytest.raises(ValueError, match="differs from canonical proof"):
        resolve_submission_candidate(
            read_model, finding_id=finding_id, workbench_store=store,
        )


def test_bola_report_refuses_observation_not_bound_to_receipt(tmp_path):
    read_model, finding_id, store = _canonical_case(
        tmp_path, forged_observation=True,
    )
    with pytest.raises(ValueError, match="differs from canonical proof"):
        resolve_submission_candidate(
            read_model, finding_id=finding_id, workbench_store=store,
        )


@pytest.mark.parametrize("changed", [
    {"independent_witness_attempted": False},
    {"independent_witness_sent": False},
    {"independent_witness_valid": False},
    {"requests_sent": 3},
])
def test_bola_receipt_refuses_contradictory_raw_witness(tmp_path, changed):
    with pytest.raises(ReceiptStoreError, match="does not match execution|inconsistent"):
        _canonical_case(tmp_path, execution_changes=changed)


@pytest.mark.parametrize("changed", [
    {"evidence_ref": f"bola_cleanup_evidence:{'f' * 64}"},
    {"verified": False},
    {"account_binding_verified": False},
    {"orphaned_owned_state_possible": True},
    {"requests_attempted": 5},
    {"delete_statuses": [303, 200]},
    {"verification_statuses": [404, 200]},
    {"delete_dispatched": [False, True]},
    {"policy_skips": 1},
    {"opaque_redirects_verified": True},
    {"delete_statuses": [0, 0]},
])
def test_bola_receipt_requires_matching_verified_cleanup(tmp_path, changed):
    with pytest.raises(ReceiptStoreError, match="VAL cleanup|attestation does not match"):
        _canonical_case(tmp_path, cleanup_changes=changed)


def test_bola_receipt_refuses_claim_hash_and_cleanup_forgery(tmp_path):
    raw = _raw_finding()
    fingerprint = request_fingerprint({"case": "bola-redaction-forgery"})
    receipt_id = f"behavioral-{fingerprint}"
    outcome = _confirmed_outcome()
    outcome["finding"] = raw
    outcome["execution"]["requests_attempted"] = 4
    outcome["execution"]["requests_sent"] = 4
    outcome["execution"]["independent_witness_attempted"] = True
    outcome["execution"]["independent_witness_sent"] = True
    outcome["execution"]["independent_witness_valid"] = True
    outcome["bola_evidence_attestation"] = {
        **_attestation(receipt_id, raw),
        "finding_claim_sha256": "f" * 64,
    }
    outcome["val_owned_cleanup"] = _cleanup_summary()
    receipts = BehavioralReceiptStore(tmp_path / "receipts")
    reservation = receipts.reserve(
        fingerprint,
        context=redacted_receipt_context(
            target_origin=ORIGIN, envelope_id="bola-report-envelope",
            source_persona_id=SOURCE, peer_persona_id=PEER,
        ),
    )
    with pytest.raises(ReceiptStoreError, match="does not match execution"):
        receipts.complete(
            fingerprint, reservation_token=reservation.reservation_token,
            outcome=outcome,
        )
    assert receipts.load(fingerprint).state == "reserved"
    outcome["bola_evidence_attestation"] = {
        **_attestation(receipt_id, raw), "cleanup_verified": False,
    }
    with pytest.raises(ReceiptStoreError, match="attestation is invalid"):
        receipts.complete(
            fingerprint, reservation_token=reservation.reservation_token,
            outcome=outcome,
        )
