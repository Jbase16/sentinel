"""Initial-resource closure is a prerequisite for continuation and reports."""

from types import SimpleNamespace

import pytest
from fastapi import HTTPException, Response

from core.data import h1_owned_cleanup_obligations as obligations
from core.server import h1_initial_cleanup as admission
from core.server.routers import scans, h1_derived_guided_capture as guided
from tests.unit.test_h1_derived_guided_capture_router import (
    _harness, _original_scan_lead, _start,
)


def _lead():
    ref, shape = _original_scan_lead()
    return SimpleNamespace(
        **ref.model_dump(), schema_version=2, shape_ref=shape,
        lead_manifest_digest="a" * 64,
        cleanup_obligation_ref="h1_owned_cleanup_obligation:" + "b" * 64,
        program_handle="owned_program", review_digest="c" * 64,
        target_origin="https://pilot.example.test", source_persona_id="owner",
        peer_persona_id="member", envelope_id="d" * 32,
    )


def _proof(lead):
    return {
        "source_scan_id": lead.scan_id, "capture_ref": lead.capture_ref,
        "candidate_id": lead.candidate_id,
        "obligation_ref": lead.cleanup_obligation_ref,
        "state": "verified", "cleanup_verified": True,
        "manifest_digest": lead.lead_manifest_digest,
        "verified_receipt_id": "behavioral-" + "e" * 64,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("changed", [None, "source_scan_id", "capture_ref", "candidate_id", "obligation_ref", "state", "cleanup_verified"])
async def test_initial_continuation_requires_receipt_proof_bound_to_same_lead(monkeypatch, changed):
    lead = _lead()
    proof = _proof(lead)
    calls = []

    async def verify(**kwargs):
        calls.append(kwargs)
        return proof

    monkeypatch.setattr(admission, "H1_OWNED_CLEANUP_OBLIGATIONS", SimpleNamespace(
        verified_initial_cleanup_proof=verify,
    ))
    await admission.require_initial_cleanup(lead)
    assert calls == [{"source_scan_id": lead.scan_id, "manifest_digest": lead.lead_manifest_digest}]
    if changed is None:
        proof = None
    else:
        proof[changed] = False if changed == "cleanup_verified" else "changed"
    with pytest.raises(obligations.H1OwnedCleanupObligationDenied):
        await admission.require_initial_cleanup(lead)


@pytest.mark.asyncio
async def test_legacy_leads_do_not_acquire_an_initial_cleanup_requirement(monkeypatch):
    monkeypatch.setattr(admission, "H1_OWNED_CLEANUP_OBLIGATIONS", object())
    await admission.require_initial_cleanup(None)
    await admission.require_initial_cleanup(SimpleNamespace(schema_version=1))


@pytest.mark.asyncio
async def test_guided_start_refuses_unclosed_initial_resource_before_identity_or_observation(monkeypatch):
    harness = _harness(monkeypatch)
    lead = _lead()
    monkeypatch.setattr(guided, "load_h1_scan_lead", lambda **kwargs: lead)

    async def missing(**kwargs):
        return None

    async def forbidden(**kwargs):
        pytest.fail("identity traffic preceded initial retirement verification")

    monkeypatch.setattr(admission, "H1_OWNED_CLEANUP_OBLIGATIONS", SimpleNamespace(
        verified_initial_cleanup_proof=missing,
    ))
    monkeypatch.setattr(guided, "_identity_pointer", forbidden)
    request = guided.StartH1GuidedCaptureRequest.model_validate({
        **_start(harness).model_dump(),
        "original_scan_lead": {key: getattr(lead, key) for key in ("scan_id", "capture_ref", "candidate_id")},
    })
    with pytest.raises(HTTPException, match="h1_initial_cleanup_verification_required"):
        await guided.start_h1_derived_guided_capture(request, Response(), None)
    assert harness.capture_calls == []


@pytest.mark.asyncio
async def test_report_read_revalidates_verified_row_against_exact_manifest(monkeypatch):
    lead = _lead()
    proof = _proof(lead)
    manifest = SimpleNamespace(
        schema_version=2, leads=(lead,), cleanup_obligation_ref=lead.cleanup_obligation_ref,
        lead_manifest_digest=lead.lead_manifest_digest,
    )
    row = {
        **proof, "capture_role": "initial_scan_lead",
        "h1_program_handle": lead.program_handle, "h1_review_digest": lead.review_digest,
        "target_origin": lead.target_origin, "owner_persona_id": lead.source_persona_id,
        "member_persona_id": lead.peer_persona_id, "envelope_id": lead.envelope_id,
    }
    calls = []

    async def get(scan_id):
        assert scan_id == lead.scan_id
        return row

    async def verify(**kwargs):
        calls.append(kwargs)
        if proof is None:
            raise obligations.H1OwnedCleanupObligationDenied("retirement_receipt_changed")
        return proof

    monkeypatch.setattr(obligations, "H1_OWNED_CLEANUP_OBLIGATIONS", SimpleNamespace(
        get_for_source_scan=get, verified_initial_cleanup_proof=verify,
    ))
    result = await scans._h1_initial_scan_cleanup(lead.scan_id, manifest)
    assert result["verification"] == proof
    assert calls == [{"source_scan_id": lead.scan_id, "manifest_digest": lead.lead_manifest_digest}]
    proof = None
    with pytest.raises(HTTPException, match="Initial owned cleanup could not be verified"):
        await scans._h1_initial_scan_cleanup(lead.scan_id, manifest)
