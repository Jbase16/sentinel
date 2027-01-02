"""Finding-to-Verify handoff reuses retained proof without target requests."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from core.ghost.flow import FlowStep
from core.reporting.submission_candidate import (
    candidate_report_payload, resolve_submission_candidate,
)
from core.server.routers import verify
from core.verify.console import create_session_from_workbench, get_session
from tests.unit.test_ocb_s19_candidate_assembly import (
    _deny_target_requests, _family_d, _family_r, _wire_surfaces,
)


def _open(proof):
    return asyncio.run(verify.create_session(
        verify.CreateSessionRequest(
            canonical_session_id=proof.session_id, finding_id=proof.finding_id,
        ),
        _=True,
    ))


@pytest.mark.parametrize("kind", ["replayable_recipe", "evidence_attestation"])
def test_open_and_render_existing_proof_returns_exact_source_without_replay(
    tmp_path, monkeypatch, kind,
):
    proof = (_family_r if kind == "replayable_recipe" else _family_d)(tmp_path, monkeypatch)
    _wire_surfaces(proof, monkeypatch)
    _deny_target_requests(monkeypatch)
    before = proof.read_model()
    receipts_before = {path.name: path.read_bytes() for path in proof.receipts.root.iterdir() if path.is_file()}

    created = _open(proof)
    response = asyncio.run(verify.get_submission_candidate(created.session_id, _=True))
    assert created.canonical_session_id == response.source_session_id == proof.session_id
    assert created.source_revision == response.source_revision == before.revision
    assert created.session_id == created.workbench_id == response.workbench_id
    assert created.finding_id == response.finding_id == proof.finding_id
    assert response.reproduction_kind == kind
    assert response.replayable is (kind == "replayable_recipe")
    assert get_session(created.session_id).transcript == []
    assert proof.read_model() == before
    assert {path.name: path.read_bytes() for path in proof.receipts.root.iterdir() if path.is_file()} == receipts_before

    candidate = resolve_submission_candidate(
        before, finding_id=proof.finding_id, workbench_store=proof.store(),
    )
    payload = candidate_report_payload(candidate)
    assert payload["canonical_session_id"] == proof.session_id
    assert payload["canonical_revision"] == candidate.canonical_revision
    assert payload["canonical_revision"] != response.source_revision


def test_reopening_workbench_preserves_live_transcript_credentials_and_scope(tmp_path, monkeypatch):
    proof = _family_r(tmp_path, monkeypatch)
    _wire_surfaces(proof, monkeypatch)
    _deny_target_requests(monkeypatch)
    created = _open(proof)
    session = get_session(created.session_id)
    authority = session.identity_authority
    session.persona_name = "owned researcher"
    session.persona_headers = {"Authorization": "Bearer ephemeral-owned-token"}
    session.persona_cookies = {"session": "ephemeral-owned-cookie"}
    step = FlowStep("GET", session.target_url)
    step.set_response(status=200, body="retained exploratory response")
    session.append_exchange(step)
    session.allowed_origins.add("https://previously-selected.example.test")

    reopened = _open(proof)
    assert reopened.session_id == created.session_id
    assert reopened.has_persona_auth is True
    assert get_session(created.session_id) is session
    assert session.identity_authority == authority
    assert session.persona_name == "owned researcher"
    assert session.persona_headers == {"Authorization": "Bearer ephemeral-owned-token"}
    assert session.persona_cookies == {"session": "ephemeral-owned-cookie"}
    assert session.transcript == [step]
    assert session.allowed_origins == {session.target_origin, "https://previously-selected.example.test"}


@pytest.mark.parametrize("change", [
    {"canonical_session_id": "other-assessment"},
    {"finding_id": "other-finding"},
    {"finding_commitment": "evidence_finding:" + "f" * 64},
])
def test_reopening_cannot_replace_live_shell_with_changed_binding(tmp_path, monkeypatch, change):
    proof = _family_r(tmp_path, monkeypatch)
    _wire_surfaces(proof, monkeypatch)
    _deny_target_requests(monkeypatch)
    created = _open(proof)
    session = get_session(created.session_id)
    workbench = session.candidate_workbench
    with pytest.raises(ValueError, match="live Verify workbench binding changed"):
        create_session_from_workbench(
            replace(workbench, **change), target_url=session.target_url,
            original_finding=session.original_finding,
        )
    assert get_session(created.session_id) is session
    assert session.candidate_workbench is workbench


def test_reopened_candidate_still_refuses_current_h1_report_hold(tmp_path, monkeypatch):
    from core.bounty import h1_report_review
    from tests.unit.test_h1_report_hold import _review_record, _write_review

    proof = _family_r(tmp_path, monkeypatch)
    _wire_surfaces(proof, monkeypatch)
    _deny_target_requests(monkeypatch)
    created = _open(proof)
    asyncio.run(verify.get_submission_candidate(created.session_id, _=True))
    review_path = tmp_path / "review.sqlite3"
    monkeypatch.setattr(
        h1_report_review, "get_config",
        lambda: SimpleNamespace(storage=SimpleNamespace(db_path=review_path)),
    )
    _write_review(review_path, proof.session_id, _review_record("a" * 64, prohibited=True))
    assert _open(proof).session_id == created.session_id
    with pytest.raises(HTTPException) as refused:
        asyncio.run(verify.get_submission_candidate(created.session_id, _=True))
    assert refused.value.status_code == 400
