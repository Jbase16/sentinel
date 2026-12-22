"""A restart can link an existing child finding without redoing target work."""

from __future__ import annotations

import asyncio
import json
import os
import stat
import uuid
from types import SimpleNamespace

import pytest

from core.behavior.h1_scan_effect_outcome_store import bind_h1_scan_effect_outcome
from core.bounty import h1_scan_link_intent as intents
from tests.unit.test_h1_scan_effect_outcome_store import _setup


def _bound(monkeypatch, tmp_path, *, verdict="vulnerable_stale_artifact_effect"):
    lead, profile, effect, envelopes = _setup(
        monkeypatch, tmp_path, verdict=verdict,
    )
    outcome = bind_h1_scan_effect_outcome(
        lead=lead, profile_binding=profile,
        effect_receipt_id=effect.receipt_id,
        verdict=verdict, cleanup_verified=True,
    )
    child_id = str(uuid.uuid4())
    return lead, outcome, effect, envelopes, child_id


def test_intent_is_private_content_free_idempotent_and_offline(monkeypatch, tmp_path):
    lead, outcome, effect, envelopes, child_id = _bound(monkeypatch, tmp_path)
    args = {
        "lead": lead, "outcome": outcome,
        "planned_child_assessment_session_id": child_id,
        "h1_review_digest": lead.review_digest,
        "target_origin": lead.target_origin,
    }
    intent = intents.bind_intent(**args)
    assert intent == intents.bind_intent(**args)
    assert intent.intent_ref.startswith("h1_scan_link_intent:")
    assert intent.effect_receipt_id == effect.receipt_id
    envelopes[lead.envelope_id].is_expired = lambda: True
    assert intents.load_intent(effect.receipt_id) == intent
    path = next((tmp_path / "data" / "h1_scan_link_intents").glob("*.json"))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    content = path.read_text()
    assert "response_body" not in content
    assert "invite_" not in content
    assert "source_ref:" not in content


def test_intent_rejects_secure_effect_conflicting_child_and_tamper(monkeypatch, tmp_path):
    lead, outcome, effect, _, child_id = _bound(
        monkeypatch, tmp_path, verdict="secure_revocation_honored",
    )
    with pytest.raises(intents.H1ScanLinkIntentDenied, match="effect_changed"):
        intents.bind_intent(
            lead=lead, outcome=outcome,
            planned_child_assessment_session_id=child_id,
            h1_review_digest=lead.review_digest,
            target_origin=lead.target_origin,
        )

    lead, outcome, effect, _, child_id = _bound(monkeypatch, tmp_path)
    args = {
        "lead": lead, "outcome": outcome,
        "planned_child_assessment_session_id": child_id,
        "h1_review_digest": lead.review_digest,
        "target_origin": lead.target_origin,
    }
    intents.bind_intent(**args)
    with pytest.raises(intents.H1ScanLinkIntentDenied, match="conflict"):
        intents.bind_intent(**{
            **args, "planned_child_assessment_session_id": str(uuid.uuid4()),
        })
    path = next((tmp_path / "data" / "h1_scan_link_intents").glob("*.json"))
    value = json.loads(path.read_text())
    value["h1_review_digest"] = "0" * 64
    path.write_text(json.dumps(value))
    os.chmod(path, 0o600)
    with pytest.raises(intents.H1ScanLinkIntentDenied, match="invalid"):
        intents.load_intent(effect.receipt_id)


def test_reconcile_requires_existing_child_then_binds_once(monkeypatch, tmp_path):
    lead, outcome, effect, _, child_id = _bound(monkeypatch, tmp_path)
    intent = intents.bind_intent(
        lead=lead, outcome=outcome,
        planned_child_assessment_session_id=child_id,
        h1_review_digest=lead.review_digest,
        target_origin=lead.target_origin,
    )
    findings = []
    monkeypatch.setattr(
        intents, "load_canonical_session_read_model",
        lambda session_id, **_kwargs: SimpleNamespace(findings=tuple(findings)),
    )
    links = []
    class Links:
        async def list_verified(self, _scan_id, *, admitted_manifest_digests):
            assert admitted_manifest_digests == {lead.lead_manifest_digest}
            return tuple(links)

        async def bind(self, **kwargs):
            assert kwargs["effect_receipt_id"] == intent.effect_receipt_id
            assert kwargs["child_assessment_session_id"] == child_id
            link = SimpleNamespace(
                link_ref="h1_scan_assessment_link:" + "a" * 64,
                original_candidate_id=lead.candidate_id,
                child_assessment_session_id=child_id,
                effect_receipt_id=effect.receipt_id,
                canonical_finding_id=kwargs["canonical_finding_id"],
            )
            links.append(link)
            return link

    monkeypatch.setattr(intents, "H1ScanAssessmentLinkStore", Links)
    first = asyncio.run(intents.reconcile_intent(effect.receipt_id))
    assert isinstance(first, intents.H1ScanLinkIntentBlocked)
    assert first.reason == "h1_scan_link_intent_child_finding_unavailable"
    assert links == []
    finding_id = "find-" + "b" * 64
    findings.append(SimpleNamespace(
        id=finding_id, session_id=child_id,
        metadata={"finding_class": "derived_artifact_stale_effect_v1"},
        active_proof=(SimpleNamespace(receipt_id=effect.receipt_id),),
    ))
    findings.append(SimpleNamespace(
        id="find-" + "c" * 64, session_id=child_id,
        metadata={"finding_class": "other"},
        active_proof=(SimpleNamespace(receipt_id=effect.receipt_id),),
    ))
    duplicate = asyncio.run(intents.reconcile_intent(effect.receipt_id))
    assert duplicate == intents.H1ScanLinkIntentBlocked(
        "h1_scan_link_intent_child_finding_unavailable"
    )
    findings.pop()
    linked = asyncio.run(intents.reconcile_intent(effect.receipt_id))
    assert linked.canonical_finding_id == finding_id
    assert asyncio.run(intents.reconcile_intent(effect.receipt_id)) is linked
    assert len(links) == 1


def test_missing_intent_never_promotes_child(monkeypatch, tmp_path):
    lead, outcome, effect, _, _ = _bound(monkeypatch, tmp_path)
    assert intents.load_intent(effect.receipt_id) is None
    blocked = asyncio.run(intents.reconcile_intent(effect.receipt_id))
    assert blocked == intents.H1ScanLinkIntentBlocked("h1_scan_link_intent_unavailable")
    root = tmp_path / "data" / "h1_scan_link_intents"
    root.symlink_to(tmp_path / "missing")
    with pytest.raises(intents.H1ScanLinkIntentDenied, match="storage_unavailable"):
        intents.load_intent(effect.receipt_id)


def test_interrupted_atomic_write_leaves_no_partial_intent(monkeypatch, tmp_path):
    lead, outcome, effect, _, child_id = _bound(monkeypatch, tmp_path)
    args = {
        "lead": lead, "outcome": outcome,
        "planned_child_assessment_session_id": child_id,
        "h1_review_digest": lead.review_digest,
        "target_origin": lead.target_origin,
    }
    replace = intents.os.replace
    def interrupted(_source, _target):
        raise OSError("interrupted before atomic publish")
    monkeypatch.setattr(intents.os, "replace", interrupted)
    with pytest.raises(intents.H1ScanLinkIntentDenied, match="storage_unsafe"):
        intents.bind_intent(**args)
    assert intents.load_intent(effect.receipt_id) is None
    root = tmp_path / "data" / "h1_scan_link_intents"
    assert not list(root.glob(".intent-*.tmp"))
    monkeypatch.setattr(intents.os, "replace", replace)
    assert intents.bind_intent(**args).effect_receipt_id == effect.receipt_id
