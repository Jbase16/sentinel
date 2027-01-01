from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

from core.base.scope import ScopeDecision
from core.behavior.omission_confirmation import OmissionCapabilityFinding
from core.errors import ErrorCode, SentinelError
from core.server.routers.scans import (
    BehavioralOneClickProfile,
    ScanRequest,
    _bounded_behavioral_phase_summary,
    begin_scan_logic,
    _run_behavioral_one_click_phase,
)
from core.server.state import ApplicationState


ENVELOPE_ID = "1" * 32
SOURCE_PERSONA_ID = "2" * 32
PEER_PERSONA_ID = "3" * 32
CAPABILITY_EFFECT_SPECIFICATION = {
    "schema_version": 1,
    "test_ref": "exact-capability-effect-specification",
}


class _FindingStore:
    def __init__(self):
        self.added = []

    async def add_finding_async(self, finding, *, persist):
        self.added.append((finding, persist))
        return finding

    def get_all(self):
        return [finding for finding, _persist in self.added]


class _Session:
    def __init__(self):
        self.id = "behavioral-direct-session"
        self.findings = _FindingStore()
        self.logs = []

    def log(self, message):
        self.logs.append(message)


class _RunnerSession(_Session):
    def __init__(self, target):
        super().__init__()
        self.id = "behavioral-scan-session"
        self.target = target
        self.knowledge = {}
        self.status = "created"
        self.end_time = None
        self.issues = SimpleNamespace(get_all=lambda: [])

    def set_external_log_sink(self, _sink):
        return None

    def close_log_file(self):
        return None

    def close(self):
        return None

    def to_dict(self):
        return {
            "id": self.id,
            "target": self.target,
            "status": self.status,
        }


class _RunnerEventBus:
    def __init__(self):
        self.events = []
        self.scan_starts = []

    def emit_scan_started(self, target, allowed_tools, session_id):
        self.scan_starts.append((target, list(allowed_tools), session_id))

    def subscribe_async(self, *_args, **_kwargs):
        return SimpleNamespace(unsubscribe=lambda: True)

    def emit(self, event):
        self.events.append(event)

    def emit_scan_completed(self, *_args, **_kwargs):
        return None


def _request(*, with_prior_capture: bool = False) -> ScanRequest:
    source_prior = (
        [
            {
                "method": "GET",
                "url": "https://example.test/app",
                "response_status": 200,
            }
        ]
        if with_prior_capture
        else None
    )
    peer_prior = (
        [
            {
                "method": "GET",
                "url": "https://example.test/app",
                "response_status": 403,
            }
        ]
        if with_prior_capture
        else None
    )
    return ScanRequest(
        target="https://example.test/app",
        mode="bug_bounty",
        behavioral_one_click=BehavioralOneClickProfile(
            envelope_id=ENVELOPE_ID,
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=PEER_PERSONA_ID,
            prior_source_records=source_prior,
            prior_peer_records=peer_prior,
        ),
    )


def test_behavioral_one_click_requires_bug_bounty_mode():
    with pytest.raises(
        ValidationError,
        match="behavioral_one_click requires bug_bounty scan mode",
    ):
        ScanRequest(
            target="https://example.test/app",
            behavioral_one_click={
                "envelope_id": ENVELOPE_ID,
                "source_persona_id": SOURCE_PERSONA_ID,
                "peer_persona_id": PEER_PERSONA_ID,
            },
        )


def test_behavioral_one_click_requires_distinct_personas():
    with pytest.raises(
        ValidationError,
        match="behavioral one-click personas must be distinct",
    ):
        BehavioralOneClickProfile(
            envelope_id=ENVELOPE_ID,
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=SOURCE_PERSONA_ID,
        )


def _h1_lineage_request(*, completion="behavioral_phase_only") -> ScanRequest:
    return ScanRequest(
        target="https://example.test/app",
        mode="bug_bounty",
        bounty_handle="example-program",
        behavioral_one_click={
            "mode": "h1_derived_artifact_capture",
            "completion": completion,
            "envelope_id": ENVELOPE_ID,
            "source_persona_id": SOURCE_PERSONA_ID,
            "peer_persona_id": PEER_PERSONA_ID,
        },
    )


def test_h1_lineage_scan_requires_live_handle_and_phase_only_profile():
    with pytest.raises(ValidationError, match="requires a live program handle"):
        ScanRequest(
            target="https://example.test/app",
            mode="bug_bounty",
            behavioral_one_click={
                "mode": "h1_derived_artifact_capture",
                "completion": "behavioral_phase_only",
                "envelope_id": ENVELOPE_ID,
                "source_persona_id": SOURCE_PERSONA_ID,
                "peer_persona_id": PEER_PERSONA_ID,
            },
        )
    with pytest.raises(ValidationError, match="behavioral_phase_only completion"):
        _h1_lineage_request(completion="continue_scan")
    with pytest.raises(ValidationError, match="forbids prior and active profiles"):
        BehavioralOneClickProfile(
            mode="h1_derived_artifact_capture",
            completion="behavioral_phase_only",
            envelope_id=ENVELOPE_ID,
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=PEER_PERSONA_ID,
            prior_source_records=[{"url": "https://example.test/app"}],
            prior_peer_records=[{"url": "https://example.test/app"}],
        )
    assert _h1_lineage_request().behavioral_one_click.is_behavioral_phase_only


def test_h1_peer_target_url_is_limited_to_h1_leads_profile():
    peer_url = "https://example.test/workplace/22222222222222222222/getting-started"
    profile = BehavioralOneClickProfile(
        mode="h1_derived_artifact_capture",
        completion="behavioral_phase_only",
        envelope_id=ENVELOPE_ID,
        source_persona_id=SOURCE_PERSONA_ID,
        peer_persona_id=PEER_PERSONA_ID,
        peer_target_url=peer_url,
    )
    assert profile.peer_target_url == peer_url
    with pytest.raises(ValidationError, match="requires H1 derived artifact capture"):
        BehavioralOneClickProfile(
            envelope_id=ENVELOPE_ID,
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=PEER_PERSONA_ID,
            peer_target_url=peer_url,
        )


@pytest.mark.asyncio
async def test_h1_lineage_scan_routes_to_witness_and_surfaces_only_refs(
    monkeypatch,
):
    from core.server.routers import foundry, scans

    owner_url = "https://example.test/workplace/11111111111111111111/getting-started"
    peer_url = "https://example.test/workplace/22222222222222222222/getting-started"
    state = ApplicationState()
    state.scan_state = {"session_id": "behavioral-direct-session"}
    monkeypatch.setattr(ApplicationState, "_instance", state)
    def scope_filter(url):
        return url in {owner_url, peer_url}
    monkeypatch.setattr(
        scans, "_behavioral_scan_scope_authorizer", lambda _session: scope_filter
    )
    async def persist_redacted_lead(_req, *, session, result, public_lineage):
        assert session.id == "behavioral-direct-session"
        assert result["native_artifact_lineage"] is lineage
        assert public_lineage["candidate_count"] == 1

    monkeypatch.setattr(scans, "_persist_h1_native_scan_leads", persist_redacted_lead)
    session = _Session()
    observed_attempts = []
    secret = "raw-secret-must-not-escape"
    lineage = {
        "status": "analyzed",
        "capture_ref": "native_ordered_capture:" + "a" * 64,
        "candidate_count": 1,
        "candidates": [{
            "candidate_id": "artifact_lineage_candidate:" + "b" * 64,
            "required_source_refs": ["source_ref:" + "c" * 64],
            "raw_value": secret,
        }],
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
        "raw_records": secret,
    }

    async def execute(request, _):
        assert _ is True
        assert request.witness_only is True
        assert request.h1_program_handle == "example-program"
        assert request.envelope_id == ENVELOPE_ID
        assert request.source_persona_id == SOURCE_PERSONA_ID
        assert request.peer_persona_id == PEER_PERSONA_ID
        assert request.peer_target_url == peer_url
        assert request._scan_scope_filter is scope_filter
        assert request.prior_source_records is None
        assert request.role_monotonicity is None
        assert request.capability_effect is None
        assert request.workflow_effect is None
        assert request.concurrency_effect is None
        assert request._scan_attempt_id not in request.model_dump_json()
        observed_attempts.append(request._scan_attempt_id)
        return {
            "kind": "cross_principal_witness_only",
            "status": "captured_no_proposal",
            "finding": None,
            "finding_confirmed": False,
            "finding_authority": False,
            "promotion_authority": False,
            "native_artifact_lineage": lineage,
            "capture_pair": {"raw_value": secret},
            "finding_ref": "unverified-finding-ref",
        }

    monkeypatch.setattr(
        foundry, "run_behavioral_authorization_from_url_endpoint", execute
    )
    request = _h1_lineage_request()
    request.target = owner_url
    request.behavioral_one_click.peer_target_url = peer_url
    await _run_behavioral_one_click_phase(request, session=session)
    await _run_behavioral_one_click_phase(request, session=session)

    assert len(observed_attempts) == 2
    assert observed_attempts[0] == observed_attempts[1]
    assert len(observed_attempts[0]) == 32
    assert session.findings.added == []
    summary = state.scan_state["behavioral_one_click"]
    assert summary["status"] == "completed_no_finding"
    assert summary["finding_id"] is None
    assert summary["native_artifact_lineage"] == {
        "status": "analyzed",
        "capture_ref": "native_ordered_capture:" + "a" * 64,
        "candidate_count": 1,
        "candidates": [{
            "candidate_id": "artifact_lineage_candidate:" + "b" * 64,
            "required_source_refs": ["source_ref:" + "c" * 64],
        }],
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
    }
    assert secret not in str(summary)
    assert session.behavioral_one_click_summary == summary


@pytest.mark.asyncio
async def test_h1_manifest_summary_is_saved_before_phase_returns(monkeypatch):
    from core.server.routers import foundry, scans

    state = ApplicationState()
    state.scan_state = {"session_id": "behavioral-direct-session"}
    monkeypatch.setattr(ApplicationState, "_instance", state)
    session = _Session()
    session.to_dict = lambda: {
        "id": session.id,
        "behavioral_one_click": session.behavioral_one_click_summary,
    }
    monkeypatch.setattr(
        scans, "_behavioral_scan_scope_authorizer", lambda _session: lambda _url: True,
    )
    lineage = {
        "status": "analyzed",
        "capture_ref": "native_ordered_capture:" + "a" * 64,
        "candidate_count": 1,
        "candidates": [{
            "candidate_id": "artifact_lineage_candidate:" + "b" * 64,
            "required_source_refs": ["source_ref:" + "c" * 64],
        }],
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
    }

    async def witness(_request, _):
        return {
            "kind": "cross_principal_witness_only",
            "status": "captured_no_proposal",
            "finding": None, "finding_confirmed": False,
            "finding_authority": False, "promotion_authority": False,
            "native_artifact_lineage": lineage,
        }

    async def persist(_req, *, session, result, public_lineage):
        public_lineage["lead_manifest_digest"] = "d" * 64
        public_lineage["candidates"][0]["shape_ref"] = (
            "h1_operation_shape:" + "e" * 64
        )

    save = object()
    db = SimpleNamespace(
        init=AsyncMock(), _save_session_impl=save,
        blackbox=SimpleNamespace(enqueue=AsyncMock(), flush=AsyncMock()),
    )
    monkeypatch.setattr(scans.Database, "instance", staticmethod(lambda: db))
    monkeypatch.setattr(foundry, "run_behavioral_authorization_from_url_endpoint", witness)
    monkeypatch.setattr(scans, "_persist_h1_native_scan_leads", persist)

    await _run_behavioral_one_click_phase(_h1_lineage_request(), session=session)
    db.blackbox.enqueue.assert_awaited_once()
    db.blackbox.flush.assert_awaited_once()
    assert db.blackbox.enqueue.await_args.args[0] is save
    stored = db.blackbox.enqueue.await_args.args[1]
    assert stored["behavioral_one_click"]["native_artifact_lineage"][
        "lead_manifest_digest"
    ] == "d" * 64


@pytest.mark.asyncio
async def test_h1_lineage_scan_rejects_finding_or_unredacted_source_ref(monkeypatch):
    from core.server.routers import foundry

    state = ApplicationState()
    state.scan_state = {"session_id": "behavioral-direct-session"}
    monkeypatch.setattr(ApplicationState, "_instance", state)
    session = _Session()
    result = {
        "kind": "cross_principal_witness_only",
        "status": "captured_no_proposal",
        "finding": None,
        "finding_confirmed": False,
        "finding_authority": False,
        "promotion_authority": False,
        "native_artifact_lineage": {
            "status": "analyzed",
            "capture_ref": "native_ordered_capture:" + "a" * 64,
            "candidate_count": 1,
            "candidates": [{
                "candidate_id": "artifact_lineage_candidate:" + "b" * 64,
                "required_source_refs": ["raw-bearer-token"],
            }],
            "executable": False,
            "finding_authority": False,
            "promotion_authority": False,
        },
    }

    async def execute(_request, _):
        return result

    monkeypatch.setattr(
        foundry, "run_behavioral_authorization_from_url_endpoint", execute
    )
    with pytest.raises(SentinelError, match="valid witness"):
        await _run_behavioral_one_click_phase(_h1_lineage_request(), session=session)
    assert session.findings.added == []
    assert state.scan_state["behavioral_one_click"]["status"] == "refused"

    result["native_artifact_lineage"]["candidates"][0]["required_source_refs"] = [
        "source_ref:" + "c" * 64
    ]
    result["finding"] = {"id": "unverified-finding"}
    with pytest.raises(SentinelError, match="valid witness"):
        await _run_behavioral_one_click_phase(_h1_lineage_request(), session=session)
    assert session.findings.added == []


@pytest.mark.asyncio
async def test_h1_lineage_scan_retains_no_effect_capture_without_candidates(monkeypatch):
    from core.server.routers import foundry

    state = ApplicationState()
    state.scan_state = {"session_id": "behavioral-direct-session"}
    monkeypatch.setattr(ApplicationState, "_instance", state)
    session = _Session()

    async def execute(_request, _):
        return {
            "kind": "cross_principal_witness_only",
            "status": "captured_no_proposal",
            "finding": None,
            "finding_confirmed": False,
            "finding_authority": False,
            "promotion_authority": False,
            "native_artifact_lineage": {
                "status": "analyzed",
                "capture_ref": "native_ordered_capture:" + "a" * 64,
                "candidate_count": 0,
                "candidates": [],
                "executable": False,
                "finding_authority": False,
                "promotion_authority": False,
            },
        }

    monkeypatch.setattr(
        foundry, "run_behavioral_authorization_from_url_endpoint", execute
    )
    await _run_behavioral_one_click_phase(_h1_lineage_request(), session=session)
    summary = state.scan_state["behavioral_one_click"]
    assert summary["status"] == "completed_no_finding"
    assert summary["native_artifact_lineage"]["candidate_count"] == 0
    assert summary["native_artifact_lineage"]["candidates"] == []
    assert session.findings.added == []


@pytest.mark.asyncio
async def test_h1_scan_lead_requires_registered_persisted_session_before_handoff(
    monkeypatch,
):
    from core.base.session import ScanSession
    from core.data.db import Database
    from core.server.routers import scans
    from core.behavior import native_capture_store, native_scan_lead_store

    target = "https://example.test/app"
    session = ScanSession(target)
    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)
    admission = SimpleNamespace(
        handle="example-program", target_origin="https://example.test",
        authorization_envelope_id=ENVELOPE_ID,
        authorization_signature="4" * 64, review_digest="5" * 64,
        allows=lambda url: url == target,
    )
    session.scope_context = SimpleNamespace(
        scan_id=session.id, mode="bounty", h1_active_admission=admission,
    )
    request = _h1_lineage_request()
    candidate_id = "artifact_lineage_candidate:" + "b" * 64
    capture_ref = "native_ordered_capture:" + "a" * 64
    lineage = {
        "capture_ref": capture_ref, "candidate_count": 1,
        "candidates": [{"candidate_id": candidate_id}],
    }
    result = {"orchestration_receipt": {
        "receipt_id": "behavioral-" + "c" * 64,
        "state": "completed", "reused": False,
    }}
    capture = SimpleNamespace(
        candidate_ids=(candidate_id,), source_session_id="owner-session",
        peer_session_id="member-session",
    )
    monkeypatch.setattr(
        native_capture_store, "load_native_ordered_capture",
        lambda *_args, **_kwargs: capture,
    )
    calls = []
    def persist(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(
            lead_manifest_digest="d" * 64,
            leads=(SimpleNamespace(shape_ref="h1_operation_shape:" + "e" * 64),),
        )
    monkeypatch.setattr(native_scan_lead_store, "persist_h1_scan_lead_manifest", persist)
    async def get_session(_scan_id):
        return {"id": session.id, "target": target}
    monkeypatch.setattr(Database, "instance", lambda: SimpleNamespace(get_session=get_session))

    with pytest.raises(ValueError, match="unregistered"):
        await scans._persist_h1_native_scan_leads(
            request, session=session, result=result, public_lineage=lineage,
        )
    assert calls == []
    await state.register_session(session.id, session)
    await scans._persist_h1_native_scan_leads(
        request, session=session, result=result, public_lineage=lineage,
    )
    assert len(calls) == 1
    assert calls[0]["scan_id"] == session.id
    assert calls[0]["review_digest"] == admission.review_digest
    assert calls[0]["capture"] is capture
    assert lineage["lead_manifest_digest"] == "d" * 64
    assert lineage["candidates"][0]["shape_ref"] == "h1_operation_shape:" + "e" * 64

    lineage.pop("lead_manifest_digest")
    lineage["candidates"][0].pop("shape_ref")
    result["orchestration_receipt"]["reused"] = True
    with pytest.raises(ValueError, match="admission_invalid"):
        await scans._persist_h1_native_scan_leads(
            request, session=session, result=result, public_lineage=lineage,
        )
    assert len(calls) == 1


def test_anonymous_passive_profile_forbids_persona_identities():
    profile = BehavioralOneClickProfile(
        mode="anonymous_passive",
        envelope_id=ENVELOPE_ID,
    )
    assert profile.is_anonymous_passive is True
    assert profile.source_persona_id is None
    assert profile.peer_persona_id is None

    with pytest.raises(
        ValidationError,
        match="anonymous passive one-click forbids persona identities",
    ):
        BehavioralOneClickProfile(
            mode="anonymous_passive",
            envelope_id=ENVELOPE_ID,
            source_persona_id=SOURCE_PERSONA_ID,
        )

    with pytest.raises(
        ValidationError,
        match="anonymous passive one-click forbids persona identities",
    ):
        BehavioralOneClickProfile(
            mode="anonymous_passive",
            envelope_id=ENVELOPE_ID,
            role_monotonicity={"schema_version": 1},
        )


def test_paired_persona_profile_still_requires_both_identities():
    with pytest.raises(
        ValidationError,
        match="paired-persona one-click requires both persona identities",
    ):
        BehavioralOneClickProfile(envelope_id=ENVELOPE_ID)


def test_paired_persona_prior_capture_requires_both_artifacts():
    with pytest.raises(
        ValidationError,
        match="prior behavioral capture requires both personas",
    ):
        BehavioralOneClickProfile(
            envelope_id=ENVELOPE_ID,
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=PEER_PERSONA_ID,
            prior_source_records=[
                {
                    "method": "GET",
                    "url": "https://example.test/app",
                }
            ],
        )


def test_paired_persona_profile_can_stop_after_behavioral_phase():
    default = BehavioralOneClickProfile(
        envelope_id=ENVELOPE_ID,
        source_persona_id=SOURCE_PERSONA_ID,
        peer_persona_id=PEER_PERSONA_ID,
    )
    bounded = BehavioralOneClickProfile(
        completion="behavioral_phase_only",
        envelope_id=ENVELOPE_ID,
        source_persona_id=SOURCE_PERSONA_ID,
        peer_persona_id=PEER_PERSONA_ID,
    )

    assert default.completion == "continue_scan"
    assert default.is_behavioral_phase_only is False
    assert bounded.is_behavioral_phase_only is True


def test_role_monotonicity_profile_requires_exact_specification():
    with pytest.raises(
        ValidationError,
        match="role-monotonicity one-click requires an exact role specification",
    ):
        BehavioralOneClickProfile(
            mode="role_monotonicity",
            envelope_id=ENVELOPE_ID,
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=PEER_PERSONA_ID,
        )

    profile = BehavioralOneClickProfile(
        mode="role_monotonicity",
        completion="behavioral_phase_only",
        envelope_id=ENVELOPE_ID,
        source_persona_id=SOURCE_PERSONA_ID,
        peer_persona_id=PEER_PERSONA_ID,
        role_monotonicity={"schema_version": 1},
    )

    assert profile.role_monotonicity == {"schema_version": 1}
    assert profile.is_behavioral_phase_only is True


def test_role_monotonicity_profile_requires_phase_only_completion():
    with pytest.raises(
        ValidationError,
        match=(
            "role-monotonicity one-click requires behavioral_phase_only "
            "completion"
        ),
    ):
        BehavioralOneClickProfile(
            mode="role_monotonicity",
            envelope_id=ENVELOPE_ID,
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=PEER_PERSONA_ID,
            role_monotonicity={"schema_version": 1},
        )


def test_paired_persona_profile_rejects_role_specification():
    with pytest.raises(
        ValidationError,
        match=(
            "role-monotonicity specification requires role_monotonicity mode"
        ),
    ):
        BehavioralOneClickProfile(
            envelope_id=ENVELOPE_ID,
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=PEER_PERSONA_ID,
            role_monotonicity={"schema_version": 1},
        )


def test_capability_effect_profile_requires_exact_specification():
    with pytest.raises(
        ValidationError,
        match=(
            "capability-effect one-click requires an exact capability "
            "specification"
        ),
    ):
        BehavioralOneClickProfile(
            mode="capability_effect",
            completion="behavioral_phase_only",
            envelope_id=ENVELOPE_ID,
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=PEER_PERSONA_ID,
        )

    profile = BehavioralOneClickProfile(
        mode="capability_effect",
        completion="behavioral_phase_only",
        envelope_id=ENVELOPE_ID,
        source_persona_id=SOURCE_PERSONA_ID,
        peer_persona_id=PEER_PERSONA_ID,
        capability_effect=CAPABILITY_EFFECT_SPECIFICATION,
    )

    assert profile.capability_effect == CAPABILITY_EFFECT_SPECIFICATION
    assert profile.is_behavioral_phase_only is True


def test_capability_effect_profile_requires_phase_only_completion():
    with pytest.raises(
        ValidationError,
        match=(
            "capability-effect one-click requires behavioral_phase_only "
            "completion"
        ),
    ):
        BehavioralOneClickProfile(
            mode="capability_effect",
            envelope_id=ENVELOPE_ID,
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=PEER_PERSONA_ID,
            capability_effect=CAPABILITY_EFFECT_SPECIFICATION,
        )


def test_capability_effect_specification_requires_matching_mode():
    with pytest.raises(
        ValidationError,
        match="capability-effect specification requires capability_effect mode",
    ):
        BehavioralOneClickProfile(
            envelope_id=ENVELOPE_ID,
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=PEER_PERSONA_ID,
            capability_effect=CAPABILITY_EFFECT_SPECIFICATION,
        )


@pytest.mark.parametrize(
    "mode",
    ["role_monotonicity", "capability_effect"],
)
def test_role_and_capability_effect_payloads_are_mutually_exclusive(mode):
    with pytest.raises(
        ValidationError,
        match=(
            "role monotonicity and capability effect profiles are mutually "
            "exclusive"
        ),
    ):
        BehavioralOneClickProfile(
            mode=mode,
            completion="behavioral_phase_only",
            envelope_id=ENVELOPE_ID,
            source_persona_id=SOURCE_PERSONA_ID,
            peer_persona_id=PEER_PERSONA_ID,
            role_monotonicity={"schema_version": 1},
            capability_effect=CAPABILITY_EFFECT_SPECIFICATION,
        )


def test_behavioral_phase_summary_is_bounded_and_redacted():
    summary = _bounded_behavioral_phase_summary(
        phase_status="confirmed_finding",
        result={
            "status": "completed",
            "orchestration_receipt": {
                "receipt_id": "receipt:abc",
                "state": "completed",
                "reused": True,
                "reservation_token": "must-not-escape",
            },
            "execution": {
                "status": "completed",
                "cleanup_steps_completed": 2,
                "requests_sent": 7,
                "raw_response": "must-not-escape",
            },
            "capture_pair": {"raw": "must-not-escape"},
        },
        finding={
            "id": "finding-1",
            "type": "cross_principal_object_access",
            "metadata": {"secret": "must-not-escape"},
        },
    )

    assert summary == {
        "status": "confirmed_finding",
        "result_status": "completed",
        "finding_id": "finding-1",
        "finding_type": "cross_principal_object_access",
        "assessment_session_id": None,
        "promotion_state": None,
        "canonical_observation_id": None,
        "canonical_finding_id": None,
        "receipt_id": "receipt:abc",
        "receipt_state": "completed",
        "receipt_reused": True,
        "cleanup_status": "completed",
        "cleanup_steps_completed": 2,
        "profile_mode": None,
        "observation_classification": None,
        "observation_count": None,
        "requests_sent": 7,
        "adaptive_execution_status": None,
        "independent_proof_status": None,
        "reason": None,
    }
    assert "must-not-escape" not in str(summary)


@pytest.mark.asyncio
async def test_behavioral_one_click_runs_exact_profile_and_adds_finding(
    monkeypatch,
):
    from core.server.routers import foundry

    session = _Session()
    finding = {
        "id": "behavioral-finding",
        "type": "State-machine prerequisite enforcement failure",
    }

    async def execute(request, _):
        assert request.target_url == "https://example.test/app"
        assert request.envelope_id == ENVELOPE_ID
        assert request.source_persona_id == SOURCE_PERSONA_ID
        assert request.peer_persona_id == PEER_PERSONA_ID
        assert request.prior_source_records is not None
        assert request.prior_peer_records is not None
        assert _ is True
        return {"status": "completed", "finding": finding}

    monkeypatch.setattr(
        foundry,
        "run_behavioral_authorization_from_url_endpoint",
        execute,
    )

    result = await _run_behavioral_one_click_phase(
        _request(with_prior_capture=True),
        session=session,
    )

    assert result == {"status": "completed", "finding": finding}
    assert session.findings.added == [(finding, True)]
    assert "before ordinary scan traffic" in session.logs[0]
    assert "behavioral-finding" in session.logs[1]


@pytest.mark.asyncio
async def test_capability_effect_profile_forwards_private_scan_context(
    monkeypatch,
):
    from core.server.routers import foundry

    session = _Session()

    async def execute(request, _):
        assert request.capability_effect == CAPABILITY_EFFECT_SPECIFICATION
        assert request.role_monotonicity is None
        assert request._assessment_session_id == session.id
        assert "_assessment_session_id" not in request.model_dump()
        assert _ is True
        return {
            "kind": "capability_effect_one_click",
            "status": "completed",
            "finding": None,
            "finding_confirmed": False,
        }

    monkeypatch.setattr(
        foundry,
        "run_behavioral_authorization_from_url_endpoint",
        execute,
    )

    request = ScanRequest(
        target="https://example.test/app",
        mode="bug_bounty",
        behavioral_one_click={
            "mode": "capability_effect",
            "completion": "behavioral_phase_only",
            "envelope_id": ENVELOPE_ID,
            "source_persona_id": SOURCE_PERSONA_ID,
            "peer_persona_id": PEER_PERSONA_ID,
            "capability_effect": CAPABILITY_EFFECT_SPECIFICATION,
            "_assessment_session_id": "attacker-supplied",
        },
    )

    result = await _run_behavioral_one_click_phase(request, session=session)

    assert result["kind"] == "capability_effect_one_click"
    assert session.findings.added == []


@pytest.mark.parametrize(
    ("promotion_state", "expected_phase_status", "expected_finding_id"),
    [
        ("promoted", "confirmed_finding", f"finding:{'6' * 64}"),
        ("canonical_result_inactive", "completed_no_finding", None),
    ],
)
@pytest.mark.asyncio
async def test_gate_on_capability_scan_reports_only_canonical_result(
    monkeypatch,
    promotion_state,
    expected_phase_status,
    expected_finding_id,
):
    from core.server.routers import foundry, scans

    monkeypatch.setenv(
        "SENTINELFORGE_BEHAVIOR_CAPABILITY_FINDING_PROMOTION",
        "1",
    )
    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)
    session = _Session()
    state.scan_state = {"session_id": session.id}

    original_session_id = "original-assessment-session"
    source_receipt_id = f"behavioral-{'4' * 64}"
    canonical_observation_id = f"observation:{'5' * 64}"
    canonical_finding_id = f"finding:{'6' * 64}"
    legacy_candidate_id = f"capability_effect_candidate:{'7' * 64}"

    async def execute(request, _):
        assert request.capability_effect == CAPABILITY_EFFECT_SPECIFICATION
        assert request.role_monotonicity is None
        assert request._assessment_session_id == session.id
        assert "_assessment_session_id" not in request.model_dump()
        assert _ is True
        return {
            "kind": "capability_effect_one_click",
            "status": "already_executed",
            "assessment_session_id": original_session_id,
            "finding": None,
            "finding_confirmed": False,
            "finding_candidate_ref": legacy_candidate_id,
            "finding_candidate": {
                "schema_version": 1,
                "candidate_id": legacy_candidate_id,
                "adversarial_triage_required": True,
                "promotion_authority": False,
                "finding_authority": False,
            },
            "capability_effect_promotion": {
                "schema_version": 1,
                "slice": "R5D10",
                "execution_id": source_receipt_id,
                "assessment_session_id": original_session_id,
                "source_receipt_id": source_receipt_id,
                "execution_state": "completed",
                "evidence_classification": "eligible_replay_leak",
                "promotion_state": promotion_state,
                "reason_code": promotion_state,
                "canonical_observation_id": canonical_observation_id,
                "canonical_finding_id": canonical_finding_id,
                "permitted_next_local_action": None,
            },
            "orchestration_receipt": {
                "receipt_id": f"behavioral-{'8' * 64}",
                "state": "completed",
                "reused": True,
            },
        }

    legacy_route = AsyncMock(
        side_effect=AssertionError("legacy capability candidate was routed")
    )
    monkeypatch.setattr(
        foundry,
        "run_behavioral_authorization_from_url_endpoint",
        execute,
    )
    monkeypatch.setattr(
        scans,
        "_route_completed_behavioral_finding",
        legacy_route,
    )

    request = ScanRequest(
        target="https://example.test/app",
        mode="bug_bounty",
        behavioral_one_click={
            "mode": "capability_effect",
            "completion": "behavioral_phase_only",
            "envelope_id": ENVELOPE_ID,
            "source_persona_id": SOURCE_PERSONA_ID,
            "peer_persona_id": PEER_PERSONA_ID,
            "capability_effect": CAPABILITY_EFFECT_SPECIFICATION,
        },
    )

    result = await _run_behavioral_one_click_phase(request, session=session)

    legacy_route.assert_not_awaited()
    assert session.findings.added == []
    assert (
        result["capability_effect_promotion"]["assessment_session_id"]
        == original_session_id
    )
    summary = state.scan_state["behavioral_one_click"]
    assert summary["status"] == expected_phase_status
    assert summary["assessment_session_id"] == original_session_id
    assert summary["promotion_state"] == promotion_state
    assert summary["canonical_observation_id"] == canonical_observation_id
    assert summary["canonical_finding_id"] == canonical_finding_id
    assert summary["finding_id"] == expected_finding_id
    assert legacy_candidate_id not in str(summary)


@pytest.mark.asyncio
async def test_behavioral_one_click_restores_cached_omission_finding(
    monkeypatch,
):
    from core.server.routers import foundry

    session = _Session()
    finding = OmissionCapabilityFinding.build(
        confirmation_id=f"fresh_omission_confirmation:{'4' * 64}",
        experiment_id=f"omission_experiment:{'5' * 64}",
        terminal_operation_id=f"action:{'6' * 64}",
        lifecycle_id=f"owned_lifecycle:{'7' * 64}",
        provenance_root="8" * 64,
    )

    async def execute(_request, _):
        return {
            "status": "already_executed",
            "kind": "fresh_omission_confirmation",
            "finding_authority": True,
            "finding_ref": finding.finding_id,
            "confirmation_id": finding.confirmation_id,
            "experiment_id": finding.experiment_id,
            "terminal_operation_id": finding.terminal_operation_id,
            "lifecycle_id": finding.lifecycle_id,
            "provenance_root": finding.provenance_root,
        }

    monkeypatch.setattr(
        foundry,
        "run_behavioral_authorization_from_url_endpoint",
        execute,
    )

    await _run_behavioral_one_click_phase(_request(), session=session)

    restored, persist = session.findings.added[0]
    assert restored["id"] == finding.finding_id
    assert restored["metadata"]["finding_authority"] is True
    assert persist is True


@pytest.mark.asyncio
async def test_behavioral_one_click_restores_receipt_bound_graph_finding(
    monkeypatch,
):
    from core.behavior.normalize import stable_hash
    from core.server.routers import foundry, scans

    session = _Session()
    terminal_refs = [
        f"graph_bound_terminal_observation:{digit * 64}"
        for digit in ("1", "2", "3")
    ]
    cleanup_refs = [
        f"graph_bound_cleanup_evidence:{digit * 64}"
        for digit in ("4", "5", "6", "7", "8", "9")
    ]
    oracle_requirement_id = (
        f"prerequisite_effect_oracle_requirement:{'a' * 64}"
    )
    plan_id = f"graph_bound_prepared_request_plan:{'b' * 64}"
    effect_witness_ref = (
        f"graph_bound_independent_effect_witness:{'c' * 64}"
    )
    finding_candidate_ref = stable_hash(
        "graph_bound_prerequisite_candidate",
        {
            "oracle_requirement_id": oracle_requirement_id,
            "plan_id": plan_id,
            "family": "omission",
            "terminal_evidence_refs": terminal_refs,
            "effect_witness_ref": effect_witness_ref,
            "verdict": "confirmed",
        },
    )
    selection = {
        "payout_goal_plan_id": f"payout_goal_plan:{'d' * 64}",
        "payout_candidate_id": f"payout_goal_candidate:{'e' * 64}",
        "payout_goal_id": f"security_witness_goal:{'f' * 64}",
        "payout_terminal_operation_id": f"action:{'1' * 64}",
        "specification_id": (
            f"graph_bound_prerequisite_experiment:{'2' * 64}"
        ),
        "plan_id": plan_id,
        "graph_target_ref": f"security_obligation_target:{'3' * 64}",
        "graph_digest": f"security_obligation_graph:{'4' * 64}",
    }
    outcome = {
        "schema_version": 1,
        "kind": "graph_bound_prerequisite_execution",
        "mode": "behavioral_graph_bound_prerequisite_execution_v1",
        "status": "already_executed",
        "receipt_state": "completed",
        "claim_contract_id": (
            f"graph_bound_execution_claim_contract:{'5' * 64}"
        ),
        "capture_freshness_ref": (
            f"graph_bound_capture_freshness:{'0' * 64}"
        ),
        "plan_id": plan_id,
        "family": "omission",
        "provisioning_id": (
            f"graph_bound_fresh_world_provisioning:{'6' * 64}"
        ),
        "oracle_requirement_id": oracle_requirement_id,
        "reference_state_id": f"state:{'7' * 64}",
        "oracle_evaluation_id": (
            f"graph_bound_prerequisite_oracle_evaluation:{'8' * 64}"
        ),
        "oracle_verdict": "confirmed",
        "effect_witness_ref": effect_witness_ref,
        "runtime_value_inequality_ref": (
            "graph_bound_runtime_value_inequality_attestation:"
            f"{'9' * 64}"
        ),
        "terminal_evidence_refs": terminal_refs,
        "cleanup_evidence_refs": cleanup_refs,
        "cleanup_status": "verified",
        "cleanup_steps_attempted": 3,
        "cleanup_steps_completed": 3,
        "cleanup_verifications_attempted": 3,
        "cleanup_verifications_completed": 3,
        "ownership_grants_removed": 3,
        "target_requests_sent": 14,
        "orphaned_owned_state_possible": False,
        "provenance_root": "a" * 64,
        "finding_candidate_ref": finding_candidate_ref,
        "finding_confirmed": True,
        "adversarial_triage_required": True,
        "promotion_authority": False,
        "finding_authority": False,
        **selection,
        "selection_ref": stable_hash(
            "graph_bound_one_click_selection",
            selection,
        ),
        "orchestration_receipt": {
            "receipt_id": f"behavioral-{'b' * 64}",
            "state": "completed",
            "reused": True,
        },
    }

    async def execute(_request, _):
        return dict(outcome)

    async def route(_req, *, session, result, finding):
        assert result["selection_ref"] == outcome["selection_ref"]
        return finding

    monkeypatch.setattr(
        foundry,
        "run_behavioral_authorization_from_url_endpoint",
        execute,
    )
    monkeypatch.setattr(scans, "_route_completed_behavioral_finding", route)

    await _run_behavioral_one_click_phase(_request(), session=session)

    restored, persist = session.findings.added[0]
    assert restored["id"] == finding_candidate_ref
    assert restored["tool"] == "behavioral_graph_bound_prerequisite"
    assert restored["metadata"]["selection_ref"] == outcome["selection_ref"]
    assert persist is True


@pytest.mark.asyncio
async def test_behavioral_one_click_routes_receipt_bound_role_finding(
    monkeypatch,
    tmp_path,
):
    from core.base.task_router import TaskRouter
    from core.behavior.active import CONTROLLED_WORKFLOW
    from core.behavior.normalize import stable_hash
    from core.behavior.receipts import (
        BehavioralReceiptStore,
        redacted_receipt_context,
        redacted_role_protected_effect_execution_outcome,
        request_fingerprint,
    )
    from core.behavior.role_monotonicity import ROLE_MONOTONICITY_WORKFLOW
    from core.behavior.role_monotonicity_one_click import (
        RoleMonotonicityFindingCandidate,
    )
    from core.foundry.authorization import create_envelope
    from core.foundry.vault import PersonaVault
    from core.server.routers import foundry

    monkeypatch.setenv(
        "SENTINELFORGE_PERSONA_VAULT",
        str(tmp_path / "personas"),
    )
    monkeypatch.setenv(
        "SENTINELFORGE_AUTHZ_STORE",
        str(tmp_path / "authorizations"),
    )
    monkeypatch.setenv(
        "SENTINELFORGE_BEHAVIOR_RECEIPTS",
        str(tmp_path / "receipts"),
    )
    vault = PersonaVault()
    higher = vault.add_persona(
        label="role-higher",
        email="role-higher@research.example",
    )
    lower = vault.add_persona(
        label="role-lower",
        email="role-lower@research.example",
    )
    envelope = create_envelope(
        researcher_identity="researcher",
        target_handle="example",
        authorized_origins=["https://example.test"],
        authorization_basis="owned role monotonicity test",
        allowed_workflows=[CONTROLLED_WORKFLOW, ROLE_MONOTONICITY_WORKFLOW],
        disclosure_attestation=True,
    )
    role_specification = {"schema_version": 1, "test_ref": "exact-role-spec"}
    request = ScanRequest(
        target="https://example.test/app",
        mode="bug_bounty",
        behavioral_one_click=BehavioralOneClickProfile(
            mode="role_monotonicity",
            completion="behavioral_phase_only",
            envelope_id=envelope.envelope_id,
            source_persona_id=higher.persona_id,
            peer_persona_id=lower.persona_id,
            role_monotonicity=role_specification,
        ),
    )
    selection = {
        "payout_goal_plan_id": f"payout_goal_plan:{'0' * 64}",
        "payout_candidate_id": f"payout_goal_candidate:{'1' * 64}",
        "payout_goal_id": f"security_witness_goal:{'2' * 64}",
        "payout_terminal_operation_id": f"action:{'3' * 64}",
        "specification_id": (
            f"role_monotonicity_one_click_specification:{'4' * 64}"
        ),
        "proof_id": f"role_monotonicity_proof:{'5' * 64}",
        "request_binding_id": (
            f"role_monotonicity_request_binding:{'6' * 64}"
        ),
        "effect_observation_binding_id": (
            f"role_protected_effect_observation_binding:{'7' * 64}"
        ),
        "graph_target_ref": f"security_obligation_target:{'8' * 64}",
        "graph_digest": f"security_obligation_graph:{'9' * 64}",
        "role_receipt_id": f"behavioral-{'a' * 64}",
    }
    effect_refs = [
        f"role_protected_effect_observation:{digit * 64}"
        for digit in ("0", "1", "2", "3", "4")
    ]
    oracle_id = f"role_monotonicity_oracle:{'b' * 64}"
    active_witness = f"role_active_effect_witness:{'c' * 64}"
    revoked_witness = f"role_revoked_effect_witness:{'d' * 64}"
    candidate_payload = {
        "oracle_id": oracle_id,
        "observation_binding_id": selection[
            "effect_observation_binding_id"
        ],
        "verdict": "confirmed_active_escalation",
        "observation_refs": effect_refs,
        "active_effect_witness_ref": active_witness,
        "revoked_effect_witness_ref": revoked_witness,
    }
    outcome = redacted_role_protected_effect_execution_outcome(
        {
            "kind": "role_protected_effect_execution",
            "mode": "behavioral_role_protected_effect_execution_v1",
            "status": "confirmed_active_escalation",
            "receipt_state": "completed",
            "claim_contract_id": (
                "role_monotonicity_execution_claim_contract:"
                f"{'e' * 64}"
            ),
            "oracle_id": oracle_id,
            "oracle_evaluation_id": (
                "role_protected_effect_oracle_evaluation:"
                f"{'f' * 64}"
            ),
            "oracle_verdict": "confirmed_active_escalation",
            "active_membership_observation_ref": (
                f"role_membership_state_observation:{'a' * 64}"
            ),
            "revoked_membership_observation_ref": (
                f"role_membership_state_observation:{'b' * 64}"
            ),
            "effect_observation_refs": effect_refs,
            "active_effect_witness_ref": active_witness,
            "revoked_effect_witness_ref": revoked_witness,
            "cleanup_status": "verified",
            "target_requests_sent": 8,
            "target_request_may_have_been_sent": False,
            "orphaned_owned_state_possible": False,
            "provenance_root": "c" * 64,
            "finding_candidate_ref": stable_hash(
                "role_monotonicity_finding_candidate",
                candidate_payload,
            ),
            "finding_confirmed": True,
            "adversarial_triage_required": True,
            "promotion_authority": False,
            "finding_authority": False,
            **selection,
            "selection_ref": stable_hash(
                "role_monotonicity_one_click_selection",
                selection,
            ),
        }
    )
    store = BehavioralReceiptStore()
    fingerprint = request_fingerprint(
        {"test": "scan-role-receipt", "selection_ref": outcome["selection_ref"]}
    )
    reservation = store.reserve(
        fingerprint,
        context=redacted_receipt_context(
            target_origin="https://example.test",
            envelope_id=envelope.envelope_id,
            source_persona_id=higher.persona_id,
            peer_persona_id=lower.persona_id,
        ),
    )
    receipt = store.complete(
        fingerprint,
        reservation_token=reservation.reservation_token,
        outcome=outcome,
    )
    cached = {
        **outcome,
        "status": "already_executed",
        "orchestration_receipt": {
            "receipt_id": receipt.receipt_id,
            "state": receipt.state,
            "reused": True,
        },
    }
    expected_finding = (
        RoleMonotonicityFindingCandidate.from_completed_outcome(cached)
        .to_finding()
    )

    async def execute(foundry_request, _):
        assert foundry_request.role_monotonicity == role_specification
        assert _ is True
        return dict(cached)

    class RecordingRouter:
        async def handle_tool_output(self, **kwargs):
            proof = kwargs["completed_behavioral_proof"]
            assert proof.receipt_id == receipt.receipt_id
            assert proof.provenance_root == outcome["provenance_root"]
            assert kwargs["scanner_findings"] == (expected_finding,)
            canonical = dict(expected_finding)
            canonical["metadata"] = {
                **expected_finding["metadata"],
                "canonical_route": True,
            }
            return {"findings": [canonical]}

    monkeypatch.setattr(
        foundry,
        "run_behavioral_authorization_from_url_endpoint",
        execute,
    )
    monkeypatch.setattr(
        TaskRouter,
        "instance",
        staticmethod(lambda: RecordingRouter()),
    )
    session = _Session()

    result = await _run_behavioral_one_click_phase(request, session=session)

    assert result["finding"]["metadata"]["canonical_route"] is True
    restored, persist = session.findings.added[0]
    assert restored == result["finding"]
    assert persist is True


@pytest.mark.asyncio
async def test_graph_finding_without_durable_receipt_is_not_persisted(
    monkeypatch,
):
    from core.server.routers import foundry

    session = _Session()

    async def execute(_request, _):
        return {
            "status": "confirmed",
            "kind": "graph_bound_prerequisite_execution",
            "finding": {
                "id": f"graph_bound_prerequisite_candidate:{'a' * 64}",
                "type": "State-machine prerequisite enforcement failure",
            },
        }

    monkeypatch.setattr(
        foundry,
        "run_behavioral_authorization_from_url_endpoint",
        execute,
    )

    with pytest.raises(
        ValueError,
        match="specialized behavioral finding requires a durable orchestration receipt",
    ):
        await _run_behavioral_one_click_phase(_request(), session=session)

    assert session.findings.added == []


@pytest.mark.asyncio
async def test_behavioral_one_click_denial_fails_before_scan_traffic(
    monkeypatch,
):
    from core.server.routers import foundry

    state = ApplicationState()
    state.scan_state = {"session_id": "behavioral-direct-session"}
    monkeypatch.setattr(ApplicationState, "_instance", state)
    session = _Session()

    async def deny(_request, _):
        raise HTTPException(status_code=409, detail="signed workflow missing")

    monkeypatch.setattr(
        foundry,
        "run_behavioral_authorization_from_url_endpoint",
        deny,
    )

    with pytest.raises(SentinelError) as raised:
        await _run_behavioral_one_click_phase(_request(), session=session)

    assert raised.value.code == ErrorCode.AUTH_PERMISSION_DENIED
    assert raised.value.details == {
        "phase": "behavioral_one_click",
        "status_code": 409,
        "reason": "signed workflow missing",
    }
    assert session.findings.added == []
    assert state.scan_state["behavioral_one_click"] == {
        "status": "refused",
        "result_status": None,
        "finding_id": None,
        "finding_type": None,
        "assessment_session_id": None,
        "promotion_state": None,
        "canonical_observation_id": None,
        "canonical_finding_id": None,
        "receipt_id": None,
        "receipt_state": None,
        "receipt_reused": None,
        "cleanup_status": None,
        "cleanup_steps_completed": None,
        "profile_mode": None,
        "observation_classification": None,
        "observation_count": None,
        "requests_sent": None,
        "adaptive_execution_status": None,
        "independent_proof_status": None,
        "reason": "signed workflow missing",
    }


@pytest.mark.asyncio
async def test_scan_without_behavioral_profile_is_unchanged():
    session = SimpleNamespace()
    request = ScanRequest(target="https://example.test")

    assert (
        await _run_behavioral_one_click_phase(request, session=session)
        is None
    )


@pytest.mark.asyncio
async def test_anonymous_passive_profile_surfaces_observation_without_finding(
    monkeypatch,
):
    from core.server.routers import scans

    state = ApplicationState()
    state.scan_state = {"session_id": "behavioral-direct-session"}
    monkeypatch.setattr(ApplicationState, "_instance", state)
    session = _Session()
    result = {
        "kind": "passive_visibility_observation",
        "mode": "behavioral_anonymous_passive_visibility_v1",
        "status": "completed",
        "finding_authority": False,
        "finding_confirmed": False,
        "observation": {
            "classification": "preexisting_passive_visibility",
            "discovered_public_page_count": 1,
        },
        "execution": {"status": "completed", "mutations": 0},
        "adaptive_execution": {"status": "skipped"},
        "independent_proof": {"status": "skipped"},
        "orchestration_receipt": None,
    }

    async def execute(_request, *, session):
        assert session is not None
        return result

    monkeypatch.setattr(
        scans,
        "_run_anonymous_passive_one_click_phase",
        execute,
    )
    request = ScanRequest(
        target="https://example.test/",
        mode="bug_bounty",
        behavioral_one_click={
            "mode": "anonymous_passive",
            "envelope_id": ENVELOPE_ID,
        },
    )

    observed = await _run_behavioral_one_click_phase(request, session=session)

    assert observed == result
    assert session.findings.added == []
    summary = state.scan_state["behavioral_one_click"]
    assert summary["status"] == "passive_visibility_observed"
    assert summary["observation_classification"] == (
        "preexisting_passive_visibility"
    )
    assert summary["observation_count"] == 1
    assert summary["adaptive_execution_status"] == "skipped"
    assert summary["independent_proof_status"] == "skipped"
    assert summary["receipt_id"] is None


@pytest.mark.asyncio
async def test_anonymous_passive_scan_skips_reasoning_tools_and_verification(
    monkeypatch,
):
    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)

    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr(
        "core.server.routers.scans.Database.instance",
        lambda: database,
    )
    monkeypatch.setattr("core.base.session.ScanSession", _RunnerSession)
    monkeypatch.setattr(
        "core.toolkit.tools.get_installed_tools",
        lambda: {"nuclei_safe": object()},
    )
    event_bus = _RunnerEventBus()
    monkeypatch.setattr("core.cortex.events.get_event_bus", lambda: event_bus)

    async def execute(_request, *, session):
        return {
            "kind": "passive_visibility_observation",
            "status": "completed",
            "finding_authority": False,
            "finding_confirmed": False,
            "execution": {"status": "completed", "mutations": 0},
        }

    monkeypatch.setattr(
        "core.server.routers.scans._run_behavioral_one_click_phase",
        execute,
    )
    reasoning_called = False

    async def forbidden_reasoning(**_kwargs):
        nonlocal reasoning_called
        reasoning_called = True
        raise AssertionError("passive-only scan must not start ordinary reasoning")

    monkeypatch.setattr(
        "core.cortex.reasoning.reasoning_engine.start_scan",
        forbidden_reasoning,
    )

    session_id = await begin_scan_logic(
        ScanRequest(
            target="https://example.test/app",
            mode="bug_bounty",
            scope=["https://example.test"],
            scope_strict=True,
            behavioral_one_click={
                "mode": "anonymous_passive",
                "envelope_id": ENVELOPE_ID,
            },
        )
    )
    await state.active_scan_task

    session = await state.get_session(session_id)
    assert state.scan_state["status"] == "completed"
    assert session.status == "completed"
    assert reasoning_called is False
    registry = session.scope_context.registry
    assert registry.resolve("https://example.test/app").verdict == ScopeDecision.ALLOW
    assert registry.resolve("https://example.test/other").verdict == ScopeDecision.ALLOW
    assert registry.resolve("http://example.test/other").verdict != ScopeDecision.ALLOW
    assert registry.resolve("https://example.test:444/other").verdict != ScopeDecision.ALLOW
    assert registry.resolve("https://outside.test/app").verdict != ScopeDecision.ALLOW


def test_accountless_share_and_val_profiles_require_exact_phase_authority():
    from core.server.routers import anonymous_one_use as val
    from core.server.routers import h1_doppler_share_trial as trial

    share = ScanRequest(
        target=trial.HOME, mode="bug_bounty", bounty_handle="doppler",
        behavioral_one_click={
            "mode": "h1_doppler_share",
            "completion": "behavioral_phase_only",
            "envelope_id": ENVELOPE_ID,
        },
    )
    assert share.behavioral_one_click.is_h1_doppler_share
    assert share.behavioral_one_click.is_behavioral_phase_only
    with pytest.raises(ValidationError, match="exact Doppler target and live handle"):
        ScanRequest(
            target=trial.SEND, mode="bug_bounty", bounty_handle="doppler",
            behavioral_one_click=share.behavioral_one_click,
        )
    with pytest.raises(ValidationError, match="exact Doppler target and live handle"):
        ScanRequest(
            target=trial.HOME, mode="bug_bounty", bounty_handle="other",
            behavioral_one_click=share.behavioral_one_click,
        )
    with pytest.raises(ValidationError, match="behavioral_phase_only"):
        BehavioralOneClickProfile(
            mode="h1_doppler_share", envelope_id=ENVELOPE_ID,
        )
    with pytest.raises(ValidationError, match="forbids personas"):
        BehavioralOneClickProfile(
            mode="h1_doppler_share", completion="behavioral_phase_only",
            envelope_id=ENVELOPE_ID, source_persona_id=SOURCE_PERSONA_ID,
        )

    owned = ScanRequest(
        target=val._CREATE_URL, mode="bug_bounty", scope=[val.VAL_ORIGIN],
        behavioral_one_click={
            "mode": "val_s26_race", "completion": "behavioral_phase_only",
            "envelope_id": ENVELOPE_ID,
        },
    )
    assert owned.behavioral_one_click.is_val_s26_race
    with pytest.raises(ValidationError, match="exact owned target and origin scope"):
        ScanRequest(
            target=val._CREATE_URL, mode="bug_bounty",
            behavioral_one_click=owned.behavioral_one_click,
        )
    with pytest.raises(ValidationError, match="exact owned target and origin scope"):
        ScanRequest(
            target=val._CREATE_URL, mode="bug_bounty",
            scope=[val._CREATE_URL],
            behavioral_one_click=owned.behavioral_one_click,
        )


@pytest.mark.parametrize(
    ("effect_status", "receipt_state", "effect_state", "owned_state_possible",
     "count", "phase_status"),
    [
        ("paired_read_denied_observed", "completed", "completed", True, 6,
         "completed_no_finding"),
        ("concurrent_double_read_candidate_cleanup_unverified", "completed",
         "completed", True, 6, "completed_no_finding"),
        ("aborted", "aborted", "aborted", True, None, "aborted"),
        ("aborted", "completed", "not_started", True, 2, "aborted"),
        ("aborted", "completed", "unsettled", True, None, "aborted"),
        ("aborted", "aborted", "not_started", False, None, "aborted"),
    ],
)
@pytest.mark.asyncio
async def test_h1_share_scan_phase_has_bounded_no_finding_result(
    monkeypatch, effect_status, receipt_state, effect_state,
    owned_state_possible, count, phase_status,
):
    from core.server.routers import h1_doppler_share_scan as share_scan
    from core.server.routers import h1_doppler_share_trial as trial
    from core.server.routers import scans

    state = ApplicationState()
    state.scan_state = {"session_id": "behavioral-direct-session"}
    monkeypatch.setattr(ApplicationState, "_instance", state)
    session = _Session()
    session.target = trial.HOME
    admission = SimpleNamespace(
        handle="doppler", target_origin=trial.ORIGIN,
        authorization_envelope_id=ENVELOPE_ID,
        allows=lambda url: url in {trial.HOME, trial.SEND},
    )
    session.scope_context = SimpleNamespace(
        scan_id=session.id, h1_active_admission=admission,
        identity_headers={"X-HackerOne-Research": "owned"},
        h1_required_per_request_header="X-HackerOne-Research",
    )
    monkeypatch.setattr(
        scans, "_behavioral_scan_scope_authorizer",
        lambda _session: lambda url: url in {trial.HOME, trial.SEND},
    )
    received = []

    async def execute(*, session, envelope_id, scan_scope_filter):
        received.append((session.id, envelope_id))
        assert session.scope_context.identity_headers == {
            "X-HackerOne-Research": "owned",
        }
        assert scan_scope_filter(trial.HOME)
        assert scan_scope_filter(trial.SEND)
        assert not scan_scope_filter(trial.ORIGIN + "/s/denied-by-scan")
        result = {
            "kind": "h1_doppler_share_scan_attempt",
            "mode": "h1_doppler_share",
            "status": effect_status,
            "finding": None, "finding_confirmed": False,
            "finding_authority": False, "promotion_authority": False,
            "cleanup_verified": False,
            "effect_state": effect_state,
            "orphaned_owned_state_possible": owned_state_possible,
            "source_create_receipt_id": "behavioral-" + "a" * 64,
            "orchestration_receipt": {
                "receipt_id": "behavioral-" + "a" * 64,
                "state": receipt_state,
            },
            "private_capture_ref": "must-not-leak",
        }
        if count is not None:
            result["application_request_count"] = count
        return result

    monkeypatch.setattr(share_scan, "run_h1_doppler_share_scan_attempt", execute)
    monkeypatch.setattr(
        "core.server.ordinary_orchestration.OrdinaryClickOrchestrationConfig.from_environment",
        lambda: SimpleNamespace(enabled=True),
    )
    request = ScanRequest(
        target=trial.HOME, mode="bug_bounty", bounty_handle="doppler",
        behavioral_one_click={
            "mode": "h1_doppler_share",
            "completion": "behavioral_phase_only",
            "envelope_id": ENVELOPE_ID,
        },
    )
    result = await _run_behavioral_one_click_phase(request, session=session)

    assert received == [(session.id, ENVELOPE_ID)]
    assert result["status"] == effect_status
    assert "must-not-leak" not in str(result)
    assert session.findings.added == []
    summary = state.scan_state["behavioral_one_click"]
    assert summary["status"] == phase_status
    assert summary["result_status"] == effect_status
    assert summary["receipt_id"] == "behavioral-" + "a" * 64
    assert summary["receipt_state"] == receipt_state
    assert summary["requests_sent"] == count
    assert summary["effect_state"] == effect_state
    assert summary["owned_state_possible"] is owned_state_possible
    assert summary["finding_id"] is None


@pytest.mark.asyncio
async def test_h1_share_scan_refuses_changed_admission_before_helper(monkeypatch):
    from core.server.routers import h1_doppler_share_scan as share_scan
    from core.server.routers import h1_doppler_share_trial as trial
    from core.server.routers import scans

    state = ApplicationState()
    state.scan_state = {"session_id": "behavioral-direct-session"}
    monkeypatch.setattr(ApplicationState, "_instance", state)
    session = _Session()
    session.target = trial.HOME
    session.scope_context = SimpleNamespace(
        scan_id=session.id,
        h1_active_admission=SimpleNamespace(
            handle="doppler", target_origin=trial.ORIGIN,
            authorization_envelope_id="f" * 32,
            allows=lambda _url: True,
        ),
    )
    monkeypatch.setattr(
        scans, "_behavioral_scan_scope_authorizer",
        lambda _session: lambda _url: True,
    )

    async def forbidden(**_kwargs):
        pytest.fail("changed admission must not dispatch Share work")

    monkeypatch.setattr(share_scan, "run_h1_doppler_share_scan_attempt", forbidden)
    request = ScanRequest(
        target=trial.HOME, mode="bug_bounty", bounty_handle="doppler",
        behavioral_one_click={
            "mode": "h1_doppler_share", "completion": "behavioral_phase_only",
            "envelope_id": ENVELOPE_ID,
        },
    )
    with pytest.raises(SentinelError, match="Behavioral one-click phase was refused"):
        await _run_behavioral_one_click_phase(request, session=session)
    assert session.findings.added == []
    assert state.scan_state["behavioral_one_click"]["status"] == "refused"


@pytest.mark.parametrize(
    "context_fields",
    [
        {"h1_required_per_request_header": "X-HackerOne-Research"},
        {
            "identity_headers": {"X-Other": "owned"},
            "h1_required_per_request_header": "X-HackerOne-Research",
        },
    ],
)
@pytest.mark.asyncio
async def test_h1_share_scan_refuses_missing_required_attribution_before_helper(
    monkeypatch, context_fields,
):
    from core.server.routers import h1_doppler_share_scan as share_scan
    from core.server.routers import h1_doppler_share_trial as trial
    from core.server.routers import scans

    state = ApplicationState()
    state.scan_state = {"session_id": "behavioral-direct-session"}
    monkeypatch.setattr(ApplicationState, "_instance", state)
    session = _Session()
    session.target = trial.HOME
    session.scope_context = SimpleNamespace(
        scan_id=session.id,
        h1_active_admission=SimpleNamespace(
            handle="doppler", target_origin=trial.ORIGIN,
            authorization_envelope_id=ENVELOPE_ID,
            allows=lambda _url: True,
        ),
        **context_fields,
    )
    monkeypatch.setattr(
        scans, "_behavioral_scan_scope_authorizer",
        lambda _session: lambda _url: True,
    )

    async def forbidden(**_kwargs):
        pytest.fail("missing required attribution must stop before target traffic")

    monkeypatch.setattr(share_scan, "run_h1_doppler_share_scan_attempt", forbidden)
    request = ScanRequest(
        target=trial.HOME, mode="bug_bounty", bounty_handle="doppler",
        behavioral_one_click={
            "mode": "h1_doppler_share", "completion": "behavioral_phase_only",
            "envelope_id": ENVELOPE_ID,
        },
    )
    with pytest.raises(SentinelError, match="Behavioral one-click phase was refused"):
        await _run_behavioral_one_click_phase(request, session=session)
    assert state.scan_state["behavioral_one_click"]["status"] == "refused"


@pytest.mark.asyncio
async def test_h1_share_url_scan_calls_registered_attempt_and_surfaces_no_finding(
    monkeypatch,
):
    from core.bounty.h1_active_admission import fetch_h1_active_snapshot
    from core.bounty.h1_client import (
        H1ProgramSnapshot, H1ScopeDTO, H1ScopeElement,
        H1ScopeExclusionsSnapshot, HackerOneClient,
    )
    from core.foundry.authorization import AuthorizationEnvelope
    from core.server.routers import h1_doppler_share_scan as share_scan
    from core.server.routers import h1_doppler_share_trial as trial
    from core.server.routers import h1_doppler_share_effect as effect
    from core.server.routers.scans import get_scan_results

    scope = H1ScopeDTO(
        handle="doppler",
        in_scope=[H1ScopeElement(trial.ORIGIN, "URL", True, "")],
    )
    program = H1ProgramSnapshot(
        "doppler", "Use owned synthetic secrets", "open", "a" * 64,
    )
    monkeypatch.setattr(HackerOneClient, "fetch_via_api", lambda _self, _handle: scope)
    monkeypatch.setattr(
        HackerOneClient, "fetch_program_via_api", lambda _self, _handle: program,
    )
    monkeypatch.setattr(
        HackerOneClient, "fetch_scope_exclusions_via_api",
        lambda _self, _handle: H1ScopeExclusionsSnapshot(
            "doppler", (), "b" * 64,
        ),
    )
    preview = fetch_h1_active_snapshot(
        HackerOneClient(), handle="doppler", target_url=trial.HOME,
    )
    envelope = AuthorizationEnvelope(
        envelope_id=ENVELOPE_ID,
        researcher_identity="test-researcher",
        target_handle="doppler",
        authorized_origins=[trial.ORIGIN],
        authorization_basis=f"Reviewed conduct {preview.required_basis_marker}",
        disclosure_attestation=True,
        allowed_workflows=[trial._CREATE_WORKFLOW_SCAN, effect._RACE_WORKFLOW_SCAN],
    )
    envelope.sign()
    monkeypatch.setattr("core.foundry.authorization.get_envelope", lambda _id: envelope)

    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)
    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    database.get_issues = AsyncMock(return_value=[])
    database.get_session = AsyncMock(return_value=None)
    monkeypatch.setattr("core.server.routers.scans.Database.instance", lambda: database)
    monkeypatch.setattr("core.base.session.ScanSession", _RunnerSession)
    monkeypatch.setattr("core.toolkit.tools.get_installed_tools", lambda: {})
    monkeypatch.setattr("core.cortex.events.get_event_bus", lambda: _RunnerEventBus())

    attempts = []

    async def execute(*, session, envelope_id, scan_scope_filter):
        assert await state.get_session(session.id) is session
        assert session.scope_context.scan_id == session.id
        assert session.scope_context.h1_active_admission.review_digest == preview.review_digest
        assert scan_scope_filter(trial.HOME) and scan_scope_filter(trial.SEND)
        attempts.append((session.id, envelope_id))
        return {
            "kind": "h1_doppler_share_scan_attempt", "mode": "h1_doppler_share",
            "status": "paired_read_denied_observed",
            "finding": None, "finding_confirmed": False,
            "finding_authority": False, "promotion_authority": False,
            "cleanup_verified": False,
            "effect_state": "completed",
            "orphaned_owned_state_possible": True,
            "orchestration_receipt": {
                "receipt_id": "behavioral-" + "c" * 64,
                "state": "completed",
            },
            "application_request_count": 6,
            "private_capture_ref": "must-not-leak",
        }

    monkeypatch.setattr(share_scan, "run_h1_doppler_share_scan_attempt", execute)
    request = ScanRequest(
        target=trial.HOME, mode="bug_bounty", bounty_handle="doppler",
        behavioral_one_click={
            "mode": "h1_doppler_share", "completion": "behavioral_phase_only",
            "envelope_id": ENVELOPE_ID,
        },
    )
    scan_id = await begin_scan_logic(request)
    await state.active_scan_task

    assert attempts == [(scan_id, ENVELOPE_ID)]
    assert state.scan_state["status"] == "completed"
    summary = state.scan_state["behavioral_one_click"]
    assert summary["status"] == "completed_no_finding"
    assert summary["result_status"] == "paired_read_denied_observed"
    assert summary["receipt_id"] == "behavioral-" + "c" * 64
    assert summary["requests_sent"] == 6
    assert summary["effect_state"] == "completed"
    assert summary["owned_state_possible"] is True
    assert summary["finding_id"] is None
    assert "must-not-leak" not in str(summary)

    read_model = SimpleNamespace(
        revision=0, finding_views=lambda: [],
        filter_cited_issues=lambda _issues: [], evidence_views=lambda: [],
    )
    monkeypatch.setattr(
        "core.epistemic.ledger.load_canonical_session_read_model",
        lambda _id: read_model,
    )
    monkeypatch.setattr(
        "core.cortex.canonical_graph.build_causal_graph_snapshot",
        lambda _model, issues: SimpleNamespace(
            graph_dto={"count": {"edges": 0}, "edges": []},
            attack_path_contract={},
        ),
    )
    results = await get_scan_results()
    assert results["canonical_revision"] == read_model.revision
    assert results["findings"] == []
    assert results["behavioral_one_click"] == summary
    assert results["summary"]["counts"]["findings"] == 0


@pytest.mark.asyncio
async def test_val_s26_race_scan_surfaces_verdict_without_finding(monkeypatch):
    from core.server.routers import anonymous_one_use as val
    from core.server.routers import scans

    state = ApplicationState()
    state.scan_state = {"session_id": "behavioral-direct-session"}
    monkeypatch.setattr(ApplicationState, "_instance", state)
    session = _Session()
    session.target = val._CREATE_URL
    session.scope_context = SimpleNamespace(
        scan_id=session.id,
        registry=SimpleNamespace(permits_unrestricted_origin=lambda _url: True),
    )
    monkeypatch.setattr(
        scans, "_behavioral_scan_scope_authorizer",
        lambda _session: lambda url: url == val._CREATE_URL,
    )

    async def observe(request, _):
        assert request.envelope_id == ENVELOPE_ID
        assert request.reviewed_profile_ref == val._RACE_PROFILE_REF
        assert _ is True
        return {
            "kind": "anonymous_one_use_race_experiment",
            "reviewed_profile_ref": val._RACE_PROFILE_REF,
            "verdict": "concurrent_double_reveal_observed_cleanup_unverified",
            "request_count": 5, "overlap_arrivals_bound": True,
            "cleanup_verified": False, "finding_authority": False,
            "promotion_authority": False,
            "receipt_id": "behavioral-" + "b" * 64,
            "phase_refs": ["must-not-leak"],
        }

    monkeypatch.setattr(val, "run_val_s26_race", observe)
    monkeypatch.setattr(
        "core.server.ordinary_orchestration.OrdinaryClickOrchestrationConfig.from_environment",
        lambda: SimpleNamespace(enabled=True),
    )
    request = ScanRequest(
        target=val._CREATE_URL, mode="bug_bounty", scope=[val.VAL_ORIGIN],
        behavioral_one_click={
            "mode": "val_s26_race", "completion": "behavioral_phase_only",
            "envelope_id": ENVELOPE_ID,
        },
    )
    result = await _run_behavioral_one_click_phase(request, session=session)

    assert result["status"] == "observed"
    assert "must-not-leak" not in str(result)
    assert session.findings.added == []
    summary = state.scan_state["behavioral_one_click"]
    assert summary["status"] == "completed_no_finding"
    assert summary["result_status"] == "observed"
    assert summary["experiment_verdict"] == (
        "concurrent_double_reveal_observed_cleanup_unverified"
    )
    assert summary["receipt_id"] == "behavioral-" + "b" * 64
    assert summary["requests_sent"] == 5


@pytest.mark.parametrize(
    "scope_line",
    ["https://example.test/only", "https://user@example.test"],
)
@pytest.mark.asyncio
async def test_manual_url_scope_does_not_become_origin_without_bare_host(
    monkeypatch, scope_line,
):
    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        lambda _target: pytest.fail("out-of-scope target must not create a session"),
    )

    with pytest.raises(SentinelError, match="outside the declared scope"):
        await begin_scan_logic(ScanRequest(
            target="https://example.test/app",
            mode="bug_bounty",
            scope=[scope_line],
            scope_strict=True,
        ))


@pytest.mark.parametrize(
    "behavioral_profile",
    [
        {
            "completion": "behavioral_phase_only",
            "envelope_id": ENVELOPE_ID,
            "source_persona_id": SOURCE_PERSONA_ID,
            "peer_persona_id": PEER_PERSONA_ID,
        },
        {
            "mode": "capability_effect",
            "completion": "behavioral_phase_only",
            "envelope_id": ENVELOPE_ID,
            "source_persona_id": SOURCE_PERSONA_ID,
            "peer_persona_id": PEER_PERSONA_ID,
            "capability_effect": CAPABILITY_EFFECT_SPECIFICATION,
        },
    ],
    ids=["paired-persona", "capability-effect"],
)
@pytest.mark.asyncio
async def test_behavioral_phase_only_scan_skips_post_proof_authority(
    monkeypatch,
    behavioral_profile,
):
    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)

    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr(
        "core.server.routers.scans.Database.instance",
        lambda: database,
    )
    monkeypatch.setattr("core.base.session.ScanSession", _RunnerSession)
    monkeypatch.setattr(
        "core.toolkit.tools.get_installed_tools",
        lambda: {"nuclei_safe": object()},
    )
    event_bus = _RunnerEventBus()
    monkeypatch.setattr("core.cortex.events.get_event_bus", lambda: event_bus)

    async def execute(_request, *, session):
        await session.findings.add_finding_async(
            {"id": "graph-finding", "type": "behavioral_graph"},
            persist=True,
        )
        return {
            "kind": "graph_bound_prerequisite_execution",
            "status": "completed",
        }

    monkeypatch.setattr(
        "core.server.routers.scans._run_behavioral_one_click_phase",
        execute,
    )

    async def forbidden_reasoning(**_kwargs):
        raise AssertionError("phase-only scan must not start ordinary reasoning")

    monkeypatch.setattr(
        "core.cortex.reasoning.reasoning_engine.start_scan",
        forbidden_reasoning,
    )

    def active_verification_decision(_mode, *, passive_only):
        assert passive_only is True
        return False

    monkeypatch.setattr(
        "core.server.routers.scans._should_run_active_verification",
        active_verification_decision,
    )

    async def forbidden_finding_gate(*_args, **_kwargs):
        raise AssertionError("phase-only scan must not run the finding verifier")

    monkeypatch.setattr(
        "core.toolkit.finding_verifier.gate",
        forbidden_finding_gate,
    )

    def forbidden_connect(*_args):
        raise AssertionError("phase-only scan must not connect ActionDispatcher")

    dispatcher = SimpleNamespace(
        action_approved=SimpleNamespace(
            connect=forbidden_connect,
            disconnect=lambda *_args: None,
        )
    )
    monkeypatch.setattr(
        "core.base.action_dispatcher.ActionDispatcher.instance",
        lambda: dispatcher,
    )

    session_id = await begin_scan_logic(
        ScanRequest(
            target="https://example.test/",
            mode="bug_bounty",
            scope=["example.test"],
            scope_strict=True,
            behavioral_one_click=behavioral_profile,
        )
    )
    await state.active_scan_task

    session = await state.get_session(session_id)
    assert state.scan_state["status"] == "completed"
    assert session.status == "completed"
    assert session.findings.added == [
        ({"id": "graph-finding", "type": "behavioral_graph"}, True)
    ]
    assert event_bus.scan_starts == [
        ("https://example.test/", [], "behavioral-scan-session")
    ]
    assert state.scan_state["_dispatch_tool"] is None
    assert any(
        "Behavioral phase-only profile completed" in message
        for message in session.logs
    )


@pytest.mark.asyncio
async def test_behavioral_refusal_precedes_reasoning_and_tool_dispatch(
    monkeypatch,
):
    state = ApplicationState()
    monkeypatch.setattr(ApplicationState, "_instance", state)

    database = MagicMock()
    database.init = AsyncMock()
    database.blackbox.enqueue = AsyncMock()
    database.blackbox.flush = AsyncMock()
    monkeypatch.setattr(
        "core.server.routers.scans.Database.instance",
        lambda: database,
    )
    monkeypatch.setattr(
        "core.base.session.ScanSession",
        _RunnerSession,
    )
    monkeypatch.setattr(
        "core.toolkit.tools.get_installed_tools",
        lambda: {},
    )

    event_bus = _RunnerEventBus()
    monkeypatch.setattr(
        "core.cortex.events.get_event_bus",
        lambda: event_bus,
    )

    async def refuse(_request, *, session):
        assert session.id == "behavioral-scan-session"
        raise SentinelError(
            ErrorCode.AUTH_PERMISSION_DENIED,
            "behavioral admission refused",
        )

    reasoning_called = False

    async def forbidden_reasoning(**_kwargs):
        nonlocal reasoning_called
        reasoning_called = True
        raise AssertionError("ordinary reasoning must not start")

    monkeypatch.setattr(
        "core.server.routers.scans._run_behavioral_one_click_phase",
        refuse,
    )
    monkeypatch.setattr(
        "core.cortex.reasoning.reasoning_engine.start_scan",
        forbidden_reasoning,
    )

    session_id = await begin_scan_logic(
        ScanRequest(
            target="https://example.test/app",
            mode="bug_bounty",
            scope=["example.test"],
            scope_strict=True,
            behavioral_one_click={
                "envelope_id": ENVELOPE_ID,
                "source_persona_id": SOURCE_PERSONA_ID,
                "peer_persona_id": PEER_PERSONA_ID,
            },
        )
    )
    await state.active_scan_task

    session = await state.get_session(session_id)
    assert state.scan_state["status"] == "error"
    assert session.status == "error"
    assert reasoning_called is False
    assert event_bus.events[-1].payload["error_code"] == (
        ErrorCode.AUTH_PERMISSION_DENIED.value
    )
