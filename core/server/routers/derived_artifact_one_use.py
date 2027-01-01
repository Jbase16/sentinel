"""Reviewed one-use artifact replay against a privately retained native capture.

The captured member read is the one permitted use. The active request can only
send bounded controls and a replay of that exact read under separate approval.
"""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from core.behavior.derived_artifact_one_use import (
    ONE_USE_ARTIFACT_WORKFLOW,
    OneUseArtifactDenied,
    OneUseArtifactRunner,
    OneUseResponseAssertions,
    _captured_json,
    compile_one_use_artifact_experiment,
    one_use_receipt_fingerprint,
)
from core.behavior.derived_artifact_experiment import (
    DerivedArtifactExperimentDenied,
    PersonaExecutorRoute,
    _unambiguous_locator_value,
)
from core.behavior.derived_artifact_evaluation import ResponseAssertion
from core.behavior.derived_artifact_one_use_independent_evidence import (
    OneUseIndependentEvidenceDenied,
    OneUsePhaseRecorder,
)
from core.behavior.derived_artifact_one_use_promotion import (
    OneUsePromotionDenied,
    OneUsePromotionService,
)
from core.behavior.lineage import (
    ArtifactLineageCandidate,
    LocatorKind,
    ValueLineageLedger,
    ValueLocator,
)
from core.behavior.native_account_binding import (
    NativeAccountBindingDenied,
    verify_native_persona_accounts,
)
from core.behavior.native_capture_store import (
    NativeCaptureStoreError,
    claim_native_ordered_capture_operation,
    load_native_ordered_capture,
    release_native_ordered_capture_operation,
)
from core.behavior.normalize import stable_hash
from core.behavior.receipts import BehavioralReceiptStore, ReceiptStoreError, RESERVED
from core.bounty.h1_active_admission import (
    H1ActiveAdmissionError,
    fetch_h1_active_snapshot,
)
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_derived_assessment_session import (
    H1DerivedAssessmentSessionDenied,
    create_h1_derived_assessment_session,
)
from core.bounty.h1_request_pacing import H1RequestPacer
from core.cortex.execution_policy import CandidateAction, ExecutionPolicy, PolicyExecutor
from core.epistemic.ledger import EvidenceLedger
from core.foundry.h1_airtable_research_identity import (
    AIRTABLE_RESEARCH_EMAIL_POINTER, AIRTABLE_RESEARCH_IDENTITY_FORMAT,
    airtable_research_identity_context,
)
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.foundry.vault import PersonaVault
from core.safety.proof_budget import ProofBudget, endpoint_key
from core.safety.provenance import ProvenanceSink
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.derived_artifact import (
    LocatorInput,
    DenialAssertionInput,
    PhaseRequestInput,
    _bound_sender,
    _controlled_origin,
    _exact_url,
    _profile_headers,
    _profile_request,
)
from core.server.routers.driver import PersonaWindowUnavailable, persona_session_binding
from core.wraith.bola_replay import SNDReplayTransport


router = APIRouter(tags=["foundry"])


class OneUseAckAssertionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: int = Field(strict=True, ge=200, le=299)
    pointer: str = Field(min_length=1, max_length=256, pattern=r"^/")
    expected_value: str | int | bool


class OneUseResponseAssertionsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    wrong_actor_denial: DenialAssertionInput
    wrong_artifact_denial: DenialAssertionInput
    replay_denial: DenialAssertionInput
    cleanup_ack: OneUseAckAssertionInput
    post_cleanup_denial: DenialAssertionInput
    creation_status: int = Field(strict=True, ge=200, le=299)
    issue_status: int = Field(strict=True, ge=200, le=299)
    cleanup_method: Literal["PATCH", "DELETE", "POST"]

    def typed(self) -> OneUseResponseAssertions:
        def assertion(item: DenialAssertionInput | OneUseAckAssertionInput):
            return ResponseAssertion(
                item.status,
                ValueLocator(LocatorKind.RESPONSE_JSON, item.pointer),
                item.expected_value,
            )

        return OneUseResponseAssertions(
            wrong_actor_denial=assertion(self.wrong_actor_denial),
            wrong_artifact_denial=assertion(self.wrong_artifact_denial),
            replay_denial=assertion(self.replay_denial),
            cleanup_ack=assertion(self.cleanup_ack),
            post_cleanup_denial=assertion(self.post_cleanup_denial),
            creation_status=self.creation_status,
            issue_status=self.issue_status,
            cleanup_method=self.cleanup_method,
        )


class OneUseArtifactProfileInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    creation_a_source_ref: str
    creation_b_source_ref: str | None = None
    creation_marker_locator: LocatorInput
    creation_a_resource_locator: LocatorInput
    creation_b_body_locator: LocatorInput
    creation_b_resource_locator: LocatorInput
    issue_request_resource_locator: LocatorInput
    issue_resource_locator: LocatorInput
    issue_member_locator: LocatorInput
    issue_recipient_locator: LocatorInput
    issue_max_uses_locator: LocatorInput
    first_use_request_resource_locator: LocatorInput
    first_use_resource_locator: LocatorInput
    first_use_effect_locator: LocatorInput
    wrong_artifact_resource_locator: LocatorInput
    owner_control_a_resource_locator: LocatorInput
    owner_control_b_resource_locator: LocatorInput
    owner_control_response_resource_locator: LocatorInput
    cleanup_a_resource_locator: LocatorInput
    cleanup_b_resource_locator: LocatorInput
    member_handle: str = Field(min_length=1, max_length=128)
    marker: str = Field(min_length=8, max_length=128, repr=False)
    control_body: str = Field(min_length=1, max_length=4096, repr=False)
    identity_response_format: Literal["val_settings_html", "json_email", "airtable_hydration_cookie"] = "val_settings_html"
    identity_email_pointer: str | None = Field(default=None, max_length=256)
    member_headers: dict[str, str] = Field(default_factory=dict)
    wrong_artifact: PhaseRequestInput
    owner_control_a: PhaseRequestInput
    owner_control_b: PhaseRequestInput
    cleanup_a: PhaseRequestInput
    cleanup_b: PhaseRequestInput
    assertions: OneUseResponseAssertionsInput
    h1_min_request_interval_seconds: float | None = Field(
        default=None, strict=True, ge=0.25, le=10.0,
    )

    def reference(self) -> str:
        material = self.model_dump(mode="json")
        if self.creation_b_source_ref is None:
            del material["creation_b_source_ref"]
        if self.h1_min_request_interval_seconds is None:
            del material["h1_min_request_interval_seconds"]
        if self.identity_response_format == "val_settings_html":
            del material["identity_response_format"]
            if self.identity_email_pointer is None:
                del material["identity_email_pointer"]
        return stable_hash("derived_one_use_profile", material)


def _creation_b_source_ref(
    ledger: ValueLineageLedger,
    candidate: ArtifactLineageCandidate,
    profile: OneUseArtifactProfileInput,
    *,
    owner_persona_id: str,
    target_origin: str,
) -> str:
    """Select the sole private owner creation matching the reviewed B controls."""

    if profile.creation_b_source_ref is not None:
        return profile.creation_b_source_ref
    observations = {item.source_ref: item for item in ledger.observations}
    source_a = observations.get(profile.creation_a_source_ref)
    issue = observations.get(candidate.producer_source_ref)
    if source_a is None or issue is None or source_a.record_index >= issue.record_index:
        raise OneUseArtifactDenied("one_use_creation_b_source_unavailable")
    create_a = ledger._record(source_a.source_ref)
    creation_url = create_a.get("url")
    a_resource = _unambiguous_locator_value(
        create_a, profile.creation_a_resource_locator.value(),
    )
    body_locator = profile.creation_b_body_locator.value()
    resource_locator = profile.creation_b_resource_locator.value()
    matches: list[str] = []
    for item in ledger.observations:
        if not source_a.record_index < item.record_index < issue.record_index:
            continue
        if item.world_ref != stable_hash("world", owner_persona_id):
            continue
        record = ledger._record(item.source_ref)
        if (
            str(record.get("method") or "").upper() != "POST"
            or record.get("url") != creation_url
            or not _exact_url(str(record.get("url") or ""), target_origin)
            or record.get("response_status") != profile.assertions.creation_status
        ):
            continue
        if any(bool(record.get(flag)) for flag in (
            "request_truncated", "request_body_truncated",
            "response_truncated", "response_body_truncated",
        )):
            raise OneUseArtifactDenied("one_use_creation_b_source_ambiguous")
        _captured_json(record, request=True)
        _captured_json(record)
        if _unambiguous_locator_value(record, body_locator) != profile.control_body:
            continue
        resource = _unambiguous_locator_value(record, resource_locator)
        if type(resource) is str and 1 <= len(resource) <= 256 and resource != a_resource:
            matches.append(item.source_ref)
    if len(matches) != 1:
        raise OneUseArtifactDenied(
            "one_use_creation_b_source_unavailable"
            if not matches else "one_use_creation_b_source_ambiguous"
        )
    return matches[0]


class RunOneUseArtifactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(min_length=1, max_length=256)
    h1_program_handle: str | None = Field(
        default=None, min_length=1, max_length=128,
        pattern=r"^[a-z0-9][a-z0-9_-]*$",
    )
    target_origin: str = Field(min_length=1, max_length=2048)
    capture_ref: str
    candidate_id: str
    owner_persona_id: str = Field(min_length=1, max_length=512)
    member_persona_id: str = Field(min_length=1, max_length=512)
    identity_url: str = Field(min_length=1, max_length=4096)
    credential_mode: Literal["native_cookie"]
    reviewed_profile_ref: str
    reviewed_profile_envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    profile: OneUseArtifactProfileInput
    promote_confirmed_effect: bool = False


@router.post("/behavioral-derived-artifact-one-use")
async def run_one_use_artifact_endpoint(
    req: RunOneUseArtifactRequest,
    _token: str = Depends(verify_sensitive_token),
):
    profile = req.profile
    if req.reviewed_profile_ref != profile.reference():
        raise HTTPException(status_code=409, detail="one_use_profile_reference_changed")
    airtable_identity = profile.identity_response_format == AIRTABLE_RESEARCH_IDENTITY_FORMAT
    if (airtable_identity and (
            not airtable_research_identity_context(origin=req.target_origin,
                identity_url=req.identity_url, handle=req.h1_program_handle)
            or profile.identity_email_pointer != AIRTABLE_RESEARCH_EMAIL_POINTER)):
        raise HTTPException(status_code=409, detail="one_use_airtable_identity_invalid")
    if not _exact_url(req.identity_url, req.target_origin):
        raise HTTPException(status_code=409, detail="one_use_identity_url_invalid")
    envelope = get_envelope(req.envelope_id)
    reviewed = get_envelope(req.reviewed_profile_envelope_id)
    vault = PersonaVault()
    owner = vault.get_persona(req.owner_persona_id)
    member = vault.get_persona(req.member_persona_id)
    if envelope is None or reviewed is None or owner is None or member is None:
        raise HTTPException(status_code=404, detail="one_use_context_unavailable")

    operation_token: str | None = None
    attempt_fingerprint: str | None = None
    attempt_reservation = None
    receipt_store = None
    try:
        envelope.authorize_action(
            target_origin=req.target_origin, workflow=ONE_USE_ARTIFACT_WORKFLOW,
        )
        reviewed.authorize_action(
            target_origin=req.target_origin, workflow=ONE_USE_ARTIFACT_WORKFLOW,
        )
        capture_workflow = (
            f"{ONE_USE_ARTIFACT_WORKFLOW}:{req.capture_ref}:"
            f"{req.reviewed_profile_ref}"
        )
        if (
            envelope.authorized_origins != [req.target_origin]
            or reviewed.envelope_id == envelope.envelope_id
            or reviewed.researcher_identity != envelope.researcher_identity
            or reviewed.target_handle != envelope.target_handle
            or reviewed.authorization_basis != envelope.authorization_basis
            or reviewed.legal_posture != envelope.legal_posture
            or reviewed.authorized_origins != [req.target_origin]
            or reviewed.provisioned_persona_ids_by_origin
            != envelope.provisioned_persona_ids_by_origin
            or reviewed.max_accounts_per_service != envelope.max_accounts_per_service
            or reviewed.h1_capture_urls_by_origin_and_persona
            or envelope.h1_capture_urls_by_origin_and_persona
            or not reviewed.permits_workflow(
                f"{ONE_USE_ARTIFACT_WORKFLOW}:{req.reviewed_profile_ref}"
            )
            or not reviewed.permits_workflow(capture_workflow)
        ):
            raise OneUseArtifactDenied("one_use_reviewed_profile_binding_invalid")
        h1_snapshot = None
        h1_capture_admission = None
        h1_review_admission = None
        h1_researcher_username = None
        if req.h1_program_handle is not None:
            h1_client = HackerOneClient()
            h1_researcher_username = h1_client.credential_username()
            if envelope.researcher_identity != h1_researcher_username:
                raise OneUseArtifactDenied("one_use_h1_researcher_identity_mismatch")
            h1_snapshot = fetch_h1_active_snapshot(
                h1_client, handle=req.h1_program_handle,
                target_url=req.identity_url,
            )
            h1_capture_admission = h1_snapshot.admit(envelope)
            h1_review_admission = h1_snapshot.admit(reviewed)
        provisioned = envelope.provisioned_persona_ids_by_origin.get(
            req.target_origin, (),
        )
        if (
            envelope.max_accounts_per_service < 2
            or owner.persona_id not in provisioned
            or member.persona_id not in provisioned
            or not owner.email or not member.email
            or owner.email.strip().casefold() == member.email.strip().casefold()
        ):
            raise OneUseArtifactDenied("one_use_provisioned_distinct_accounts_required")
        owner_binding = await persona_session_binding(owner.persona_id)
        member_binding = await persona_session_binding(member.persona_id)
        if (
            owner_binding.session_id == member_binding.session_id
            or not _exact_url(owner_binding.current_url, req.target_origin)
            or not _exact_url(member_binding.current_url, req.target_origin)
        ):
            raise OneUseArtifactDenied("one_use_native_persona_sessions_invalid")

        operation_token = claim_native_ordered_capture_operation(req.capture_ref)
        captured = load_native_ordered_capture(
            req.capture_ref,
            expected_target_origin=req.target_origin,
            expected_source_persona_id=owner.persona_id,
            expected_peer_persona_id=member.persona_id,
            expected_envelope_id=envelope.envelope_id,
            expected_envelope_signature=envelope.attestation_signature,
            expected_source_session_id=owner_binding.session_id,
            expected_peer_session_id=member_binding.session_id,
        )
        ledger = captured.ledger()
        candidate = captured.select_candidate(req.candidate_id)
        creation_b_source_ref = _creation_b_source_ref(
            ledger, candidate, profile,
            owner_persona_id=owner.persona_id,
            target_origin=req.target_origin,
        )
        phase_recorder = OneUsePhaseRecorder(captured.ordered_records)
        consumer = ledger.rehydrate_artifact_consumer(candidate)
        if not _exact_url(consumer.url, req.target_origin) or consumer.method != "GET":
            raise OneUseArtifactDenied("one_use_captured_consumer_invalid")
        member_headers = _profile_headers(profile.member_headers)
        source_ref = stable_hash("derived_one_use_profile", req.reviewed_profile_ref)
        wrong_actor = _profile_request(
            PhaseRequestInput(
                method="GET", url=consumer.url, headers=member_headers,
            ),
            actor_persona_id=owner.persona_id,
            owner_persona_id=owner.persona_id,
            source_ref=source_ref, goal="wrong_actor_control",
        )

        def reviewed_request(source: PhaseRequestInput, actor: str, goal: str):
            if not _exact_url(source.url, req.target_origin):
                raise OneUseArtifactDenied("one_use_profile_url_invalid")
            return _profile_request(
                source, actor_persona_id=actor,
                owner_persona_id=owner.persona_id,
                source_ref=source_ref, goal=goal,
            )

        wrong_artifact = reviewed_request(
            profile.wrong_artifact, member.persona_id, "wrong_artifact_control",
        )
        owner_control_a = reviewed_request(
            profile.owner_control_a, owner.persona_id, "owner_resource_control_a",
        )
        owner_control_b = reviewed_request(
            profile.owner_control_b, owner.persona_id, "owner_resource_control_b",
        )
        cleanup_a = reviewed_request(
            profile.cleanup_a, owner.persona_id, "cleanup_owned_resource_a",
        )
        cleanup_b = reviewed_request(
            profile.cleanup_b, owner.persona_id, "cleanup_owned_resource_b",
        )
        exact_urls = frozenset({
            req.identity_url, consumer.url, wrong_artifact.url,
            owner_control_a.url, owner_control_b.url, cleanup_a.url, cleanup_b.url,
        })
        scope_material = {
            "origin": req.target_origin,
            "profile_ref": req.reviewed_profile_ref,
            "capture_ref": req.capture_ref,
            "capture_envelope_signature": envelope.attestation_signature,
            "reviewed_envelope_signature": reviewed.attestation_signature,
            "urls": sorted(exact_urls),
        }
        if h1_snapshot is not None:
            scope_material["h1_program_handle"] = h1_snapshot.handle
            scope_material["h1_review_digest"] = h1_snapshot.review_digest
            scope_material["h1_scope_digest"] = h1_snapshot.scope.digest
        scope_ref = stable_hash("derived_one_use_exact_scope", scope_material)

        def in_scope(url: str) -> bool:
            return (
                url in exact_urls
                and _exact_url(url, req.target_origin)
                and (
                    _controlled_origin(req.target_origin)
                    if h1_snapshot is None else (
                        h1_capture_admission is not None
                        and h1_review_admission is not None
                        and h1_capture_admission.allows(url)
                        and h1_review_admission.allows(url)
                    )
                )
                and envelope.is_approved() and envelope.authorizes_origin(url)
                and reviewed.is_approved() and reviewed.authorizes_origin(url)
            )

        budget = ProofBudget(
            max_total_requests=18 if h1_snapshot is not None else 14,
            max_requests_per_endpoint=8 if h1_snapshot is not None else 5,
            max_cross_object_reads=0,
            max_privilege_mutations=2,
            max_creates=0,
            allow_delete=profile.assertions.cleanup_method == "DELETE",
            allow_real_user_data_access=False,
        )
        policy = ExecutionPolicy("bounty_safe", scope_filter=in_scope, budget=budget)
        provenance = ProvenanceSink()
        provenance.record_context(
            target=req.target_origin, proof_mode=policy.mode,
            policy_digest=policy.digest(),
        )
        transport = SNDReplayTransport(scope_filter=in_scope)
        h1_pacer = (
            H1RequestPacer(
                minimum_interval_seconds=(
                    profile.h1_min_request_interval_seconds or 1.0
                )
            ) if h1_snapshot is not None else None
        )
        owner_sender = _bound_sender(
            transport, owner.persona_id, owner_binding.session_id,
            identity_url=req.identity_url, h1_pacer=h1_pacer,
            h1_researcher_username=h1_researcher_username,
            h1_provisioned_identity=h1_snapshot is not None,
            h1_airtable_identity=airtable_identity, identity_scope_filter=in_scope,
        )
        member_sender = _bound_sender(
            transport, member.persona_id, member_binding.session_id,
            identity_url=req.identity_url, h1_pacer=h1_pacer,
            h1_researcher_username=h1_researcher_username,
            h1_provisioned_identity=h1_snapshot is not None,
            h1_airtable_identity=airtable_identity, identity_scope_filter=in_scope,
        )
        owner_executor = PolicyExecutor(owner_sender, policy, provenance)
        member_executor = PolicyExecutor(member_sender, policy, provenance)

        plan = compile_one_use_artifact_experiment(
            ledger, candidate,
            target_origin=req.target_origin,
            owner_persona_id=owner.persona_id,
            member_persona_id=member.persona_id,
            creation_a_source_ref=profile.creation_a_source_ref,
            creation_b_source_ref=creation_b_source_ref,
            creation_marker_locator=profile.creation_marker_locator.value(),
            creation_a_resource_locator=profile.creation_a_resource_locator.value(),
            creation_b_body_locator=profile.creation_b_body_locator.value(),
            creation_b_resource_locator=profile.creation_b_resource_locator.value(),
            issue_request_resource_locator=profile.issue_request_resource_locator.value(),
            issue_resource_locator=profile.issue_resource_locator.value(),
            issue_member_locator=profile.issue_member_locator.value(),
            issue_recipient_locator=profile.issue_recipient_locator.value(),
            issue_max_uses_locator=profile.issue_max_uses_locator.value(),
            first_use_request_resource_locator=profile.first_use_request_resource_locator.value(),
            first_use_resource_locator=profile.first_use_resource_locator.value(),
            first_use_effect_locator=profile.first_use_effect_locator.value(),
            wrong_artifact_resource_locator=profile.wrong_artifact_resource_locator.value(),
            owner_control_a_resource_locator=profile.owner_control_a_resource_locator.value(),
            owner_control_b_resource_locator=profile.owner_control_b_resource_locator.value(),
            owner_control_response_resource_locator=(
                profile.owner_control_response_resource_locator.value()
            ),
            cleanup_a_resource_locator=profile.cleanup_a_resource_locator.value(),
            cleanup_b_resource_locator=profile.cleanup_b_resource_locator.value(),
            member_handle=profile.member_handle,
            member_email=member.email,
            marker=profile.marker,
            control_body=profile.control_body,
            member_headers=member_headers,
            wrong_actor=wrong_actor,
            wrong_artifact=wrong_artifact,
            owner_control_a=owner_control_a,
            owner_control_b=owner_control_b,
            cleanup_a=cleanup_a,
            cleanup_b=cleanup_b,
            assertions=profile.assertions.typed(),
            envelope=reviewed,
            executor=member_executor,
            scope_ref=scope_ref,
        )
        identity_action = CandidateAction("GET", req.identity_url)
        identity_reads_per_check = 4 if h1_snapshot is not None else 2
        actions = (
            *((identity_action, req.identity_url)
              for _ in range(identity_reads_per_check)),
            *((item.action(), item.url) for item in plan.phases),
            *((identity_action, req.identity_url)
              for _ in range(identity_reads_per_check)),
        )
        decisions = [policy.evaluate_action(action) for action, _url in actions]
        if not all(item.allowed for item in decisions):
            raise OneUseArtifactDenied("one_use_experiment_preflight_policy_denied")
        reservation, _reason = budget.try_reserve([
            (decision.action_class, endpoint_key(url))
            for decision, (_action, url) in zip(decisions, actions)
        ])
        if reservation is None:
            raise OneUseArtifactDenied("one_use_experiment_budget_unavailable")
        budget.release_reservation(reservation)
        phase_recorder.start(plan)
        receipt_store = BehavioralReceiptStore()
        attempt_fingerprint = one_use_receipt_fingerprint(plan)
        attempt_reservation = receipt_store.reserve(
            attempt_fingerprint, context=plan.receipt_context,
        )
        if not attempt_reservation.created:
            raise OneUseArtifactDenied("one_use_experiment_authority_already_spent")

        account_binding = await verify_native_persona_accounts(
            target_origin=req.target_origin,
            identity_url=req.identity_url,
            source_persona=owner,
            peer_persona=member,
            source_executor=owner_executor,
            peer_executor=member_executor,
            response_format=profile.identity_response_format,
            email_pointer=profile.identity_email_pointer,
            require_anonymous_denial=h1_snapshot is not None,
        )
        owner_recheck = PolicyExecutor(
            _bound_sender(
                transport, owner.persona_id, owner_binding.session_id,
                identity_url=req.identity_url, h1_pacer=h1_pacer,
                h1_researcher_username=h1_researcher_username,
                h1_provisioned_identity=h1_snapshot is not None,
                h1_airtable_identity=airtable_identity, identity_scope_filter=in_scope,
            ), policy, provenance,
        )
        member_recheck = PolicyExecutor(
            _bound_sender(
                transport, member.persona_id, member_binding.session_id,
                identity_url=req.identity_url, h1_pacer=h1_pacer,
                h1_researcher_username=h1_researcher_username,
                h1_provisioned_identity=h1_snapshot is not None,
                h1_airtable_identity=airtable_identity, identity_scope_filter=in_scope,
            ), policy, provenance,
        )

        async def native_identity_recheck():
            return await verify_native_persona_accounts(
                target_origin=req.target_origin,
                identity_url=req.identity_url,
                source_persona=owner,
                peer_persona=member,
                source_executor=owner_recheck,
                peer_executor=member_recheck,
                response_format=profile.identity_response_format,
                email_pointer=profile.identity_email_pointer,
                require_anonymous_denial=h1_snapshot is not None,
            )

        native_binding = {
            "schema_version": 1,
            "source_persona_ref": stable_hash("world", account_binding.source_persona_id),
            "peer_persona_ref": stable_hash("world", account_binding.peer_persona_id),
            "source_session_ref": stable_hash("native_session", owner_binding.session_id),
            "peer_session_ref": stable_hash("native_session", member_binding.session_id),
            "source_identity_body_hash": account_binding.source_identity_body_hash,
            "peer_identity_body_hash": account_binding.peer_identity_body_hash,
            "identity_url_ref": stable_hash("native_identity_url", account_binding.identity_url),
            "capture_ref": req.capture_ref,
        }
        native_binding["binding_ref"] = stable_hash(
            "derived_native_binding", native_binding,
        )
        owner_phase_executor = PolicyExecutor(
            phase_recorder.wrap(owner_sender, persona_id=owner.persona_id),
            policy, provenance,
        )
        member_phase_executor = PolicyExecutor(
            phase_recorder.wrap(member_sender, persona_id=member.persona_id),
            policy, provenance,
        )
        result = await OneUseArtifactRunner(
            {
                owner.persona_id: PersonaExecutorRoute(
                    owner.persona_id, owner_phase_executor,
                ),
                member.persona_id: PersonaExecutorRoute(
                    member.persona_id, member_phase_executor,
                ),
            }, receipt_store,
        ).run(
            plan, envelope=reviewed, ledger=ledger,
            native_binding=native_binding,
            identity_url=req.identity_url,
            native_identity_recheck=native_identity_recheck,
            phase_recorder=phase_recorder,
            pre_reserved_receipt=attempt_reservation,
        )
        canonical_promotion: dict[str, str] = {"state": "not_requested"}
        if req.promote_confirmed_effect:
            if result.verdict != "vulnerable_one_use_replay_effect":
                canonical_promotion = {
                    "state": "ineligible", "reason": "one_use_replay_not_confirmed",
                }
            else:
                assessment_session_id = str(uuid.uuid4())
                promotion_h1_admission = None
                if h1_snapshot is not None:
                    assessment = await create_h1_derived_assessment_session(
                        session_id=assessment_session_id,
                        target_origin=req.target_origin,
                        snapshot=h1_snapshot,
                        reviewed_envelope=reviewed,
                    )
                    promotion_h1_admission = assessment.admission
                try:
                    observation, finding = OneUsePromotionService(
                        EvidenceLedger(receipt_store=receipt_store), receipt_store,
                    ).promote(
                        plan=plan,
                        recorder=phase_recorder,
                        receipt_id=result.receipt.receipt_id,
                        completed_receipt=result.receipt,
                        assessment_session_id=assessment_session_id,
                        reviewed_envelope=reviewed,
                        reviewed_profile_ref=req.reviewed_profile_ref,
                        h1_admission=promotion_h1_admission,
                    )
                except OneUsePromotionDenied as exc:
                    raise HTTPException(
                        status_code=409, detail=f"canonical_promotion_denied:{exc}",
                    ) from exc
                canonical_promotion = {
                    "state": "promoted",
                    "assessment_session_id": assessment_session_id,
                    "canonical_observation_id": observation.id,
                    "canonical_finding_id": finding.id,
                }
    except (
        AuthorizationDenied, OneUseArtifactDenied, DerivedArtifactExperimentDenied,
        H1ActiveAdmissionError,
        H1DerivedAssessmentSessionDenied,
        NativeAccountBindingDenied, NativeCaptureStoreError,
        PersonaWindowUnavailable, ReceiptStoreError,
        OneUseIndependentEvidenceDenied, ValueError,
    ) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    finally:
        try:
            if attempt_reservation is not None and attempt_reservation.created:
                stored_attempt = receipt_store.load(attempt_fingerprint)
                if stored_attempt is not None and stored_attempt.state == RESERVED:
                    receipt_store.abort(
                        attempt_fingerprint,
                        reservation_token=attempt_reservation.reservation_token,
                        reason="derived_artifact_one_use_runtime_error",
                    )
        finally:
            if operation_token is not None:
                release_native_ordered_capture_operation(req.capture_ref, operation_token)

    outcome = result.receipt.outcome or {}
    return {
        "mode": ONE_USE_ARTIFACT_WORKFLOW,
        "capture_ref": req.capture_ref,
        "candidate_id": candidate.candidate_id,
        "profile_ref": req.reviewed_profile_ref,
        "plan_ref": plan.plan_ref,
        "receipt_id": result.receipt.receipt_id,
        "receipt_state": result.receipt.state,
        "verdict": outcome.get("verdict"),
        "first_use_valid": outcome.get("first_use_valid"),
        "wrong_actor_denied": outcome.get("wrong_actor_denied"),
        "wrong_artifact_denied": outcome.get("wrong_artifact_denied"),
        "replay_effect_observed": outcome.get("replay_effect_observed"),
        "replay_denied": outcome.get("replay_denied"),
        "cleanup_verified": outcome.get("cleanup_verified"),
        "phase_evidence_ref": outcome.get("phase_evidence", {}).get("evidence_ref"),
        "native_binding_ref": outcome.get("native_binding", {}).get("binding_ref"),
        "canonical_promotion": canonical_promotion,
        "finding_authority": False,
        "promotion_authority": False,
    }
