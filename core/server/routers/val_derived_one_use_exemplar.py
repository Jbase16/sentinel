"""Operator-private native S25 exemplar capture and inert fresh-profile proposal.

Only fixed ordinary pages on the owned VAL origin are visited. The compiler
infers locators from their attested exchanges; API callers supply no records,
handles, locators, phase URLs, or response assertions.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from core.behavior.derived_artifact_exemplar_profile import ExemplarProfileDenied, NativePhaseAttestation
from core.behavior.derived_artifact_one_use import ONE_USE_ARTIFACT_WORKFLOW
from core.behavior.derived_artifact_one_use_exemplar_profile import (
    OneUseExemplarDenied,
    OneUseExemplarSelection,
    compile_one_use_exemplar_profile,
)
from core.behavior.lineage import LocatorKind, ValueLineageLedger, ValueLocator
from core.behavior.native_account_binding import NativeAccountBindingDenied
from core.behavior.native_artifact_lineage import prepare_native_ordered_artifact_leads
from core.behavior.native_capture_store import (
    NativeCaptureStoreError,
    claim_native_ordered_capture_operation,
    discard_native_ordered_capture,
    load_native_ordered_capture,
    release_native_ordered_capture_operation,
    remember_native_ordered_capture,
)
from core.behavior.normalize import stable_hash
from core.behavior.val_owned_cleanup import (
    VAL_OWNED_CLEANUP_WORKFLOW,
    validate_val_owned_cleanup_origin,
)
from core.cortex.execution_policy import CandidateAction, ExecutionPolicy, PolicyExecutor
from core.foundry.authorization import get_envelope
from core.foundry.vault import PersonaVault
from core.safety.action_classifier import OWNED_UPDATE_LOW_RISK, SAFE_READ
from core.safety.proof_budget import ProofBudget
from core.safety.provenance import ProvenanceSink
from core.server.routers import driver
from core.server.routers.derived_artifact_one_use import OneUseArtifactProfileInput
from core.server.routers.val_derived_exemplar import (
    ORIGIN, _api_records, _bound_identity_check, _checked_capture,
    _exact_val_url, _json, _only_operation, _operator_token, _same_sessions,
)
from core.wraith.bola_replay import ReplayRequest, SNDReplayTransport


router = APIRouter(tags=["foundry"])
_EXEMPLAR_PAGE = ORIGIN + "/capture/one-time-export/exemplar"
_FRESH_PAGE = ORIGIN + "/capture/one-time-export"
_DOC_ID = re.compile(r"doc_[0-9a-f]{16}\Z")
_HANDLE = re.compile(r"[A-Za-z0-9._~-]{16,256}\Z")
_MARKER = re.compile(r"owned-one-use-canary-[0-9a-f]{32}\Z")
_PHASES = (
    ("wrong-actor", "owner", "GET", "/api/documents/{a}/one-time-exports/{handle}", 403),
    ("wrong-artifact", "member", "GET", "/api/documents/{b}/one-time-exports/{handle}", 404),
    ("replay", "member", "GET", "/api/documents/{a}/one-time-exports/{handle}", None),
    ("owner-a", "owner", "GET", "/api/documents/{a}", 200),
    ("owner-b", "owner", "GET", "/api/documents/{b}", 200),
    ("retire-a", "owner", "PATCH", "/api/documents/{a}/one-time-retire", 200),
    ("retire-b", "owner", "PATCH", "/api/documents/{b}/one-time-retire", 200),
    ("owner-a-after", "owner", "GET", "/api/documents/{a}", 404),
    ("owner-b-after", "owner", "GET", "/api/documents/{b}", 404),
    ("postcleanup-export", "member", "GET", "/api/documents/{a}/one-time-exports/{handle}", 404),
)
_ROUTE_LOCK = asyncio.Lock()


class ValS25ExemplarProposalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    owner_persona_id: str = Field(min_length=1, max_length=512)
    member_persona_id: str = Field(min_length=1, max_length=512)


class ValS25ExemplarDiscardRequest(ValS25ExemplarProposalRequest):
    capture_ref: str = Field(pattern=r"^native_ordered_capture:[0-9a-f]{64}$")


def _created_documents(records: tuple[dict[str, Any], ...]) -> tuple[str, ...]:
    """Extract only exact owned creations for bounded failure cleanup."""

    ids: list[str] = []
    for record in _api_records(records):
        if (
            record.get("method") != "POST"
            or record.get("url") != ORIGIN + "/api/documents"
            or record.get("response_status") != 201
            or record.get("action") != "network_capture"
            or record.get("type") != "fetch"
        ):
            continue
        try:
            document_id = _json(record, "response_body").get("documentId")
        except Exception:
            continue
        if isinstance(document_id, str) and _DOC_ID.fullmatch(document_id):
            ids.append(document_id)
    return tuple(ids)


def _discovery(
    owner_records: tuple[dict[str, Any], ...],
    member_records: tuple[dict[str, Any], ...], *, member_email: str,
) -> dict[str, str]:
    owner_api = _api_records(owner_records)
    if len(owner_api) != 3:
        raise OneUseExemplarDenied("val_s25_owner_operations_ambiguous")
    a, b = owner_api[:2]
    for record in (a, b):
        _only_operation((record,), method="POST", path="/api/documents", status=201)
    a_body, b_body = _json(a, "request_body"), _json(b, "request_body")
    a_id = _json(a, "response_body").get("documentId")
    b_id = _json(b, "response_body").get("documentId")
    marker = a_body.get("body")
    if (
        not isinstance(a_id, str) or _DOC_ID.fullmatch(a_id) is None
        or not isinstance(b_id, str) or _DOC_ID.fullmatch(b_id) is None
        or a_id == b_id
        or not isinstance(marker, str) or _MARKER.fullmatch(marker) is None
        or a_body != {"title": "One-use research export", "body": marker}
        or b_body != {"title": f"One-use control for {a_id}", "body": "Other owned document"}
    ):
        raise OneUseExemplarDenied("val_s25_owned_creation_invalid")
    issue = _only_operation(
        owner_api[2:], method="POST",
        path=f"/api/documents/{a_id}/one-time-exports", status=201,
    )
    if _json(issue, "request_body") != {"member_email": member_email}:
        raise OneUseExemplarDenied("val_s25_recipient_mismatch")
    issued = _json(issue, "response_body")
    handle, member_handle = issued.get("export_handle"), issued.get("memberId")
    if (
        issued.get("documentId") != a_id or type(issued.get("maxUses")) is not int
        or issued.get("maxUses") != 1
        or not isinstance(handle, str) or _HANDLE.fullmatch(handle) is None
        or not isinstance(member_handle, str) or not member_handle
    ):
        raise OneUseExemplarDenied("val_s25_issue_invalid")
    first = _only_operation(
        _api_records(member_records), method="GET",
        path=f"/api/documents/{a_id}/one-time-exports/{handle}", status=200,
    )
    if _json(first, "response_body") != {"documentId": a_id, "body": marker}:
        raise OneUseExemplarDenied("val_s25_first_use_invalid")
    return {
        "a": a_id, "b": b_id, "handle": handle,
        "a_ref": stable_hash("source_ref", a["id"]),
        "b_ref": stable_hash("source_ref", b["id"]),
        "issue_ref": stable_hash("source_ref", issue["id"]),
        "first_ref": stable_hash("source_ref", first["id"]),
    }


def _candidate(
    ledger: ValueLineageLedger, discovery: Mapping[str, str],
) -> Any:
    matches = [item for item in ledger.artifact_candidates if (
        item.producer_source_ref == discovery["issue_ref"]
        and item.consumer_source_ref == discovery["first_ref"]
        and item.producer_locator == ValueLocator(LocatorKind.RESPONSE_JSON, "/export_handle")
        and item.consumer_locator == ValueLocator(LocatorKind.REQUEST_PATH, "/segments/4")
    )]
    if len(matches) != 1:
        raise OneUseExemplarDenied("val_s25_candidate_ambiguous")
    return matches[0]


async def _retire_or_verify(
    owner_id: str, session_id: str, document_id: str, *,
    already_retired: bool, envelope: Any,
) -> bool:
    if _DOC_ID.fullmatch(document_id) is None:
        return False
    try:
        envelope.authorize_action(target_origin=ORIGIN, workflow=VAL_OWNED_CLEANUP_WORKFLOW)
    except Exception:
        return False
    base = ORIGIN + f"/api/documents/{document_id}"
    allowed = {base, base + "/one-time-retire"}
    policy = ExecutionPolicy("bounty_safe", scope_filter=lambda url: url in allowed,
                             budget=ProofBudget(
        max_total_requests=2, max_requests_per_endpoint=1,
        max_cross_object_reads=0, max_privilege_mutations=1, max_creates=0,
        allow_delete=False, allow_real_user_data_access=False,
    ))
    transport = SNDReplayTransport(scope_filter=lambda url: url in allowed)

    async def send(method: str, url: str, body: Any = None, **kwargs: Any):
        observed = await transport.send_bound(
            owner_id, session_id,
            ReplayRequest(
                method=method, url=url,
                body=json.dumps(body, separators=(",", ":")) if body is not None else None,
                headers=dict(kwargs.get("headers") or {}),
                max_response_chars=32_768, redirect_mode="manual",
            ),
        )
        if (
            observed.persona != owner_id or observed.session_id != session_id
            or observed.response.body_truncated
        ):
            raise OneUseExemplarDenied("val_s25_cleanup_transport_invalid")
        return observed.response.status, observed.response.body

    executor = PolicyExecutor(send, policy, ProvenanceSink())
    if not already_retired:
        action = CandidateAction(
            "PATCH", base + "/one-time-retire", body={"deleted": True},
            hint=OWNED_UPDATE_LOW_RISK, actor_persona_id=owner_id,
            target_owner_persona_id=owner_id, target_is_researcher_owned=True,
            expected_side_effect="cleanup_owned_val_s25_document",
            proof_goal="verify_no_orphaned_owned_state",
        )
        if not envelope.is_approved() or not policy.evaluate_action(action).allowed:
            return False
        try:
            await executor.send_action(action, headers={"Content-Type": "application/json"})
        except Exception:
            return False
    read = CandidateAction(
        "GET", base, hint=SAFE_READ, actor_persona_id=owner_id,
        target_owner_persona_id=owner_id, target_is_researcher_owned=True,
        expected_side_effect="none", proof_goal="verify_owned_document_absent",
    )
    if not envelope.is_approved() or not policy.evaluate_action(read).allowed:
        return False
    try:
        status, _ = await executor.send_action(read, headers={})
    except Exception:
        return False
    return status == 404 and not executor.skipped


def _load_capture(capture_ref: str, envelope: Any, owner_id: str, member_id: str,
                  sessions: Mapping[str, str]):
    return load_native_ordered_capture(
        capture_ref, expected_target_origin=ORIGIN,
        expected_source_persona_id=owner_id,
        expected_peer_persona_id=member_id,
        expected_envelope_id=envelope.envelope_id,
        expected_envelope_signature=envelope.attestation_signature,
        expected_source_session_id=sessions[owner_id],
        expected_peer_session_id=sessions[member_id],
    )


async def _preflight(req: ValS25ExemplarProposalRequest):
    if req.owner_persona_id == req.member_persona_id:
        raise HTTPException(status_code=409, detail="val_s25_distinct_accounts_required")
    try:
        validate_val_owned_cleanup_origin(ORIGIN)
        envelope = get_envelope(req.envelope_id)
        owner = PersonaVault().get_persona(req.owner_persona_id)
        member = PersonaVault().get_persona(req.member_persona_id)
        if envelope is None or owner is None or member is None:
            raise OneUseExemplarDenied("val_s25_context_unavailable")
        if (envelope.authorized_origins != [ORIGIN]
                or envelope.h1_capture_urls_by_origin_and_persona):
            raise OneUseExemplarDenied("val_s25_exact_origin_required")
        envelope.authorize_action(target_origin=ORIGIN, workflow=ONE_USE_ARTIFACT_WORKFLOW)
        envelope.authorize_action(target_origin=ORIGIN, workflow=VAL_OWNED_CLEANUP_WORKFLOW)
        provisioned = envelope.provisioned_persona_ids_by_origin.get(ORIGIN, ())
        if (
            envelope.max_accounts_per_service < 2
            or owner.persona_id not in provisioned
            or member.persona_id not in provisioned
            or not owner.email or not member.email
            or owner.email.strip().casefold() == member.email.strip().casefold()
        ):
            raise OneUseExemplarDenied("val_s25_provisioned_accounts_required")
        driver.ensure_capture_available()
        owner_binding = await driver.persona_session_binding(owner.persona_id)
        member_binding = await driver.persona_session_binding(member.persona_id)
        sessions = {
            owner.persona_id: owner_binding.session_id,
            member.persona_id: member_binding.session_id,
        }
        if (
            owner_binding.session_id == member_binding.session_id
            or not _exact_val_url(owner_binding.current_url)
            or not _exact_val_url(member_binding.current_url)
        ):
            raise OneUseExemplarDenied("val_s25_native_sessions_invalid")
        await _bound_identity_check(owner, member, sessions)
        await _same_sessions(sessions)
        return envelope, owner, member, sessions
    except Exception as exc:
        if isinstance(exc, (OneUseExemplarDenied, ExemplarProfileDenied, NativeAccountBindingDenied)):
            reason = str(exc)
        elif isinstance(exc, driver.DriverBridgeError):
            reason = "val_s25_native_session_unavailable"
        else:
            reason = "val_s25_preflight_denied"
        raise HTTPException(status_code=409, detail={
            "reason": reason, "orphan_possible": False,
        }) from exc


@router.post("/val-s25-one-use-exemplar-proposal")
async def propose_val_s25_one_use_exemplar(
    req: ValS25ExemplarProposalRequest,
    response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    envelope, owner, member, sessions = await _preflight(req)
    async with _ROUTE_LOCK:
        documents: dict[str, set[str]] = {"exemplar": set(), "fresh": set()}
        retired: set[str] = set()
        current_pair: list[driver.PersonaCaptureArtifact] = []
        pair_pending = False
        retained_capture_ref: str | None = None
        try:
            async def pair(page: str, stage: str):
                nonlocal pair_pending
                envelope.authorize_action(target_origin=ORIGIN, workflow=ONE_USE_ARTIFACT_WORKFLOW)
                await _same_sessions(sessions)
                current_pair.clear()
                pair_pending = True
                source, peer, _ = await driver.capture_persona_pair(
                    target_url=page, source_persona_id=owner.persona_id,
                    peer_persona_id=member.persona_id, prefer_target_url=True,
                    bind_native_sessions=True, allow_websockets=True,
                    on_artifact=current_pair.append,
                )
                owner_records = _checked_capture(
                    source, persona_id=owner.persona_id,
                    session_id=sessions[owner.persona_id], page_url=page,
                    stage=stage + ":owner",
                )
                documents[stage].update(_created_documents(owner_records))
                member_records = _checked_capture(
                    peer, persona_id=member.persona_id,
                    session_id=sessions[member.persona_id], page_url=page,
                    stage=stage + ":member",
                )
                details = _discovery(owner_records, member_records, member_email=member.email)
                pair_pending = False
                return owner_records + member_records, len(owner_records), details

            exemplar_records, _, exemplar = await pair(_EXEMPLAR_PAGE, "exemplar")
            phase_refs: list[str] = []
            attestations: list[NativePhaseAttestation] = []
            for phase, role, method, template, status in _PHASES:
                envelope.authorize_action(target_origin=ORIGIN, workflow=ONE_USE_ARTIFACT_WORKFLOW)
                persona_id = owner.persona_id if role == "owner" else member.persona_id
                page = _EXEMPLAR_PAGE + "/" + phase
                await _same_sessions(sessions)
                artifact = await driver.capture_persona_once(
                    target_url=page, persona_id=persona_id,
                    bind_native_sessions=True,
                )
                records = _checked_capture(
                    artifact, persona_id=persona_id,
                    session_id=sessions[persona_id], page_url=page,
                    stage="phase:" + phase,
                )
                api_records = _api_records(records)
                if len(api_records) != 1:
                    raise OneUseExemplarDenied("val_s25_phase_operation_ambiguous")
                expected_path = template.format(**exemplar)
                observed = _only_operation(
                    api_records, method=method, path=expected_path,
                    status=api_records[0]["response_status"] if status is None else status,
                )
                index = len(exemplar_records) + next(
                    i for i, item in enumerate(records) if item["id"] == observed["id"]
                )
                source_ref = stable_hash("source_ref", observed["id"])
                phase_refs.append(source_ref)
                attestations.append(NativePhaseAttestation(
                    source_ref=source_ref, record_index=index,
                    actor_persona_id=persona_id,
                    native_session_id=sessions[persona_id],
                ))
                exemplar_records += records
                if phase == "retire-a":
                    retired.add(exemplar["a"])
                elif phase == "retire-b":
                    retired.add(exemplar["b"])
            for document_id in (exemplar["a"], exemplar["b"]):
                if not await _retire_or_verify(
                    owner.persona_id, sessions[owner.persona_id], document_id,
                    already_retired=True, envelope=envelope,
                ):
                    raise OneUseExemplarDenied("val_s25_exemplar_cleanup_unverified")
            replay_record = next(
                item for item in exemplar_records
                if stable_hash("source_ref", item["id"]) == phase_refs[2]
            )
            if replay_record["response_status"] not in {401, 403, 404}:
                raise OneUseExemplarDenied("one_use_exemplar_replay_denial_unobserved")
            exemplar_ledger = ValueLineageLedger(exemplar_records)
            first_index = next(
                i for i, item in enumerate(exemplar_records)
                if stable_hash("source_ref", item["id"]) == exemplar["first_ref"]
            )
            exemplar_candidate = _candidate(
                ValueLineageLedger(exemplar_records[:first_index + 1]), exemplar,
            )
            fresh_records, owner_count, fresh = await pair(_FRESH_PAGE, "fresh")
            if {exemplar["a"], exemplar["b"]} & {fresh["a"], fresh["b"]}:
                raise OneUseExemplarDenied("val_s25_fresh_resources_not_distinct")
            prepared = prepare_native_ordered_artifact_leads(
                fresh_records[:owner_count], fresh_records[owner_count:],
                source_persona_id=owner.persona_id, peer_persona_id=member.persona_id,
                source_capture_persona_id=owner.persona_id,
                peer_capture_persona_id=member.persona_id,
                source_limit_reached=False, peer_limit_reached=False,
                scope_filter=_exact_val_url,
            )
            if prepared.summary.get("status") != "analyzed":
                raise OneUseExemplarDenied("val_s25_fresh_lineage_unavailable")
            if not remember_native_ordered_capture(
                prepared, target_origin=ORIGIN,
                source_persona_id=owner.persona_id, peer_persona_id=member.persona_id,
                envelope_id=envelope.envelope_id,
                envelope_signature=envelope.attestation_signature,
                source_session_id=sessions[owner.persona_id],
                peer_session_id=sessions[member.persona_id],
            ):
                raise OneUseExemplarDenied("val_s25_fresh_capture_not_retained")
            retained_capture_ref = prepared.summary["capture_ref"]
            loaded = _load_capture(retained_capture_ref, envelope, owner.persona_id,
                                   member.persona_id, sessions)
            fresh_candidate = _candidate(loaded.ledger(), fresh)
            proposal = compile_one_use_exemplar_profile(
                exemplar_records=exemplar_records,
                exemplar_capture_digest=exemplar_ledger.capture_digest,
                exemplar_owner_persona_id=owner.persona_id,
                exemplar_member_persona_id=member.persona_id,
                exemplar_owner_session_id=sessions[owner.persona_id],
                exemplar_member_session_id=sessions[member.persona_id],
                exemplar_member_email=member.email,
                phase_attestations=tuple(attestations),
                fresh_capture=loaded,
                fresh_candidate_id=fresh_candidate.candidate_id,
                fresh_owner_persona_id=owner.persona_id,
                fresh_member_persona_id=member.persona_id,
                fresh_member_email=member.email,
                selection=OneUseExemplarSelection(
                    exemplar_candidate_id=exemplar_candidate.candidate_id,
                    exemplar_creation_a_source_ref=exemplar["a_ref"],
                    exemplar_creation_b_source_ref=exemplar["b_ref"],
                    exemplar_first_use_source_ref=exemplar["first_ref"],
                    fresh_creation_a_source_ref=fresh["a_ref"],
                    fresh_creation_b_source_ref=fresh["b_ref"],
                    phase_source_refs=tuple(phase_refs),
                ),
            )
            await _same_sessions(sessions)
            profile = proposal.private_profile()
            profile_ref = OneUseArtifactProfileInput.model_validate(profile).reference()
            return {
                "status": "proposed", "proposal": proposal.summary(),
                "profile_ref": profile_ref,
                "capture_ref": retained_capture_ref,
                "candidate_id": fresh_candidate.candidate_id,
                "profile": profile,
                "exemplar_cleanup_verified": True,
                "fresh_owned_state_retained": True,
                "review_expires_at": datetime.fromtimestamp(
                    time.time() + 14 * 60, timezone.utc,
                ).isoformat(),
                "executable": False, "finding_authority": False,
                "promotion_authority": False,
            }
        except Exception as exc:
            for artifact in current_pair:
                if artifact.persona_id == owner.persona_id:
                    stage = "exemplar" if artifact.page_url == _EXEMPLAR_PAGE else "fresh"
                    documents[stage].update(_created_documents(tuple(artifact.records)))
            cleanup: dict[str, bool] = {}
            for stage, ids in documents.items():
                for document_id in ids:
                    cleanup[stable_hash("val_s25_cleanup_resource", document_id)] = await _retire_or_verify(
                        owner.persona_id, sessions[owner.persona_id], document_id,
                        already_retired=document_id in retired, envelope=envelope,
                    )
            invalidated = retained_capture_ref is None
            if retained_capture_ref is not None and all(cleanup.values()):
                try:
                    token = claim_native_ordered_capture_operation(retained_capture_ref)
                    try:
                        discard_native_ordered_capture(
                            retained_capture_ref, operation_token=token,
                            expected_target_origin=ORIGIN,
                            expected_source_persona_id=owner.persona_id,
                            expected_peer_persona_id=member.persona_id,
                            expected_envelope_id=envelope.envelope_id,
                            expected_envelope_signature=envelope.attestation_signature,
                            expected_source_session_id=sessions[owner.persona_id],
                            expected_peer_session_id=sessions[member.persona_id],
                        )
                        invalidated = True
                    finally:
                        release_native_ordered_capture_operation(retained_capture_ref, token)
                except Exception:
                    invalidated = False
            reason = str(exc) if isinstance(exc, OneUseExemplarDenied) else "val_s25_capture_or_compile_failed"
            raise HTTPException(status_code=409, detail={
                "reason": reason,
                "orphan_possible": pair_pending or not documents["exemplar"]
                or any(not value for value in cleanup.values()),
                "cleanup_verified": cleanup,
                "private_handoff_invalidated": invalidated,
            }) from exc


@router.post("/val-s25-one-use-exemplar-discard")
async def discard_val_s25_one_use_exemplar(
    req: ValS25ExemplarDiscardRequest,
    response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    try:
        token = claim_native_ordered_capture_operation(req.capture_ref)
    except NativeCaptureStoreError as exc:
        raise HTTPException(status_code=409, detail={"reason": str(exc), "orphan_possible": True}) from exc
    try:
        envelope, owner, member, sessions = await _preflight(req)
        loaded = _load_capture(req.capture_ref, envelope, owner.persona_id,
                               member.persona_id, sessions)
        first_member = next(
            index for index, item in enumerate(loaded.ordered_records)
            if item.get("persona_id") == member.persona_id
        )
        details = _discovery(
            loaded.ordered_records[:first_member],
            loaded.ordered_records[first_member:], member_email=member.email,
        )
        async with _ROUTE_LOCK:
            await _same_sessions(sessions)
            cleanup = {
                stable_hash("val_s25_cleanup_resource", document_id): await _retire_or_verify(
                    owner.persona_id, sessions[owner.persona_id], document_id,
                    already_retired=False, envelope=envelope,
                )
                for document_id in (details["a"], details["b"])
            }
            if not all(cleanup.values()):
                raise OneUseExemplarDenied("val_s25_discard_cleanup_unverified")
            discard_native_ordered_capture(
                req.capture_ref, operation_token=token,
                expected_target_origin=ORIGIN,
                expected_source_persona_id=owner.persona_id,
                expected_peer_persona_id=member.persona_id,
                expected_envelope_id=envelope.envelope_id,
                expected_envelope_signature=envelope.attestation_signature,
                expected_source_session_id=sessions[owner.persona_id],
                expected_peer_session_id=sessions[member.persona_id],
            )
            return {"status": "discarded", "capture_ref": req.capture_ref,
                    "cleanup_verified": True, "orphan_possible": False}
    except Exception as exc:
        reason = str(exc) if isinstance(exc, OneUseExemplarDenied) else "val_s25_discard_denied"
        raise HTTPException(status_code=409, detail={"reason": reason, "orphan_possible": True}) from exc
    finally:
        release_native_ordered_capture_operation(req.capture_ref, token)
