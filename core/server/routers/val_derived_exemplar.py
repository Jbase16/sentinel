"""Operator-private, owned VAL S24 exemplar-to-profile capture.

The only target operations are the fixed ordinary VAL pages below. Raw records,
locators, and operation URLs are never supplied by the API caller. The result is
a proposal for a later reviewed experiment, not execution authority.
"""

from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import re
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from core.base.config import get_config, is_network_exposed
from core.base.scope import canonical_origin
from core.behavior.derived_artifact_exemplar_profile import (
    ExemplarProfileDenied,
    ExemplarProfileSelection,
    NativePhaseAttestation,
    compile_derived_artifact_exemplar_profile,
)
from core.behavior.derived_artifact_experiment import DERIVED_ARTIFACT_WORKFLOW
from core.behavior.lineage import LocatorKind, ValueLineageLedger, ValueLocator
from core.behavior.native_account_binding import (
    NativeAccountBindingDenied,
    verify_native_persona_accounts,
)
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
from core.server.routers.derived_artifact import DerivedArtifactProfileInput
from core.wraith.bola_replay import ReplayRequest, SNDReplayTransport


router = APIRouter(tags=["foundry"])
ORIGIN = "https://app.sentinel-lab.test:8443"
_EXEMPLAR_PAGE = ORIGIN + "/capture/document-export/exemplar"
_FRESH_PAGE = ORIGIN + "/capture/document-export"
_IDENTITY_URL = ORIGIN + "/settings"
_DOC_ID = re.compile(r"doc_[0-9a-f]{16}\Z")
_SEGMENT = re.compile(r"[A-Za-z0-9._~-]{1,256}\Z")
_MARKER = re.compile(r"owned-canary-[0-9a-f]{24,64}\Z")
_PHASES = (
    ("direct-before", "member", "GET", "/api/documents/{doc}", 200),
    ("revoke", "owner", "PATCH", "/api/documents/{doc}/members/{member}", 200),
    ("stale-read", "member", "GET", "/api/document-exports/{handle}", 403),
    ("direct-after", "member", "GET", "/api/documents/{doc}", 403),
    ("retire", "owner", "PATCH", "/api/documents/{doc}/retire", 200),
    ("post-retire", "member", "GET", "/api/document-exports/{handle}", 404),
)
_ROUTE_LOCK = asyncio.Lock()


class ValS24ExemplarProposalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    owner_persona_id: str = Field(min_length=1, max_length=512)
    member_persona_id: str = Field(min_length=1, max_length=512)


class ValS24ExemplarDiscardRequest(ValS24ExemplarProposalRequest):
    capture_ref: str = Field(pattern=r"^native_ordered_capture:[0-9a-f]{64}$")


async def _operator_token(request: Request) -> None:
    """Private profiles require a token even when local development auth is off."""

    config = get_config()
    try:
        local_client = bool(
            request.client and ipaddress.ip_address(request.client.host).is_loopback
        )
    except ValueError:
        local_client = False
    if is_network_exposed(config.api_host) or not local_client:
        raise HTTPException(status_code=403, detail="val_exemplar_local_operator_required")
    authorization = request.headers.get("authorization", "")
    scheme, _, token = authorization.partition(" ")
    if (
        scheme.lower() != "bearer"
        or not token
        or not isinstance(config.security.api_token, str)
        or not config.security.api_token
        or not hmac.compare_digest(token, config.security.api_token)
    ):
        raise HTTPException(status_code=401, detail="val_exemplar_operator_token_required")


def _exact_val_url(url: str) -> bool:
    if not isinstance(url, str) or len(url) > 4096 or any(
        char.isspace() or ord(char) < 32 or char == "\\" for char in url
    ):
        return False
    try:
        parts = urlsplit(url)
        return bool(
            canonical_origin(url) == canonical_origin(ORIGIN)
            and parts.username is None and parts.password is None
            and not parts.query and not parts.fragment
            and parts.path.startswith("/") and "//" not in parts.path
            and "%" not in parts.path and ";" not in parts.path
            and all(segment not in {".", ".."} for segment in parts.path.split("/"))
        )
    except ValueError:
        return False


def _checked_capture(
    artifact: driver.PersonaCaptureArtifact, *,
    persona_id: str, session_id: str, page_url: str, stage: str,
) -> tuple[dict[str, Any], ...]:
    if (
        artifact.persona_id != persona_id
        or artifact.session_id != session_id
        or artifact.page_url != page_url
        or artifact.limit_reached
        or not artifact.records
        or len(artifact.records) > 64
    ):
        raise ExemplarProfileDenied("val_exemplar_capture_binding_invalid")
    output: list[dict[str, Any]] = []
    for index, record in enumerate(artifact.records):
        if (
            not isinstance(record, Mapping)
            or record.get("persona_id") != persona_id
            or not _exact_val_url(record.get("url"))
            or any(bool(record.get(key)) for key in (
                "request_truncated", "request_body_truncated",
                "response_truncated", "response_body_truncated",
            ))
            or type(record.get("response_status")) is not int
            or not 100 <= record["response_status"] <= 599
        ):
            raise ExemplarProfileDenied("val_exemplar_capture_incomplete_or_off_origin")
        copied = dict(record)
        copied["id"] = stable_hash("val_s24_exemplar_native_record", {
            "stage": stage, "index": index, "original_id": record.get("id"),
        })
        output.append(copied)
    return tuple(output)


def _api_records(records: tuple[dict[str, Any], ...]) -> tuple[dict[str, Any], ...]:
    return tuple(record for record in records if urlsplit(record["url"]).path.startswith("/api/"))


def _only_operation(
    records: tuple[dict[str, Any], ...], *, method: str, path: str, status: int,
) -> dict[str, Any]:
    if (
        len(records) != 1
        or records[0].get("method") != method
        or urlsplit(records[0]["url"]).path != path
        or records[0]["response_status"] != status
        or records[0].get("action") != "network_capture"
        or records[0].get("type") != "fetch"
    ):
        raise ExemplarProfileDenied("val_exemplar_operation_ambiguous_or_unobserved")
    return records[0]


def _json(record: Mapping[str, Any], field: str) -> dict[str, Any]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = value
        return result

    try:
        value = json.loads(record.get(field), object_pairs_hook=unique)
    except (TypeError, ValueError) as exc:
        raise ExemplarProfileDenied("val_exemplar_json_invalid") from exc
    if not isinstance(value, dict):
        raise ExemplarProfileDenied("val_exemplar_json_invalid")
    return value


def _created_document(records: tuple[dict[str, Any], ...]) -> tuple[str, str] | None:
    """Select an exact observed owned creation for bounded failure cleanup."""

    creates = [record for record in records if (
        record.get("method") == "POST"
        and record.get("url") == ORIGIN + "/api/documents"
        and record.get("response_status") == 201
        and record.get("action") == "network_capture"
        and record.get("type") == "fetch"
        and not any(bool(record.get(key)) for key in (
            "request_truncated", "request_body_truncated",
            "response_truncated", "response_body_truncated",
        ))
    )]
    if len(creates) != 1:
        return None
    try:
        request = _json(creates[0], "request_body")
        response = _json(creates[0], "response_body")
    except ExemplarProfileDenied:
        return None
    doc_id, marker = response.get("documentId"), request.get("body")
    if (
        not isinstance(doc_id, str) or _DOC_ID.fullmatch(doc_id) is None
        or not isinstance(marker, str) or _MARKER.fullmatch(marker) is None
        or request.get("title") != "Research export"
    ):
        return None
    return doc_id, marker


def _discovery(
    owner_records: tuple[dict[str, Any], ...],
    member_records: tuple[dict[str, Any], ...],
    *, member_email: str,
) -> tuple[str, str, str, str, str, str, str]:
    owned = _created_document(owner_records)
    if owned is None:
        raise ExemplarProfileDenied("val_exemplar_owned_creation_unobserved")
    doc_id, marker = owned
    owner_api = _api_records(owner_records)
    if len(owner_api) != 2 or owner_api[0]["url"] != ORIGIN + "/api/documents":
        raise ExemplarProfileDenied("val_exemplar_owner_operations_ambiguous")
    produced = _only_operation(
        owner_api[1:], method="POST",
        path=f"/api/documents/{doc_id}/export-links", status=201,
    )
    if _json(produced, "request_body") != {"member_email": member_email}:
        raise ExemplarProfileDenied("val_exemplar_export_recipient_mismatch")
    result = _json(produced, "response_body")
    handle, member_id = result.get("export_handle"), result.get("memberId")
    if (
        result.get("documentId") != doc_id
        or not isinstance(handle, str) or _SEGMENT.fullmatch(handle) is None
        or not isinstance(member_id, str) or _SEGMENT.fullmatch(member_id) is None
    ):
        raise ExemplarProfileDenied("val_exemplar_export_response_invalid")
    baseline = _only_operation(
        _api_records(member_records), method="GET",
        path=f"/api/document-exports/{handle}", status=200,
    )
    baseline_body = _json(baseline, "response_body")
    if baseline_body.get("documentId") != doc_id or baseline_body.get("body") != marker:
        raise ExemplarProfileDenied("val_exemplar_baseline_mismatch")
    return (
        doc_id, marker, member_id, handle,
        stable_hash("source_ref", owner_api[0]["id"]),
        stable_hash("source_ref", produced["id"]),
        stable_hash("source_ref", baseline["id"]),
    )


def _locator(kind: LocatorKind, pointer: str) -> ValueLocator:
    return ValueLocator(kind, pointer)


def _selection(
    *, exemplar_candidate_id: str, exemplar_creation_ref: str,
    fresh_creation_ref: str, phase_refs: tuple[str, ...],
) -> ExemplarProfileSelection:
    path_resource = _locator(LocatorKind.REQUEST_PATH, "/segments/2")
    return ExemplarProfileSelection(
        exemplar_candidate_id=exemplar_candidate_id,
        exemplar_creation_source_ref=exemplar_creation_ref,
        fresh_creation_source_ref=fresh_creation_ref,
        phase_source_refs=phase_refs,
        creation_marker_locator=_locator(LocatorKind.REQUEST_JSON, "/body"),
        creation_resource_locator=_locator(LocatorKind.RESPONSE_JSON, "/documentId"),
        producer_resource_locator=path_resource,
        baseline_resource_locator=_locator(LocatorKind.RESPONSE_JSON, "/documentId"),
        producer_member_locator=_locator(LocatorKind.RESPONSE_JSON, "/memberId"),
        producer_recipient_locator=_locator(LocatorKind.REQUEST_JSON, "/member_email"),
        producer_handle_locator=_locator(LocatorKind.RESPONSE_JSON, "/export_handle"),
        baseline_handle_locator=path_resource,
        revoke_resource_locator=path_resource,
        revoke_member_locator=_locator(LocatorKind.REQUEST_PATH, "/segments/4"),
        direct_resource_locator=path_resource,
        cleanup_resource_locator=path_resource,
        effect_pointer="/body", revoke_pointer="/revoked",
        cleanup_pointer="/deleted", denial_pointer="/error",
    )


async def _bound_identity_check(owner: Any, member: Any, sessions: dict[str, str]) -> None:
    def scope(url: str) -> bool:
        return _exact_val_url(url) and url == _IDENTITY_URL
    policy = ExecutionPolicy("bounty_safe", scope_filter=scope, budget=ProofBudget(
        max_total_requests=2, max_requests_per_endpoint=2,
        max_cross_object_reads=0, max_privilege_mutations=0, max_creates=0,
        allow_delete=False, allow_real_user_data_access=False,
    ))
    provenance = ProvenanceSink()
    provenance.record_context(
        target=ORIGIN, proof_mode=policy.mode, policy_digest=policy.digest(),
    )
    transport = SNDReplayTransport(scope_filter=scope)

    def executor(persona_id: str) -> PolicyExecutor:
        async def send(method: str, url: str, body: Any = None, **kwargs: Any):
            observed = await transport.send_bound(
                persona_id, sessions[persona_id],
                ReplayRequest(
                    method=method, url=url, body=body,
                    headers=dict(kwargs.get("headers") or {}),
                    max_response_chars=32_768, redirect_mode="manual",
                ),
            )
            if (
                observed.persona != persona_id
                or observed.session_id != sessions[persona_id]
                or observed.response.body_truncated
            ):
                raise ExemplarProfileDenied("val_exemplar_identity_transport_invalid")
            return observed.response.status, observed.response.body

        return PolicyExecutor(send, policy, provenance)

    await verify_native_persona_accounts(
        target_origin=ORIGIN, identity_url=_IDENTITY_URL,
        source_persona=owner, peer_persona=member,
        source_executor=executor(owner.persona_id),
        peer_executor=executor(member.persona_id),
    )


async def _same_sessions(sessions: dict[str, str]) -> None:
    for persona_id, session_id in sessions.items():
        binding = await driver.persona_session_binding(persona_id)
        if binding.session_id != session_id or not _exact_val_url(binding.current_url):
            raise ExemplarProfileDenied("val_exemplar_native_session_changed")


async def _retire_or_verify(
    owner_persona_id: str, owner_session_id: str, document_id: str,
    *, already_retired: bool, envelope: Any,
) -> bool:
    """Bounded exact-document cleanup; only a 404 owner read proves absence."""

    if _DOC_ID.fullmatch(document_id) is None:
        return False
    try:
        envelope.authorize_action(
            target_origin=ORIGIN, workflow=VAL_OWNED_CLEANUP_WORKFLOW,
        )
    except Exception:
        return False
    base = ORIGIN + f"/api/documents/{document_id}"
    def scope(url: str) -> bool:
        return url in {base, base + "/retire"}
    policy = ExecutionPolicy("bounty_safe", scope_filter=scope, budget=ProofBudget(
        max_total_requests=2, max_requests_per_endpoint=1,
        max_cross_object_reads=0, max_privilege_mutations=1, max_creates=0,
        allow_delete=False, allow_real_user_data_access=False,
    ))
    transport = SNDReplayTransport(scope_filter=scope)

    async def send(method: str, url: str, body: Any = None, **kwargs: Any):
        wire_body = json.dumps(body, separators=(",", ":")) if body is not None else None
        observed = await transport.send_bound(
            owner_persona_id, owner_session_id,
            ReplayRequest(
                method=method, url=url, body=wire_body,
                headers={"Content-Type": "application/json"} if body is not None else {},
                max_response_chars=32_768, redirect_mode="manual",
            ),
        )
        if (
            observed.persona != owner_persona_id
            or observed.session_id != owner_session_id
            or observed.response.body_truncated
        ):
            raise ExemplarProfileDenied("val_exemplar_cleanup_transport_invalid")
        return observed.response.status, observed.response.body

    executor = PolicyExecutor(send, policy, ProvenanceSink())
    if not already_retired:
        if not envelope.is_approved():
            return False
        action = CandidateAction(
            "PATCH", base + "/retire", body={"deleted": True},
            hint=OWNED_UPDATE_LOW_RISK,
            actor_persona_id=owner_persona_id,
            target_owner_persona_id=owner_persona_id,
            target_is_researcher_owned=True,
            expected_side_effect="cleanup_owned_val_exemplar_document",
            proof_goal="verify_no_orphaned_owned_state",
        )
        if not policy.evaluate_action(action).allowed:
            return False
        try:
            await executor.send_action(action, headers={"Content-Type": "application/json"})
        except Exception:
            return False
    read = CandidateAction(
        "GET", base, hint=SAFE_READ,
        actor_persona_id=owner_persona_id,
        target_owner_persona_id=owner_persona_id,
        target_is_researcher_owned=True,
        expected_side_effect="none", proof_goal="verify_owned_document_absent",
    )
    if not policy.evaluate_action(read).allowed:
        return False
    if not envelope.is_approved():
        return False
    try:
        status, _ = await executor.send_action(read, headers={})
    except Exception:
        return False
    return status == 404 and not executor.skipped


@router.post("/val-s24-derived-exemplar-proposal")
async def propose_val_s24_derived_exemplar(
    req: ValS24ExemplarProposalRequest,
    response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    """Capture one secure exemplar and one fresh owned object in native windows."""

    response.headers["Cache-Control"] = "no-store"
    if req.owner_persona_id == req.member_persona_id:
        raise HTTPException(status_code=409, detail="val_exemplar_distinct_accounts_required")
    try:
        validate_val_owned_cleanup_origin(ORIGIN)
    except Exception as exc:
        raise HTTPException(status_code=409, detail="val_exemplar_loopback_unavailable") from exc
    envelope = get_envelope(req.envelope_id)
    owner = PersonaVault().get_persona(req.owner_persona_id)
    member = PersonaVault().get_persona(req.member_persona_id)
    if envelope is None or owner is None or member is None:
        raise HTTPException(status_code=404, detail="val_exemplar_context_unavailable")
    try:
        if (envelope.authorized_origins != [ORIGIN]
                or envelope.h1_capture_urls_by_origin_and_persona):
            raise ExemplarProfileDenied("val_exemplar_exact_origin_grant_required")
        envelope.authorize_action(target_origin=ORIGIN, workflow=DERIVED_ARTIFACT_WORKFLOW)
        envelope.authorize_action(target_origin=ORIGIN, workflow=VAL_OWNED_CLEANUP_WORKFLOW)
        provisioned = envelope.provisioned_persona_ids_by_origin.get(ORIGIN, ())
        if (
            envelope.max_accounts_per_service < 2
            or owner.persona_id not in provisioned
            or member.persona_id not in provisioned
            or not owner.email or not member.email
            or owner.email.strip().casefold() == member.email.strip().casefold()
        ):
            raise ExemplarProfileDenied("val_exemplar_provisioned_accounts_required")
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
            raise ExemplarProfileDenied("val_exemplar_native_sessions_invalid")
        await _bound_identity_check(owner, member, sessions)
        await _same_sessions(sessions)
    except Exception as exc:
        if isinstance(exc, (ExemplarProfileDenied, NativeAccountBindingDenied)):
            reason = str(exc)
        elif isinstance(exc, driver.DriverBridgeError):
            reason = "val_exemplar_native_session_unavailable"
        else:
            reason = "val_exemplar_preflight_denied"
        raise HTTPException(status_code=409, detail={"reason": reason, "orphan_possible": False}) from exc

    async with _ROUTE_LOCK:
        documents: dict[str, str] = {}
        retired: set[str] = set()
        orphan_possible = False
        pair_pending = False
        retained_capture_ref: str | None = None
        current_pair: list[driver.PersonaCaptureArtifact] = []
        try:
            async def pair(page: str, stage: str):
                nonlocal orphan_possible, pair_pending
                envelope.authorize_action(
                    target_origin=ORIGIN, workflow=DERIVED_ARTIFACT_WORKFLOW,
                )
                await _same_sessions(sessions)
                current_pair.clear()
                orphan_possible = True
                pair_pending = True
                source, peer, _ = await driver.capture_persona_pair(
                    target_url=page,
                    source_persona_id=owner.persona_id,
                    peer_persona_id=member.persona_id,
                    prefer_target_url=True, bind_native_sessions=True,
                    allow_websockets=True, on_artifact=current_pair.append,
                )
                owner_records = _checked_capture(
                    source, persona_id=owner.persona_id,
                    session_id=sessions[owner.persona_id], page_url=page,
                    stage=stage + ":owner",
                )
                owned = _created_document(owner_records)
                if owned is not None:
                    documents[stage] = owned[0]
                peer_records = _checked_capture(
                    peer, persona_id=member.persona_id,
                    session_id=sessions[member.persona_id], page_url=page,
                    stage=stage + ":member",
                )
                details = _discovery(owner_records, peer_records, member_email=member.email)
                pair_pending = False
                return owner_records + peer_records, details

            exemplar_records, exemplar = await pair(_EXEMPLAR_PAGE, "exemplar")
            doc, marker, member_id, handle, create_ref, produce_ref, baseline_ref = exemplar
            phase_refs = [baseline_ref]
            attestations = [NativePhaseAttestation(
                source_ref=baseline_ref,
                record_index=next(i for i, record in enumerate(exemplar_records)
                                  if stable_hash("source_ref", record["id"]) == baseline_ref),
                actor_persona_id=member.persona_id,
                native_session_id=sessions[member.persona_id],
            )]
            for phase, role, method, template, status in _PHASES:
                envelope.authorize_action(
                    target_origin=ORIGIN, workflow=DERIVED_ARTIFACT_WORKFLOW,
                )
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
                expected_path = template.format(doc=doc, member=member_id, handle=handle)
                observed = _only_operation(
                    _api_records(records), method=method, path=expected_path,
                    status=status,
                )
                index = len(exemplar_records) + next(
                    i for i, record in enumerate(records) if record["id"] == observed["id"]
                )
                source_ref = stable_hash("source_ref", observed["id"])
                phase_refs.append(source_ref)
                attestations.append(NativePhaseAttestation(
                    source_ref=source_ref, record_index=index,
                    actor_persona_id=persona_id,
                    native_session_id=sessions[persona_id],
                ))
                exemplar_records += records
                if phase == "retire":
                    retired.add("exemplar")
            if not await _retire_or_verify(
                owner.persona_id, sessions[owner.persona_id], doc,
                already_retired=True, envelope=envelope,
            ):
                raise ExemplarProfileDenied("val_exemplar_retire_unverified")
            await _same_sessions(sessions)
            exemplar_ledger = ValueLineageLedger(exemplar_records)
            baseline_index = attestations[0].record_index
            prefix = ValueLineageLedger(exemplar_records[:baseline_index + 1])
            exemplar_candidates = [item for item in prefix.artifact_candidates if (
                item.producer_source_ref == produce_ref
                and item.consumer_source_ref == baseline_ref
                and item.producer_locator == _locator(LocatorKind.RESPONSE_JSON, "/export_handle")
                and item.consumer_locator == _locator(LocatorKind.REQUEST_PATH, "/segments/2")
            )]
            if len(exemplar_candidates) != 1:
                raise ExemplarProfileDenied("val_exemplar_candidate_ambiguous")
            fresh_records, fresh = await pair(_FRESH_PAGE, "fresh")
            fresh_doc, _, _, _, fresh_create_ref, fresh_produce_ref, fresh_baseline_ref = fresh
            if fresh_doc == doc:
                raise ExemplarProfileDenied("val_exemplar_fresh_document_not_distinct")
            fresh_owner_count = len(current_pair[0].records)
            prepared = prepare_native_ordered_artifact_leads(
                fresh_records[:fresh_owner_count], fresh_records[fresh_owner_count:],
                source_persona_id=owner.persona_id,
                peer_persona_id=member.persona_id,
                source_capture_persona_id=owner.persona_id,
                peer_capture_persona_id=member.persona_id,
                source_limit_reached=False, peer_limit_reached=False,
                scope_filter=_exact_val_url,
            )
            if prepared.summary.get("status") != "analyzed":
                raise ExemplarProfileDenied("val_exemplar_fresh_lineage_unavailable")
            if not remember_native_ordered_capture(
                prepared, target_origin=ORIGIN,
                source_persona_id=owner.persona_id,
                peer_persona_id=member.persona_id,
                envelope_id=envelope.envelope_id,
                envelope_signature=envelope.attestation_signature,
                source_session_id=sessions[owner.persona_id],
                peer_session_id=sessions[member.persona_id],
            ):
                raise ExemplarProfileDenied("val_exemplar_fresh_capture_not_retained")
            retained_capture_ref = prepared.summary["capture_ref"]
            review_expires_at = datetime.fromtimestamp(
                time.time() + 14 * 60, timezone.utc,
            ).isoformat()
            capture_ref = retained_capture_ref
            loaded = load_native_ordered_capture(
                capture_ref,
                expected_target_origin=ORIGIN,
                expected_source_persona_id=owner.persona_id,
                expected_peer_persona_id=member.persona_id,
                expected_envelope_id=envelope.envelope_id,
                expected_envelope_signature=envelope.attestation_signature,
                expected_source_session_id=sessions[owner.persona_id],
                expected_peer_session_id=sessions[member.persona_id],
            )
            fresh_candidates = [item for item in loaded.ledger().artifact_candidates if (
                item.producer_source_ref == fresh_produce_ref
                and item.consumer_source_ref == fresh_baseline_ref
                and item.producer_locator == _locator(LocatorKind.RESPONSE_JSON, "/export_handle")
                and item.consumer_locator == _locator(LocatorKind.REQUEST_PATH, "/segments/2")
            )]
            if len(fresh_candidates) != 1:
                raise ExemplarProfileDenied("val_exemplar_fresh_candidate_ambiguous")
            proposal = compile_derived_artifact_exemplar_profile(
                exemplar_records=exemplar_records,
                exemplar_capture_digest=exemplar_ledger.capture_digest,
                exemplar_owner_persona_id=owner.persona_id,
                exemplar_member_persona_id=member.persona_id,
                exemplar_owner_session_id=sessions[owner.persona_id],
                exemplar_member_session_id=sessions[member.persona_id],
                exemplar_native_phase_attestations=tuple(attestations),
                fresh_capture=loaded, fresh_candidate_id=fresh_candidates[0].candidate_id,
                fresh_owner_persona_id=owner.persona_id,
                fresh_member_persona_id=member.persona_id,
                selection=_selection(
                    exemplar_candidate_id=exemplar_candidates[0].candidate_id,
                    exemplar_creation_ref=create_ref,
                    fresh_creation_ref=fresh_create_ref,
                    phase_refs=tuple(phase_refs),
                ),
            )
            await _same_sessions(sessions)
            profile = proposal.private_profile()
            profile_ref = DerivedArtifactProfileInput.model_validate(profile).reference()
            return {
                "status": "proposed", "proposal": proposal.summary(),
                "profile_ref": profile_ref, "capture_ref": capture_ref,
                "candidate_id": fresh_candidates[0].candidate_id,
                "profile": profile, "exemplar_cleanup_verified": True,
                "fresh_owned_state_retained": True,
                "review_expires_at": review_expires_at,
                "executable": False, "finding_authority": False,
                "promotion_authority": False,
            }
        except Exception as exc:
            cleanup: dict[str, bool] = {}
            for artifact in current_pair:
                if artifact.persona_id == owner.persona_id:
                    owned = _created_document(tuple(artifact.records))
                    if owned is not None:
                        stage = "exemplar" if artifact.page_url == _EXEMPLAR_PAGE else "fresh"
                        documents[stage] = owned[0]
            for stage, document_id in documents.items():
                try:
                    cleanup[stage] = await _retire_or_verify(
                        owner.persona_id, sessions[owner.persona_id], document_id,
                        already_retired=stage in retired, envelope=envelope,
                    )
                except Exception:
                    cleanup[stage] = False
            capture_invalidated = retained_capture_ref is None
            if retained_capture_ref is not None and cleanup.get("fresh") is True:
                try:
                    operation_token = claim_native_ordered_capture_operation(
                        retained_capture_ref
                    )
                    try:
                        discard_native_ordered_capture(
                            retained_capture_ref,
                            operation_token=operation_token,
                            expected_target_origin=ORIGIN,
                            expected_source_persona_id=owner.persona_id,
                            expected_peer_persona_id=member.persona_id,
                            expected_envelope_id=envelope.envelope_id,
                            expected_envelope_signature=envelope.attestation_signature,
                            expected_source_session_id=sessions[owner.persona_id],
                            expected_peer_session_id=sessions[member.persona_id],
                        )
                        capture_invalidated = True
                    finally:
                        release_native_ordered_capture_operation(
                            retained_capture_ref, operation_token,
                        )
                except Exception:
                    capture_invalidated = False
            reason = str(exc) if isinstance(exc, ExemplarProfileDenied) else "val_exemplar_capture_or_compile_failed"
            raise HTTPException(status_code=409, detail={
                "reason": reason,
                "orphan_possible": orphan_possible and (
                    pair_pending or not documents or not all(cleanup.values())
                ),
                "cleanup_verified": cleanup,
                "private_handoff_invalidated": capture_invalidated,
            }) from exc


async def _discard_val_s24_derived_exemplar_claimed(
    req: ValS24ExemplarDiscardRequest,
    response: Response,
    operation_token: str,
) -> dict[str, Any]:
    """Retire the exact fresh owned document and invalidate its private capture."""

    response.headers["Cache-Control"] = "no-store"
    if req.owner_persona_id == req.member_persona_id:
        raise HTTPException(status_code=409, detail="val_exemplar_distinct_accounts_required")
    try:
        validate_val_owned_cleanup_origin(ORIGIN)
    except Exception as exc:
        raise HTTPException(status_code=409, detail="val_exemplar_loopback_unavailable") from exc
    envelope = get_envelope(req.envelope_id)
    owner = PersonaVault().get_persona(req.owner_persona_id)
    member = PersonaVault().get_persona(req.member_persona_id)
    if envelope is None or owner is None or member is None:
        raise HTTPException(status_code=404, detail="val_exemplar_context_unavailable")
    try:
        if (envelope.authorized_origins != [ORIGIN]
                or envelope.h1_capture_urls_by_origin_and_persona):
            raise ExemplarProfileDenied("val_exemplar_exact_origin_grant_required")
        envelope.authorize_action(
            target_origin=ORIGIN, workflow=VAL_OWNED_CLEANUP_WORKFLOW,
        )
        provisioned = envelope.provisioned_persona_ids_by_origin.get(ORIGIN, ())
        if (
            envelope.max_accounts_per_service < 2
            or owner.persona_id not in provisioned
            or member.persona_id not in provisioned
            or not owner.email or not member.email
            or owner.email.strip().casefold() == member.email.strip().casefold()
        ):
            raise ExemplarProfileDenied("val_exemplar_provisioned_accounts_required")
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
            raise ExemplarProfileDenied("val_exemplar_native_sessions_invalid")
        loaded = load_native_ordered_capture(
            req.capture_ref,
            expected_target_origin=ORIGIN,
            expected_source_persona_id=owner.persona_id,
            expected_peer_persona_id=member.persona_id,
            expected_envelope_id=envelope.envelope_id,
            expected_envelope_signature=envelope.attestation_signature,
            expected_source_session_id=sessions[owner.persona_id],
            expected_peer_session_id=sessions[member.persona_id],
        )
        first_member = next(
            index for index, record in enumerate(loaded.ordered_records)
            if record.get("persona_id") == member.persona_id
        )
        owner_records = loaded.ordered_records[:first_member]
        member_records = loaded.ordered_records[first_member:]
        document_id, *_ = _discovery(
            owner_records, member_records, member_email=member.email,
        )
        await _bound_identity_check(owner, member, sessions)
        await _same_sessions(sessions)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, ExemplarProfileDenied) else "val_exemplar_discard_preflight_denied"
        raise HTTPException(status_code=409, detail={
            "reason": reason, "orphan_possible": True,
            "cleanup_verified": False,
        }) from exc
    async with _ROUTE_LOCK:
        try:
            cleaned = await _retire_or_verify(
                owner.persona_id, sessions[owner.persona_id], document_id,
                already_retired=False, envelope=envelope,
            )
        except Exception:
            cleaned = False
        if not cleaned:
            raise HTTPException(status_code=409, detail={
                "reason": "val_exemplar_discard_unverified",
                "orphan_possible": True, "cleanup_verified": False,
            })
        try:
            discard_native_ordered_capture(
                req.capture_ref,
                operation_token=operation_token,
                expected_target_origin=ORIGIN,
                expected_source_persona_id=owner.persona_id,
                expected_peer_persona_id=member.persona_id,
                expected_envelope_id=envelope.envelope_id,
                expected_envelope_signature=envelope.attestation_signature,
                expected_source_session_id=sessions[owner.persona_id],
                expected_peer_session_id=sessions[member.persona_id],
            )
        except Exception as exc:
            raise HTTPException(status_code=409, detail={
                "reason": "val_exemplar_discard_capture_invalidation_failed",
                "orphan_possible": False, "cleanup_verified": True,
            }) from exc
        return {
            "status": "discarded", "capture_ref": req.capture_ref,
            "cleanup_verified": True, "orphan_possible": False,
        }


@router.post("/val-s24-derived-exemplar-discard")
async def discard_val_s24_derived_exemplar(
    req: ValS24ExemplarDiscardRequest,
    response: Response,
    _: None = Depends(_operator_token),
) -> dict[str, Any]:
    """Serialize retirement with any experiment using the same capture."""

    try:
        operation_token = claim_native_ordered_capture_operation(req.capture_ref)
    except NativeCaptureStoreError as exc:
        raise HTTPException(status_code=409, detail={
            "reason": str(exc), "orphan_possible": True,
            "cleanup_verified": False,
        }) from exc
    try:
        return await _discard_val_s24_derived_exemplar_claimed(
            req, response, operation_token,
        )
    finally:
        release_native_ordered_capture_operation(req.capture_ref, operation_token)
