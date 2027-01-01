"""Review resource declarations in an independently verified retained login.

Observation reads the already loaded page. It never navigates, changes the
window's resource policy, grants account actions, or creates a finding.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from core.base.scope import canonical_origin
from core.base.private_storage import private_directory, private_file
from core.behavior.normalize import stable_hash
from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_native_resources import (
    MAX_NATIVE_RESOURCES, authorize_native_resource_manifest,
    exact_native_page_url, native_page_scope_url,
)
from core.foundry.authorization import get_envelope
from core.server.routers import driver, h1_provisioned_login as login, h1_signup_entry as entry
from core.server.routers.val_derived_exemplar import _operator_token

router = APIRouter(tags=["foundry"])
_WORKFLOW = "h1_authenticated_resource_observation_v1:"
_HANDOFF_WORKFLOW = "h1_authenticated_resource_handoff_v1:"
_ACTIVE_HANDOFFS: dict[str, dict[str, Any]] = {}
# The receipt retains both the selected request and the canonical 1 MiB
# manifest. Bound the complete record before claiming or installing it.
_MAX_HANDOFF_RECEIPT_BYTES = 3 * 1024 * 1024


class AuthenticatedResourceReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session_ref: str = Field(pattern=r"^h1_provisioned_login_session:[0-9a-f]{64}$")


class AuthenticatedResourceObserveRequest(AuthenticatedResourceReviewRequest):
    review_ref: str = Field(pattern=r"^h1_authenticated_resource_review:[0-9a-f]{64}$")
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


class AuthenticatedResourceHandoffReviewRequest(AuthenticatedResourceReviewRequest):
    source_observation_ref: str = Field(pattern=r"^h1_signup_entry_observation:[0-9a-f]{64}$")
    resources: list[entry.NativeResourceSelection] = Field(min_length=1, max_length=MAX_NATIVE_RESOURCES)
    additional_context_observation_refs: list[str] = Field(default_factory=list, max_length=7)


class AuthenticatedResourceHandoffRequest(AuthenticatedResourceHandoffReviewRequest):
    review_ref: str = Field(pattern=r"^h1_authenticated_resource_handoff_review:[0-9a-f]{64}$")
    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")


def _receipt_path(reference: str) -> Path:
    if (not reference.startswith("h1_authenticated_resource_handoff_receipt:")
            or len(reference.rsplit(":", 1)[1]) != 64
            or any(c not in "0123456789abcdef" for c in reference.rsplit(":", 1)[1])):
        raise ValueError("authenticated_resource_receipt_invalid")
    root = Path(os.environ.get("SENTINEL_DATA_DIR", str(Path.home() / ".sentinelforge")))
    folder = root / "authenticated_resource_handoffs"
    private_directory(folder, parents=True)
    return folder / (reference.rsplit(":", 1)[1] + ".json")


def _read_receipt(reference: str) -> dict[str, Any]:
    descriptor = private_file(_receipt_path(reference), flags=os.O_RDONLY)
    with os.fdopen(descriptor, "rb") as source:
        raw = source.read(_MAX_HANDOFF_RECEIPT_BYTES + 1)
    if len(raw) > _MAX_HANDOFF_RECEIPT_BYTES:
        raise ValueError("authenticated_resource_receipt_invalid")
    result = json.loads(raw)
    if not isinstance(result, dict) or result.get("receipt_ref") != reference:
        raise ValueError("authenticated_resource_receipt_invalid")
    return result


def _write_receipt(receipt: dict[str, Any], *, claim: bool = False) -> None:
    raw = json.dumps(receipt, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    if len(raw) > _MAX_HANDOFF_RECEIPT_BYTES:
        raise ValueError("authenticated_resource_receipt_too_large")
    path = _receipt_path(receipt["receipt_ref"])
    destination = path if claim else path.with_name("." + path.name + "." + uuid.uuid4().hex)
    try:
        descriptor = private_file(destination, flags=os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with os.fdopen(descriptor, "wb") as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        if not claim:
            destination.replace(path)
        descriptor = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        if not claim:
            destination.unlink(missing_ok=True)


def _handoff_envelope(req, review, snapshot, username):
    envelope = get_envelope(req.envelope_id)
    if (envelope is None or envelope.researcher_identity != username
            or envelope.target_handle != snapshot.handle
            or envelope.authorized_origins != [snapshot.target_origin]
            or envelope.allowed_workflows != [review["workflow"]]
            or envelope.max_accounts_per_service != 0
            or envelope.provisioned_persona_ids_by_origin or envelope.signup_persona_ids_by_origin
            or envelope.signup_recipe_ids_by_origin or envelope.signup_recipe_ids_by_origin_and_persona
            or envelope.h1_capture_urls_by_origin_and_persona
            or review["review_ref"] != req.review_ref
            or review["review_ref"] not in envelope.authorization_basis.split()
            or snapshot.required_basis_marker not in envelope.authorization_basis.split()):
        raise ValueError("authenticated_resource_handoff_envelope_invalid")
    envelope.authorize_action(target_origin=snapshot.target_origin, workflow=review["workflow"])
    if not snapshot.admit(envelope).allows(native_page_scope_url(review["page_url"])):
        raise ValueError("authenticated_resource_handoff_page_outside_scope")
    authorize_native_resource_manifest(review["native_resource_manifest"], snapshot, envelope)
    return envelope


def _active_digest(session, snapshot, username):
    receipt = _ACTIVE_HANDOFFS.get(session.session_ref)
    if receipt is None:
        return session.review.native_resource_manifest_digest
    if (_read_receipt(receipt["receipt_ref"]) != receipt or receipt["state"] != "applied"
            or receipt["identity_capsule_sha256"] != session.capsule_sha256
            or receipt["identity_evidence_ref"] != session.evidence_ref
            or receipt["native_session_id"] != session.native_session_id
            or receipt["login_review_ref"] != session.review_ref
            or receipt["login_envelope_signature"] != session.envelope_signature):
        raise ValueError("authenticated_resource_handoff_receipt_changed")
    req = AuthenticatedResourceHandoffRequest.model_validate(receipt["request"])
    envelope = _handoff_envelope(req, receipt["review"], snapshot, username)
    if envelope.attestation_signature != receipt["envelope_signature"]:
        raise ValueError("authenticated_resource_handoff_authority_changed")
    return receipt["review"]["native_resource_manifest_digest"]


async def _context(session_ref: str, *, transition_digest: str | None = None):
    session = login._session(session_ref)
    if (session.state != "verified" or not session.evidence_ref
            or not session.capsule_id or not session.capsule_sha256
            or not session.provenance_root):
        raise ValueError("authenticated_resource_login_unverified")
    vault, persona, username, original, _, _, original_envelope, _ = await asyncio.to_thread(
        login._admission, session.review, envelope_id=session.envelope_id,
        expected_review_ref=session.review_ref,
    )
    if (original.review_digest != session.review_digest
            or original_envelope.attestation_signature != session.envelope_signature
            or not vault.verify_h1_identity_capsule(capsule_id=session.capsule_id,
                expected_sha256=session.capsule_sha256, expected_root=session.provenance_root)):
        raise ValueError("authenticated_resource_identity_proof_changed")
    binding = await driver.persona_session_binding(persona.persona_id)
    page = exact_native_page_url(binding.current_url)
    if (binding.persona_id != persona.persona_id
            or binding.session_id != session.native_session_id
            or canonical_origin(page) != canonical_origin(original.target_origin)):
        raise ValueError("authenticated_resource_native_binding_changed")
    client = HackerOneClient()
    if client.credential_username() != username:
        raise ValueError("authenticated_resource_researcher_changed")
    current = await asyncio.to_thread(fetch_h1_active_snapshot, client,
        handle=session.review.h1_program_handle, target_url=native_page_scope_url(page))
    if (current.target_origin != original.target_origin
            or current.review_digest != session.review_digest
            or required_per_request_header(current.program.policy, target_url=current.target_url) is not None):
        raise ValueError("authenticated_resource_scope_changed")
    active_digest = _active_digest(session, current, username)
    if binding.native_resource_manifest_digest != (
            transition_digest if transition_digest is not None else active_digest):
        raise ValueError("authenticated_resource_native_binding_changed")
    profile = stable_hash("h1_authenticated_resource_review", {
        "login_session_ref": session_ref, "login_review_ref": session.review_ref,
        "login_envelope_signature": session.envelope_signature,
        "identity_evidence_ref": session.evidence_ref,
        "identity_capsule_sha256": session.capsule_sha256,
        "identity_provenance_root": session.provenance_root,
        "persona_id": persona.persona_id, "native_session_id": binding.session_id,
        "page_url": page, "native_resource_manifest_digest": binding.native_resource_manifest_digest,
        "review_marker": current.required_basis_marker, "researcher_identity": username,
        "target_requests": 0, "navigation_count": 0, "resource_policy_changes": 0,
    })
    return session, persona, username, current, binding, profile


def _authorize(req: AuthenticatedResourceObserveRequest, context):
    session, _, username, snapshot, binding, profile = context
    envelope = get_envelope(req.envelope_id)
    workflow = _WORKFLOW + profile.rsplit(":", 1)[1]
    if (profile != req.review_ref or envelope is None
            or envelope.envelope_id == session.envelope_id
            or envelope.researcher_identity != username
            or envelope.target_handle != snapshot.handle
            or envelope.authorized_origins != [snapshot.target_origin]
            or envelope.allowed_workflows != [workflow]
            or envelope.max_accounts_per_service != 0
            or envelope.provisioned_persona_ids_by_origin or envelope.signup_persona_ids_by_origin
            or envelope.signup_recipe_ids_by_origin or envelope.signup_recipe_ids_by_origin_and_persona
            or envelope.h1_capture_urls_by_origin_and_persona
            or profile not in envelope.authorization_basis.split()
            or snapshot.required_basis_marker not in envelope.authorization_basis.split()):
        raise ValueError("authenticated_resource_envelope_invalid")
    envelope.authorize_action(target_origin=snapshot.target_origin, workflow=workflow)
    admission = snapshot.admit(envelope)
    if not admission.allows(native_page_scope_url(binding.current_url)):
        raise ValueError("authenticated_resource_page_outside_scope")
    return envelope


@router.post("/h1-provisioned-login/resources/review")
async def review_authenticated_resources(
    req: AuthenticatedResourceReviewRequest, _: None = Depends(_operator_token),
) -> dict[str, Any]:
    async with login._LOCK:
        try:
            session, persona, username, snapshot, binding, profile = await _context(req.session_ref)
        except Exception as exc:
            raise HTTPException(status_code=409, detail="h1_authenticated_resource_review_unavailable") from exc
    return {
        "review_ref": profile, "workflow": _WORKFLOW + profile.rsplit(":", 1)[1],
        "review_marker": snapshot.required_basis_marker, "target_origin": snapshot.target_origin,
        "target_handle": snapshot.handle, "researcher_identity": username,
        "persona_id": persona.persona_id, "login_session_ref": session.session_ref,
        "page_url": binding.current_url,
        "native_resource_manifest_digest": binding.native_resource_manifest_digest,
    }


@router.post("/h1-provisioned-login/resources/observe")
async def observe_authenticated_resources(
    req: AuthenticatedResourceObserveRequest, _: None = Depends(_operator_token),
) -> dict[str, Any]:
    async with login._LOCK, entry._LOCK:
        try:
            context = await _context(req.session_ref)
            envelope = _authorize(req, context)
            session, persona, username, snapshot, binding, profile = context
            result = await driver.node_manager.send_command({
                "request_id": uuid.uuid4().hex,
                "command": "h1_authenticated_page_resource_snapshot",
                "args": {"persona": persona.persona_id,
                    "expected_session_id": binding.session_id,
                    "expected_native_resource_manifest_digest": binding.native_resource_manifest_digest,
                    "page_url": binding.current_url},
            }, timeout=10.0)
            if (type(result) is not dict or set(result) != {
                    "persona_id", "session_id", "native_resource_manifest_digest", "snapshot"}
                    or result["persona_id"] != persona.persona_id
                    or result["session_id"] != binding.session_id
                    or result["native_resource_manifest_digest"] != binding.native_resource_manifest_digest):
                raise ValueError("authenticated_resource_snapshot_binding_changed")
            current_context = await _context(req.session_ref)
            current_envelope = _authorize(req, current_context)
            if current_context[-1] != profile or current_envelope.to_dict() != envelope.to_dict():
                raise ValueError("authenticated_resource_authority_changed")
            shape_req = entry.SignupEntryReviewRequest(
                h1_program_handle=snapshot.handle, target_url=binding.current_url,
                resource_discovery_only=True,
            )
            observed = entry._native_resource_snapshot(result["snapshot"], shape_req, snapshot)
            provenance = {
                "login_session_ref": session.session_ref,
                "identity_evidence_ref": session.evidence_ref,
                "identity_capsule_sha256": session.capsule_sha256,
                "native_session_id": binding.session_id,
                "native_resource_manifest_digest": binding.native_resource_manifest_digest,
                "observation_envelope_id": envelope.envelope_id,
                "observation_envelope_signature": envelope.attestation_signature,
            }
            ref = entry._retain_observation(snapshot, username, profile, observed,
                source_kind="native_authenticated_dom", source_provenance=provenance)
        except Exception as exc:
            raise HTTPException(status_code=409, detail="h1_authenticated_resource_observation_unavailable") from exc
    return {
        "review_ref": profile, "review_mode": entry._RESOURCE_DISCOVERY, **observed,
        "observation_status": "native_resources_observed", "observation_ref": ref,
        "observation_expires_in_seconds": entry._OBSERVATION_TTL,
        "source_authentication": "verified_native_session",
        "account_creation_authority": False, "target_requests_sent": 0,
        "navigation_count": 0, "request_count_kind": "retained_dom_read_only",
    }


def _authenticated_source(reference, context, previous_digest):
    session, persona, username, snapshot, binding, _ = context
    visited = set()
    while reference not in visited and len(visited) < entry._MAX_OBSERVATIONS:
        visited.add(reference)
        observation = entry._OBSERVATIONS.get(reference)
        if (observation is None or observation.handle != snapshot.handle
                or observation.origin != snapshot.target_origin
                or observation.researcher_identity != username
                or observation.review_digest != snapshot.review_digest
                or observation.source_url != binding.current_url
                or observation.observed_at + entry._OBSERVATION_TTL <= time.monotonic()
                or observation.source_provenance_json is None):
            break
        provenance = json.loads(observation.source_provenance_json)
        if observation.source_kind == "native_authenticated_dom":
            if (provenance.get("login_session_ref") == session.session_ref
                    and provenance.get("identity_evidence_ref") == session.evidence_ref
                    and provenance.get("identity_capsule_sha256") == session.capsule_sha256
                    and provenance.get("native_session_id") == binding.session_id
                    and provenance.get("native_resource_manifest_digest") == previous_digest):
                return
            break
        if observation.source_kind != "native_module_graph":
            break
        if provenance.get("collection_ref") is not None:
            from core.server.routers.h1_module_collections import validate_completed_authenticated_collection

            validate_completed_authenticated_collection(
                provenance["collection_ref"], provenance.get("graph_sha256"), context, previous_digest,
            )
            return
        reference = provenance.get("source_observation_ref")
    raise ValueError("authenticated_resource_handoff_source_invalid")


async def _handoff_context(req, *, transition: dict[str, Any] | None = None):
    context = await _context(req.session_ref, transition_digest=(
        transition["review"]["native_resource_manifest_digest"] if transition else None
    ))
    session, persona, username, snapshot, binding, _ = context
    previous = (transition["review"]["previous_native_resource_manifest_digest"]
                if transition else binding.native_resource_manifest_digest)
    selected = await entry.review_h1_signup_resources_endpoint(
        entry.SignupResourceReviewRequest(
            h1_program_handle=snapshot.handle, source_observation_ref=req.source_observation_ref,
            resources=req.resources,
            additional_context_observation_refs=req.additional_context_observation_refs,
        ), _=True,
    )
    _authenticated_source(req.source_observation_ref, context, previous)
    if selected["native_resource_manifest_digest"] == previous:
        raise ValueError("authenticated_resource_handoff_no_change")
    material = {
        "login_session_ref": session.session_ref, "login_review_ref": session.review_ref,
        "login_envelope_signature": session.envelope_signature,
        "identity_evidence_ref": session.evidence_ref, "identity_capsule_sha256": session.capsule_sha256,
        "identity_provenance_root": session.provenance_root,
        "persona_id": persona.persona_id, "native_session_id": binding.session_id,
        "page_url": binding.current_url, "previous_native_resource_manifest_digest": previous,
        "native_resource_manifest_digest": selected["native_resource_manifest_digest"],
        "source_observation_ref": req.source_observation_ref,
        "additional_context_observation_refs": req.additional_context_observation_refs,
        "review_marker": snapshot.required_basis_marker, "researcher_identity": username,
        "target_requests": 0, "navigation_count": 0, "resource_policy_changes": 1,
    }
    profile = stable_hash("h1_authenticated_resource_handoff_review", material)
    review = {
        "review_ref": profile, "workflow": _HANDOFF_WORKFLOW + profile.rsplit(":", 1)[1],
        "review_marker": snapshot.required_basis_marker, "target_origin": snapshot.target_origin,
        "target_handle": snapshot.handle, "researcher_identity": username,
        "persona_id": persona.persona_id, "native_session_id": binding.session_id,
        "login_session_ref": session.session_ref, "page_url": binding.current_url,
        "previous_native_resource_manifest_digest": previous,
        "native_resource_manifest_digest": selected["native_resource_manifest_digest"],
        "native_resource_manifest": selected["native_resource_manifest"],
        "source_observation_ref": req.source_observation_ref,
    }
    return context, review


def _handoff_receipt_ref(req):
    return stable_hash("h1_authenticated_resource_handoff_receipt", {
        "session_ref": req.session_ref, "review_ref": req.review_ref,
    })


def _handoff_result(receipt, *, reconciled=False):
    return {
        **receipt["review"], "state": "reconciled" if reconciled else "applied",
        "receipt_ref": receipt["receipt_ref"], "target_requests_sent": 0,
        "navigation_count": 0, "resource_policy_changes": 1, "session_preserved": True,
        "account_creation_authority": False,
    }


async def _complete_handoff(req, receipt):
    context, review = await _handoff_context(req, transition=receipt)
    envelope = _handoff_envelope(req, review, context[3], context[2])
    if (review != receipt["review"] or envelope.attestation_signature != receipt["envelope_signature"]
            or req.model_dump() != receipt["request"]):
        raise ValueError("authenticated_resource_handoff_changed")
    completed = {**receipt, "state": "applied"}
    _write_receipt(completed)
    _ACTIVE_HANDOFFS[req.session_ref] = completed
    return completed


@router.post("/h1-provisioned-login/resources/handoff-review")
async def review_authenticated_resource_handoff(
    req: AuthenticatedResourceHandoffReviewRequest, _: None = Depends(_operator_token),
) -> dict[str, Any]:
    async with login._LOCK:
        try:
            _, review = await _handoff_context(req)
            return review
        except Exception as exc:
            raise HTTPException(status_code=409, detail="h1_authenticated_resource_handoff_review_unavailable") from exc


@router.post("/h1-provisioned-login/resources/handoff")
async def handoff_authenticated_resources(
    req: AuthenticatedResourceHandoffRequest, _: None = Depends(_operator_token),
) -> dict[str, Any]:
    async with login._LOCK:
        try:
            context, review = await _handoff_context(req)
            session, _, username, snapshot, _, _ = context
            envelope = _handoff_envelope(req, review, snapshot, username)
            if envelope.envelope_id == session.envelope_id:
                raise ValueError("authenticated_resource_handoff_requires_separate_authority")
            receipt = {
                "receipt_ref": _handoff_receipt_ref(req), "state": "claimed",
                "request": req.model_dump(), "review": review,
                "envelope_signature": envelope.attestation_signature,
                "identity_capsule_sha256": session.capsule_sha256,
                "identity_evidence_ref": session.evidence_ref,
                "native_session_id": session.native_session_id,
                "login_review_ref": session.review_ref,
                "login_envelope_signature": session.envelope_signature,
                "previous_receipt_ref": _ACTIVE_HANDOFFS.get(session.session_ref, {}).get("receipt_ref"),
            }
            # Durable exclusive claim precedes dispatch. Failures require read-only
            # reconciliation; neither this endpoint nor reconcile repeats installation.
            _write_receipt(receipt, claim=True)
            result = await driver.node_manager.send_command({
                "request_id": uuid.uuid4().hex, "command": "h1_authenticated_resource_handoff",
                "args": {"persona": review["persona_id"],
                    "expected_session_id": review["native_session_id"],
                    "expected_native_resource_manifest_digest": review["previous_native_resource_manifest_digest"],
                    "page_url": review["page_url"],
                    "native_resource_manifest": review["native_resource_manifest"],
                    "native_resource_manifest_digest": review["native_resource_manifest_digest"]},
            }, timeout=15.0)
            expected = {key: review[key] for key in (
                "persona_id", "native_resource_manifest_digest", "previous_native_resource_manifest_digest", "page_url",
            )}
            expected["session_id"] = review["native_session_id"]
            if type(result) is not dict or result != expected:
                raise ValueError("authenticated_resource_handoff_native_result_invalid")
            return _handoff_result(await _complete_handoff(req, receipt))
        except Exception as exc:
            raise HTTPException(status_code=409, detail="h1_authenticated_resource_handoff_unavailable_reconcile_if_dispatched") from exc


@router.post("/h1-provisioned-login/resources/handoff-reconcile")
async def reconcile_authenticated_resource_handoff(
    req: AuthenticatedResourceHandoffRequest, _: None = Depends(_operator_token),
) -> dict[str, Any]:
    async with login._LOCK:
        try:
            receipt = _read_receipt(_handoff_receipt_ref(req))
            if receipt.get("state") not in {"claimed", "applied"} or receipt.get("request") != req.model_dump():
                raise ValueError("authenticated_resource_handoff_receipt_invalid")
            return _handoff_result(await _complete_handoff(req, receipt), reconciled=True)
        except Exception as exc:
            raise HTTPException(status_code=409, detail="h1_authenticated_resource_handoff_reconcile_unavailable") from exc
