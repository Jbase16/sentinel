"""Separately authorized, checkpointed module-source collections.

Incomplete collections are private progress, never resource-review evidence.
Only a completed static closure enters the existing resource selection path.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from dataclasses import asdict
import fcntl
import hashlib
import json
import os
from pathlib import Path
import time
import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
import httpx
from pydantic import BaseModel, ConfigDict, Field

from core.base.private_storage import private_directory, private_file
from core.base.scope import canonical_origin
from core.behavior.normalize import stable_hash
from core.bounty.h1_active_admission import fetch_h1_active_snapshot
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_module_resources import (
    H1ModuleResourceError, MAX_MODULE_CATALOG, MAX_GRAPH_REQUESTS,
    MAX_GRAPH_BATCH_REQUESTS, MAX_GRAPH_BATCH_SECONDS, MAX_GRAPH_BYTES,
    observe_native_module_graph_batch,
)
from core.bounty.h1_native_resources import (
    authorize_native_resource_manifest, native_resource_manifest_digest,
    native_page_scope_url,
)
from core.bounty.h1_request_pacing import H1RequestPacer
from core.foundry.authorization import get_envelope
from core.net.http_factory import create_async_client
from core.server.routers import h1_signup_entry as entry
from core.server.routers import h1_provisioned_login as login
from core.server.routers.auth import verify_sensitive_token

router = APIRouter(tags=["foundry"])
_PREFIX = "h1_native_module_collection:"
_WORKFLOW = "h1_native_module_collection_v2:"
_LIFETIME = 3600
_MAX_FILE_BYTES = 32 * 1024 * 1024
_MAX_COLLECTIONS = 64
_CURRENT_DIGEST = object()


class ContinueModuleCollectionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    collection_ref: str = Field(pattern=r"^h1_native_module_collection:[0-9a-f]{64}$")


def collection_workflow(observation_ref: str, manifest_digest: str) -> str:
    return _WORKFLOW + stable_hash("h1_native_module_collection_profile", {
        "source_observation_ref": observation_ref,
        "native_resource_manifest_digest": manifest_digest,
        "max_catalog": MAX_MODULE_CATALOG, "max_requests": MAX_GRAPH_REQUESTS,
        "batch_requests": MAX_GRAPH_BATCH_REQUESTS,
        "batch_seconds": MAX_GRAPH_BATCH_SECONDS, "max_bytes": MAX_GRAPH_BYTES,
        "lifetime_seconds": _LIFETIME,
    }).rsplit(":", 1)[1]


def _folder() -> Path:
    folder = Path(os.environ.get("SENTINEL_DATA_DIR", str(Path.home() / ".sentinelforge"))) / "h1_module_collections"
    private_directory(folder, parents=True)
    return folder


def _path(reference: str) -> Path:
    ContinueModuleCollectionRequest(collection_ref=reference)
    return _folder() / (reference.rsplit(":", 1)[1] + ".json")


def _load(reference: str) -> dict[str, Any]:
    descriptor = private_file(_path(reference), flags=os.O_RDONLY)
    with os.fdopen(descriptor, "rb") as stream:
        raw = stream.read(_MAX_FILE_BYTES + 1)
    if len(raw) > _MAX_FILE_BYTES:
        raise ValueError("h1_module_collection_storage_invalid")
    job = json.loads(raw)
    if type(job) is not dict or job.get("collection_ref") != reference or job.get("schema_version") != 1:
        raise ValueError("h1_module_collection_storage_invalid")
    return job


def _save(job: dict[str, Any], *, create: bool = False) -> None:
    path = _path(job["collection_ref"])
    raw = json.dumps(job, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    if len(raw) > _MAX_FILE_BYTES:
        raise ValueError("h1_module_collection_storage_limit")
    destination = path if create else path.with_name("." + path.name + "." + uuid.uuid4().hex)
    try:
        descriptor = private_file(destination, flags=os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        if not create:
            destination.replace(path)
        descriptor = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    finally:
        if not create:
            destination.unlink(missing_ok=True)


@contextmanager
def _exclusive(reference: str):
    _path(reference)
    path = _folder() / ".collections.lock"
    descriptor = private_file(path, flags=os.O_RDWR | os.O_CREAT)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(descriptor)


def _source_authentication(observation):
    visited = set()
    while observation.source_kind == "native_module_graph":
        provenance = json.loads(observation.source_provenance_json or "null")
        if type(provenance) is not dict:
            raise ValueError("h1_module_collection_source_invalid")
        if provenance.get("collection_ref") is not None:
            parent = _load(provenance["collection_ref"])
            _validate_completed_graph(parent)
            if (parent["graph"]["graph_sha256"] != provenance.get("graph_sha256")
                    or parent["source_observation"]["source_url"] != observation.source_url
                    or parent["source_observation"]["review_digest"] != observation.review_digest
                    or parent["source_observation"]["researcher_identity"] != observation.researcher_identity
                    or not parent["created_at"] <= time.time() < parent["created_at"] + _LIFETIME):
                raise ValueError("h1_module_collection_source_invalid")
            return parent["authenticated_binding"]
        reference = provenance.get("source_observation_ref")
        if reference in visited or len(visited) >= entry._MAX_OBSERVATIONS:
            raise ValueError("h1_module_collection_source_invalid")
        visited.add(reference)
        observation = entry._OBSERVATIONS.get(reference)
        if observation is None or observation.observed_at + entry._OBSERVATION_TTL <= time.monotonic():
            raise ValueError("h1_module_collection_source_invalid")
    if observation.source_kind == "native_authenticated_dom":
        provenance = json.loads(observation.source_provenance_json or "null")
        if type(provenance) is not dict:
            raise ValueError("h1_module_collection_source_invalid")
        return provenance
    if observation.source_kind != "native_dom":
        raise ValueError("h1_module_collection_source_invalid")
    return None


def _authorize(job, snapshot, username):
    request = entry.SignupModuleObserveRequest.model_validate(job["request"])
    observation = job["source_observation"]
    if (stable_hash("h1_native_module_collection", request.model_dump()) != job["collection_ref"]
            or type(job["created_at"]) not in {int, float}
            or not job["created_at"] <= time.time() < job["created_at"] + _LIFETIME
            or snapshot.target_origin != observation["origin"]
            or snapshot.review_digest != observation["review_digest"]
            or username != observation["researcher_identity"]
            or snapshot.handle != request.h1_program_handle):
        raise ValueError("h1_module_collection_context_changed")
    workflow = collection_workflow(request.source_observation_ref, request.native_resource_manifest_digest)
    envelope = get_envelope(request.envelope_id)
    if (envelope is None or envelope.researcher_identity != username
            or envelope.target_handle != snapshot.handle
            or envelope.authorized_origins != [snapshot.target_origin]
            or envelope.allowed_workflows != [workflow]
            or envelope.max_accounts_per_service != 0
            or envelope.provisioned_persona_ids_by_origin or envelope.signup_persona_ids_by_origin
            or envelope.signup_recipe_ids_by_origin or envelope.signup_recipe_ids_by_origin_and_persona
            or envelope.h1_capture_urls_by_origin_and_persona
            or request.source_observation_ref not in envelope.authorization_basis.split()
            or envelope.attestation_signature != job["envelope_signature"]):
        raise ValueError("h1_module_collection_authority_changed")
    envelope.authorize_action(target_origin=snapshot.target_origin, workflow=workflow)
    manifest = authorize_native_resource_manifest(request.native_resource_manifest, snapshot, envelope)
    if (native_resource_manifest_digest(manifest) != request.native_resource_manifest_digest
            or manifest["source_url"] != observation["source_url"]
            or manifest["document_sha256"] != observation["document_sha256"]
            or any([item["url"], item["resource_type"], item["top_page_url"]]
                   not in observation["resource_candidates"] for item in manifest["resources"])
            or not any(item["resource_type"] == "script" for item in manifest["resources"])):
        raise ValueError("h1_module_collection_source_changed")
    return request, manifest, envelope, workflow


def _check_authenticated_context(job, context, previous_digest=_CURRENT_DIGEST):
    binding = job.get("authenticated_binding")
    if binding is None:
        return
    session, persona, username, snapshot, native, _ = context
    if (binding.get("login_session_ref") != session.session_ref
            or binding.get("identity_evidence_ref") != session.evidence_ref
            or binding.get("identity_capsule_sha256") != session.capsule_sha256
            or binding.get("native_session_id") != native.session_id
            or binding.get("native_resource_manifest_digest") != (
                native.native_resource_manifest_digest if previous_digest is _CURRENT_DIGEST else previous_digest)
            or native.current_url != job["source_observation"]["source_url"]
            or persona.persona_id != session.review.persona_id):
        raise ValueError("h1_module_collection_authenticated_binding_changed")
    _authorize(job, snapshot, username)


async def _context(job):
    client = HackerOneClient()
    username = client.credential_username()
    observation = job["source_observation"]
    snapshot = await asyncio.to_thread(fetch_h1_active_snapshot, client,
        handle=observation["handle"], target_url=native_page_scope_url(observation["source_url"]))
    result = _authorize(job, snapshot, username)
    if observation["source_kind"] == "native_module_graph":
        provenance = json.loads(observation["source_provenance_json"] or "null")
        if type(provenance) is dict and provenance.get("collection_ref") is not None:
            parent = _load(provenance["collection_ref"])
            _authorize(parent, snapshot, username)
            _validate_completed_graph(parent, snapshot, username)
    if job.get("authenticated_binding") is not None:
        from core.server.routers.h1_authenticated_resources import _context as authenticated_context
        context = await authenticated_context(job["authenticated_binding"]["login_session_ref"])
        _check_authenticated_context(job, context)
    return snapshot, username, result


def validate_completed_authenticated_collection(reference, graph_sha256, context, previous_digest):
    """Bind a fresh completed observation to its durable original account evidence."""
    job = _load(reference)
    _validate_completed_graph(job, context[3], context[2])
    if (job.get("state", {}).get("status") != "complete" or job.get("graph") is None
            or job["graph"]["graph_sha256"] != graph_sha256
            or job.get("authenticated_binding") is None):
        raise ValueError("h1_module_collection_not_completed")
    _check_authenticated_context(job, context, previous_digest)


def _validate_completed_graph(job, snapshot=None, username=None):
    graph = job.get("graph")
    state = job.get("state") or {}
    if (type(graph) is not dict or state.get("status") != "complete"
            or graph.get("module_sources") != state.get("module_sources")
            or graph.get("target_requests_sent") != state.get("target_requests_sent")
            or graph.get("total_bytes") != state.get("total_bytes")):
        raise ValueError("h1_module_collection_graph_changed")
    material = {key: value for key, value in graph.items()
                if key not in {"graph_sha256", "total_bytes", "target_requests_sent"}}
    encoded = json.dumps(material, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    if hashlib.sha256(encoded).hexdigest() != graph.get("graph_sha256"):
        raise ValueError("h1_module_collection_graph_changed")
    if snapshot is not None and username is not None:
        from core.bounty.h1_module_resources import validate_completed_module_graph

        validate_completed_module_graph(
            manifest=job["request"]["native_resource_manifest"], snapshot=snapshot,
            researcher_username=username, state=state, graph=graph,
        )


def _progress(job, batch_requests=0):
    state = job.get("state") or {}
    if state.get("status") == "in_flight" or job.get("failed"):
        raise ValueError("h1_module_collection_uncertain_or_failed")
    return {
        "collection_ref": job["collection_ref"], "collection_status": "incomplete",
        "target_requests_sent": state.get("target_requests_sent", 0),
        "batch_requests_sent": batch_requests,
        "pending_count": len(state["pending_urls"]) if state else sum(
            item["resource_type"] == "script"
            for item in job["request"]["native_resource_manifest"]["resources"]
        ),
        "account_creation_authority": False, "navigation_count": 0,
    }


def _completed_result(job, snapshot, username, batch_requests=0):
    _validate_completed_graph(job, snapshot, username)
    graph = job["graph"]
    observation = job["source_observation"]
    candidates = dict.fromkeys(tuple(item) for item in observation["resource_candidates"])
    for item in graph["resource_candidates"]:
        if canonical_origin(item["url"]).as_url() != snapshot.target_origin:
            candidates[(item["url"], item["resource_type"], item["top_page_url"])] = None
    if len(candidates) > MAX_MODULE_CATALOG:
        raise ValueError("h1_module_collection_catalog_limit")
    fetched = {item["url"] for item in graph["module_sources"]}
    static = {url for item in graph["module_sources"] for url in item["static_dependencies"]}
    deferred = {url for item in graph["module_sources"] for url in item["deferred_dependencies"]}
    deferred |= {item[0] for item in observation["deferred_resource_candidates"]}
    deferred -= fetched | static
    original_startup = set(map(tuple, observation["resource_candidates"])) - set(map(tuple, observation["deferred_resource_candidates"]))
    observed = {
        "source_url": observation["source_url"], "document_sha256": observation["document_sha256"],
        "resource_candidates": [
            {"url": url, "resource_type": kind, "top_page_url": page,
             "deferred": url in deferred and (url, kind, page) not in original_startup}
            for url, kind, page in candidates
        ],
        "eligible_signup_urls": [], "candidate_urls": [], "module_import_map_present": False,
    }
    provenance = {
        "source_observation_ref": job["request"]["source_observation_ref"],
        "collection_ref": job["collection_ref"],
        "native_resource_manifest_digest": job["request"]["native_resource_manifest_digest"],
        "graph_sha256": graph["graph_sha256"], "module_sources": graph["module_sources"],
        "unresolved_dynamic_imports": graph["unresolved_dynamic_imports"],
    }
    reference = entry._retain_observation(snapshot, username, observation["review_ref"], observed,
        source_kind="native_module_graph", source_provenance=provenance)
    return {
        "collection_ref": job["collection_ref"], "collection_status": "complete",
        "batch_requests_sent": batch_requests, "pending_count": 0,
        "review_ref": observation["review_ref"], "review_mode": entry._RESOURCE_DISCOVERY,
        **observed, "observation_status": "native_module_resources_observed",
        "observation_ref": reference, "observation_expires_in_seconds": entry._OBSERVATION_TTL,
        "account_creation_authority": False, "target_requests_sent": graph["target_requests_sent"],
        "navigation_count": 0, "request_count_kind": "module_source_gets_only",
        "module_provenance": provenance, "module_bytes": graph["total_bytes"],
    }


async def _run(job, *, advance):
    snapshot, username, (request, manifest, envelope, workflow) = await _context(job)
    previous_graph = job.get("graph")
    if previous_graph is not None:
        _validate_completed_graph(job, snapshot, username)
    _progress(job)
    completed_checkpoint = (job.get("state") or {}).get("status") == "complete"
    if not advance and not completed_checkpoint:
        return _progress(job)
    pacer = entry._PACERS.setdefault(snapshot.handle, H1RequestPacer(minimum_interval_seconds=1.0))

    def authorize_request():
        _authorize(job, snapshot, username)

    def checkpoint(state):
        job["state"] = json.loads(json.dumps(state, allow_nan=False))
        _save(job)

    try:
        async with create_async_client(timeout=httpx.Timeout(20.0), follow_redirects=False, trust_env=False) as transport:
            result = await observe_native_module_graph_batch(
                manifest=manifest, snapshot=snapshot, researcher_username=username,
                pacer=pacer, client=transport, authorize_request=authorize_request,
                state=job.get("state"), checkpoint=checkpoint,
            )
        snapshot, username, _ = await _context(job)
        if previous_graph is not None and result["graph"] != previous_graph:
            raise ValueError("h1_module_collection_graph_changed")
        job["state"] = result["state"]
        if result["complete"]:
            job["graph"] = result["graph"]
        _save(job)
    except H1ModuleResourceError:
        job["failed"] = True
        _save(job)
        raise
    if result["complete"]:
        return _completed_result(job, snapshot, username, result["batch_requests_sent"])
    return _progress(job, result["batch_requests_sent"])


@router.post("/h1-signup-entry/resources/module-collections/start")
async def start_module_collection(req: entry.SignupModuleObserveRequest, _: bool = Depends(verify_sensitive_token)):
    async with login._LOCK, entry._LOCK:
        try:
            reference = stable_hash("h1_native_module_collection", req.model_dump())
            with _exclusive(reference):
                if _path(reference).exists():
                    return await _run(_load(reference), advance=False)
                if len(list(_folder().glob("*.json"))) >= _MAX_COLLECTIONS:
                    raise ValueError("h1_module_collection_capacity")
                observation = entry._OBSERVATIONS.get(req.source_observation_ref)
                if (observation is None or observation.observed_at + entry._OBSERVATION_TTL <= time.monotonic()
                        or observation.handle != req.h1_program_handle or observation.source_url is None
                        or observation.module_import_map_present is not False):
                    raise ValueError("h1_module_collection_source_unavailable")
                envelope = get_envelope(req.envelope_id)
                if envelope is None:
                    raise ValueError("h1_module_collection_authority_unavailable")
                job = {
                    "schema_version": 1, "collection_ref": reference, "created_at": time.time(),
                    "request": req.model_dump(), "source_observation": json.loads(json.dumps(asdict(observation))),
                    "authenticated_binding": _source_authentication(observation),
                    "envelope_signature": envelope.attestation_signature,
                    "state": None, "graph": None, "failed": False,
                }
                await _context(job)
                _save(job, create=True)
                return await _run(job, advance=True)
        except Exception as exc:
            raise HTTPException(status_code=409, detail="h1_module_collection_start_unavailable") from exc


@router.post("/h1-signup-entry/resources/module-collections/continue")
async def continue_module_collection(req: ContinueModuleCollectionRequest, _: bool = Depends(verify_sensitive_token)):
    async with login._LOCK, entry._LOCK:
        try:
            with _exclusive(req.collection_ref):
                return await _run(_load(req.collection_ref), advance=True)
        except Exception as exc:
            raise HTTPException(status_code=409, detail="h1_module_collection_continue_unavailable") from exc
