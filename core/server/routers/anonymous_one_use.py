"""Bounded anonymous one-use experiment against the owned VAL S26 fixture.

The route creates only synthetic content on the exact loopback-backed VAL
origin. It retains bearer and cleanup tokens in this request's private stack,
spends one durable receipt before creation, and never promotes an observation
to a finding. External H1 targets require a separately reviewed adapter.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from core.behavior.anonymous_one_use import (
    AnonymousOneUseProfile,
    AnonymousPhaseExchange,
    AnonymousProducedArtifact,
    DecodedEffect,
    evaluate_anonymous_one_use,
)
from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    BehavioralReceiptStore,
    ReceiptStoreError,
    redacted_receipt_context,
    request_fingerprint,
)
from core.bounty.h1_request_pacing import H1RequestPacer
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.net.egress import admit_egress
from core.net.http_factory import create_async_client
from core.safety.action_classifier import OWNED_CREATE, PRIVILEGE_MUTATION
from core.safety.proof_budget import ProofBudget, endpoint_key
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.derived_artifact import _controlled_origin, _exact_url


router = APIRouter(tags=["foundry"])
VAL_ORIGIN = "https://app.sentinel-lab.test:8443"
WORKFLOW = "anonymous_one_use_experiment"
_CREATE_URL = VAL_ORIGIN + "/api/public-one-use"
_ARTIFACT_ID = re.compile(r"aou-[0-9a-f]{24}\Z")
_TOKEN = re.compile(r"[A-Za-z0-9_-]{24,256}\Z")
_CANARY = re.compile(r"sentinel-owned-anonymous-[0-9a-f]{32}\Z")
_MAX_RESPONSE_BYTES = 65_536
_MAX_REQUESTS = 11
_PROFILE_REF = stable_hash("anonymous_one_use_profile", {
    "schema_version": 1,
    "scenario": "OCB-S26",
    "target_origin": VAL_ORIGIN,
    "create": "POST /api/public-one-use",
    "read": "POST /api/public-one-use/{artifact_id}/reveal",
    "retire": "POST /api/public-one-use/{artifact_id}/retire",
    "max_views": 1,
})


class AnonymousOneUseDenied(ValueError):
    """The exact local authority or target evidence cannot support this run."""


class RunValAnonymousOneUseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    envelope_id: str = Field(pattern=r"^[0-9a-f]{32}$")
    reviewed_profile_ref: str = Field(
        pattern=r"^anonymous_one_use_profile:[0-9a-f]{64}$"
    )
    target_origin: str = VAL_ORIGIN


@dataclass(frozen=True, repr=False)
class _Issued:
    artifact: AnonymousProducedArtifact
    cleanup_token: str


def _strict_json(body: bytes) -> dict[str, Any]:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JSON key")
            value[key] = item
        return value

    try:
        value = json.loads(body, object_pairs_hook=unique)
    except (UnicodeError, ValueError) as exc:
        raise AnonymousOneUseDenied("val_s26_response_ambiguous") from exc
    if type(value) is not dict:
        raise AnonymousOneUseDenied("val_s26_response_ambiguous")
    return value


def _read_url(artifact_id: str) -> str:
    if _ARTIFACT_ID.fullmatch(artifact_id) is None:
        raise AnonymousOneUseDenied("val_s26_artifact_id_invalid")
    return f"{_CREATE_URL}/{artifact_id}/reveal"


def _retire_url(artifact_id: str) -> str:
    if _ARTIFACT_ID.fullmatch(artifact_id) is None:
        raise AnonymousOneUseDenied("val_s26_artifact_id_invalid")
    return f"{_CREATE_URL}/{artifact_id}/retire"


def _exact_val_url(url: str) -> bool:
    if url == _CREATE_URL:
        return True
    match = re.fullmatch(
        re.escape(_CREATE_URL) + r"/(aou-[0-9a-f]{24})/(?:reveal|retire)", url,
    )
    return bool(match and _exact_url(url, VAL_ORIGIN))


def _new_client() -> httpx.AsyncClient:
    """Use the central TLS client; an explicit VAL CA extends trust, never disables it."""

    ca_path = os.environ.get("SENTINEL_VAL_CA_CERT")
    verify: bool | ssl.SSLContext = True
    if ca_path:
        path = Path(ca_path)
        if not path.is_absolute() or not path.is_file():
            raise AnonymousOneUseDenied("val_s26_ca_unavailable")
        try:
            verify = ssl.create_default_context(cafile=str(path))
        except (OSError, ssl.SSLError) as exc:
            raise AnonymousOneUseDenied("val_s26_ca_unavailable") from exc
    return create_async_client(
        verify=verify, timeout=httpx.Timeout(20.0), trust_env=False,
    )


def _creation(exchange: AnonymousPhaseExchange, canary: str) -> _Issued:
    if exchange.response_status != 201 or exchange.transport_state != "target_response":
        raise AnonymousOneUseDenied("val_s26_creation_unconfirmed")
    body = _strict_json(exchange.response_body)
    artifact_id = body.get("artifactId")
    read_token = body.get("readToken")
    cleanup_token = body.get("cleanupToken")
    if (
        set(body) != {"artifactId", "readToken", "cleanupToken", "maxUses"}
        or type(artifact_id) is not str or _ARTIFACT_ID.fullmatch(artifact_id) is None
        or type(read_token) is not str or _TOKEN.fullmatch(read_token) is None
        or type(cleanup_token) is not str or _TOKEN.fullmatch(cleanup_token) is None
        or read_token == cleanup_token
        or type(body["maxUses"]) is not int or body["maxUses"] != 1
        or _CANARY.fullmatch(canary) is None
    ):
        raise AnonymousOneUseDenied("val_s26_creation_unconfirmed")
    return _Issued(
        AnonymousProducedArtifact(
            creation=exchange, artifact_id=artifact_id, bearer_token=read_token,
            owned_canary=canary.encode("utf-8"), declared_max_views=1,
        ), cleanup_token,
    )


def _verify_producer(artifact: AnonymousProducedArtifact) -> bool:
    try:
        body = _strict_json(artifact.creation.response_body)
        created = _strict_json(artifact.creation.request_body)
    except AnonymousOneUseDenied:
        return False
    return bool(
        set(body) == {"artifactId", "readToken", "cleanupToken", "maxUses"}
        and created == {"body": artifact.owned_canary.decode("utf-8")}
        and body["artifactId"] == artifact.artifact_id
        and body["readToken"] == artifact.bearer_token
        and type(body["maxUses"]) is int and body["maxUses"] == 1
        and type(body["cleanupToken"]) is str
        and _TOKEN.fullmatch(body["cleanupToken"]) is not None
        and body["cleanupToken"] != artifact.bearer_token
    )


def _verify_request(exchange: AnonymousPhaseExchange) -> bool:
    try:
        body = _strict_json(exchange.request_body)
        if exchange.phase in {"create_a", "create_b"}:
            return bool(
                exchange.method == "POST" and exchange.url == _CREATE_URL
                and not exchange.request_artifact_id and not exchange.request_token
                and set(body) == {"body"} and type(body["body"]) is str
                and _CANARY.fullmatch(body["body"]) is not None
            )
        expected_url = (
            _retire_url(exchange.request_artifact_id)
            if exchange.phase in {"terminal_a", "terminal_b"}
            else _read_url(exchange.request_artifact_id)
        )
        return bool(
            exchange.method == "POST" and exchange.url == expected_url
            and set(body) == {"token"}
            and type(body["token"]) is str
            and body["token"] == exchange.request_token
            and _TOKEN.fullmatch(exchange.request_token) is not None
        )
    except AnonymousOneUseDenied:
        return False


def _decode_effect(exchange: AnonymousPhaseExchange) -> DecodedEffect:
    try:
        body = _strict_json(exchange.response_body)
    except AnonymousOneUseDenied:
        return DecodedEffect.unknown()
    if exchange.response_status == 200 and set(body) == {"artifactId", "body"}:
        if (
            type(body["artifactId"]) is str
            and body["artifactId"] == exchange.request_artifact_id
            and type(body["body"]) is str
            and _CANARY.fullmatch(body["body"]) is not None
        ):
            return DecodedEffect.from_content(body["body"].encode("utf-8"))
    if (
        exchange.response_status in {403, 404}
        and set(body) == {"error"}
        and (
            (exchange.response_status == 403 and body["error"] in {"forbidden", "already_used"})
            or (exchange.response_status == 404 and body["error"] == "not_found")
        )
    ):
        return DecodedEffect.no_effect()
    return DecodedEffect.unknown()


def _phase_ref(run_ref: str, exchange: AnonymousPhaseExchange) -> str:
    return stable_hash("anonymous_one_use_phase", {
        "run_ref": run_ref,
        "phase": exchange.phase,
        "method": exchange.method,
        "url": exchange.url,
        "request_artifact_id": exchange.request_artifact_id,
        "request_token_sha256": hashlib.sha256(exchange.request_token.encode()).hexdigest(),
        "request_body_sha256": hashlib.sha256(exchange.request_body).hexdigest(),
        "status": exchange.response_status,
        "response_sha256": hashlib.sha256(exchange.response_body).hexdigest(),
        "transport_state": exchange.transport_state,
    })


async def _run_val_s26(envelope: Any, run_ref: str) -> dict[str, Any]:
    profile = AnonymousOneUseProfile(
        target_origin=VAL_ORIGIN, run_ref=run_ref,
        reviewed_profile_ref=_PROFILE_REF, create_method="POST",
        create_url=_CREATE_URL, read_method="POST",
        terminal_mode="explicit_delete", terminal_method="POST",
    )
    budget = ProofBudget(
        max_total_requests=_MAX_REQUESTS, max_requests_per_endpoint=7,
        max_cross_object_reads=0, max_privilege_mutations=9, max_creates=2,
        allow_delete=True, allow_real_user_data_access=False,
    )
    pacer = H1RequestPacer(minimum_interval_seconds=1.0)
    phases: list[AnonymousPhaseExchange] = []
    created: list[_Issued] = []
    count = 0

    def in_scope(url: str) -> bool:
        return bool(
            _exact_val_url(url) and _controlled_origin(VAL_ORIGIN)
            and envelope.is_approved()
            and envelope.authorized_origins == [VAL_ORIGIN]
            and envelope.permits_workflow(WORKFLOW)
            and envelope.permits_workflow(f"{WORKFLOW}:{_PROFILE_REF}")
            and envelope.authorizes_origin(url)
        )

    async def send(
        phase: str, url: str, body: dict[str, str], *, artifact_id: str = "",
        token: str = "", action_class: str = PRIVILEGE_MUTATION,
    ) -> AnonymousPhaseExchange:
        nonlocal count
        if not in_scope(url) or not _exact_url(url, VAL_ORIGIN):
            raise AnonymousOneUseDenied("val_s26_scope_changed")
        key = endpoint_key(url)
        reservation_id, _ = budget.try_reserve([(action_class, key)])
        if reservation_id is None:
            raise AnonymousOneUseDenied("val_s26_budget_exhausted")
        wire_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
        dispatched = False
        try:
            await pacer.before_request()
            if not in_scope(url):
                raise AnonymousOneUseDenied("val_s26_scope_changed")
            admit_egress(url, in_scope)
            async with _new_client() as client:
                request = client.build_request(
                    "POST", url, content=wire_body,
                    headers={
                        "Origin": VAL_ORIGIN,
                        "User-Agent": "sentinel-val-s26-anonymous/1",
                        "Accept": "application/json",
                        "Content-Type": "application/json",
                    },
                )
                dispatched = True
                response = await client.send(request, stream=True, follow_redirects=False)
                try:
                    if response.status_code in {301, 302, 303, 307, 308}:
                        raise AnonymousOneUseDenied("val_s26_redirect_refused")
                    pieces: list[bytes] = []
                    size = 0
                    async for piece in response.aiter_bytes(chunk_size=8192):
                        size += len(piece)
                        if size > _MAX_RESPONSE_BYTES:
                            raise AnonymousOneUseDenied("val_s26_response_too_large")
                        pieces.append(piece)
                    response_body = b"".join(pieces)
                    response_status = response.status_code
                finally:
                    await response.aclose()
        except AnonymousOneUseDenied:
            if dispatched:
                budget.record(action_class, key, None, reservation_id=reservation_id)
                count += 1
            else:
                budget.release_reservation(reservation_id)
            raise
        except Exception as exc:
            budget.record(action_class, key, None, reservation_id=reservation_id)
            count += 1
            raise AnonymousOneUseDenied("val_s26_target_transport_uncertain") from exc
        budget.record(action_class, key, response_status, reservation_id=reservation_id)
        count += 1
        return AnonymousPhaseExchange(
            phase=phase, method="POST", url=url,
            request_artifact_id=artifact_id, request_token=token,
            request_body=wire_body,
            response_status=response_status, response_body=response_body,
            transport_state="target_response", observed_at_epoch=time.time(),
        )

    try:
        for name in ("a", "b"):
            canary = f"sentinel-owned-anonymous-{secrets.token_hex(16)}"
            creation = await send(
                f"create_{name}", _CREATE_URL, {"body": canary},
                action_class=OWNED_CREATE,
            )
            issued = _creation(creation, canary)
            if created and (
                issued.artifact.artifact_id == created[0].artifact.artifact_id
                or issued.artifact.bearer_token == created[0].artifact.bearer_token
            ):
                raise AnonymousOneUseDenied("val_s26_fresh_artifact_not_distinct")
            created.append(issued)
        a, b = (item.artifact for item in created)
        wrong = secrets.token_urlsafe(32)
        while wrong in {a.bearer_token, b.bearer_token}:
            wrong = secrets.token_urlsafe(32)
        b_url, a_url = _read_url(b.artifact_id), _read_url(a.artifact_id)
        for name, url, artifact_id, token in (
            ("wrong_token_b", b_url, b.artifact_id, wrong),
            ("wrong_artifact_b", b_url, b.artifact_id, a.bearer_token),
            ("control_b", b_url, b.artifact_id, b.bearer_token),
            ("first_use_a", a_url, a.artifact_id, a.bearer_token),
            ("replay_a", a_url, a.artifact_id, a.bearer_token),
        ):
            phases.append(await send(name, url, {"token": token}, artifact_id=artifact_id, token=token))
        for name, item in (("terminal_a", created[0]), ("terminal_b", created[1])):
            exchange = await send(
                name, _retire_url(item.artifact.artifact_id),
                {"token": item.cleanup_token}, artifact_id=item.artifact.artifact_id,
                token=item.cleanup_token,
            )
            phases.append(exchange)
            if exchange.response_status != 200 or _strict_json(exchange.response_body) != {"retired": True}:
                raise AnonymousOneUseDenied("val_s26_retire_unconfirmed")
        for name, item in (("post_terminal_a", a), ("post_terminal_b", b)):
            phases.append(await send(
                name, _read_url(item.artifact_id), {"token": item.bearer_token},
                artifact_id=item.artifact_id, token=item.bearer_token,
            ))
        evaluation = evaluate_anonymous_one_use(
            profile, a, b, phases, decode_effect=_decode_effect,
            verify_producer=_verify_producer, verify_request=_verify_request,
        )
        all_exchanges = [a.creation, b.creation, *phases]
        if count != _MAX_REQUESTS or len(all_exchanges) != _MAX_REQUESTS:
            raise AnonymousOneUseDenied("val_s26_phase_count_invalid")
        return {
            "kind": "anonymous_one_use_experiment",
            "schema_version": 1,
            "status": "observed",
            "target_ref": stable_hash("anonymous_one_use_target", VAL_ORIGIN),
            "run_ref": run_ref,
            "reviewed_profile_ref": _PROFILE_REF,
            "evaluation": evaluation.to_dict(),
            "request_count": count,
            "phase_refs": [_phase_ref(run_ref, item) for item in all_exchanges],
            "finding_authority": False,
            "promotion_authority": False,
        }
    except Exception:
        # The receipt remains spent. Best-effort retire uses only still-owned IDs,
        # the same exact local scope, and whatever request budget remains.
        for item in created:
            try:
                await send(
                    "failure_retire", _retire_url(item.artifact.artifact_id),
                    {"token": item.cleanup_token}, artifact_id=item.artifact.artifact_id,
                    token=item.cleanup_token,
                )
            except Exception:
                pass
        raise


@router.get("/anonymous-one-use/val-s26-profile")
async def val_s26_profile(_: bool = Depends(verify_sensitive_token)) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "scenario": "OCB-S26",
        "target_origin": VAL_ORIGIN,
        "reviewed_profile_ref": _PROFILE_REF,
        "workflow": WORKFLOW,
        "maximum_application_requests": _MAX_REQUESTS,
        "cleanup_recovery": "operator_reset_required_after_process_loss",
        "cleanup_verification": "separate_owned_lab_witness_required",
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.post("/anonymous-one-use/val-s26-run")
async def run_val_s26(
    req: RunValAnonymousOneUseRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    if req.target_origin != VAL_ORIGIN or req.reviewed_profile_ref != _PROFILE_REF:
        raise HTTPException(status_code=409, detail="val_s26_profile_changed")
    if not _controlled_origin(VAL_ORIGIN):
        raise HTTPException(status_code=409, detail="val_s26_origin_uncontrolled")
    envelope = get_envelope(req.envelope_id)
    if envelope is None:
        raise HTTPException(status_code=404, detail="val_s26_envelope_unavailable")
    try:
        envelope.authorize_action(target_origin=VAL_ORIGIN, workflow=WORKFLOW)
        envelope.authorize_action(
            target_origin=VAL_ORIGIN, workflow=f"{WORKFLOW}:{_PROFILE_REF}",
        )
        if (
            envelope.authorized_origins != [VAL_ORIGIN]
            or envelope.h1_capture_urls_by_origin_and_persona
        ):
            raise AnonymousOneUseDenied("val_s26_origin_binding_invalid")
    except (AuthorizationDenied, AnonymousOneUseDenied) as exc:
        raise HTTPException(status_code=409, detail="val_s26_authority_denied") from exc
    fingerprint = request_fingerprint({
        "schema_version": 1,
        "scenario": "OCB-S26",
        "envelope_id": envelope.envelope_id,
        "envelope_signature": envelope.attestation_signature,
        "target_origin": VAL_ORIGIN,
        "reviewed_profile_ref": _PROFILE_REF,
    })
    store = BehavioralReceiptStore()
    try:
        reservation = store.reserve(
            fingerprint,
            context=redacted_receipt_context(
                target_origin=VAL_ORIGIN, envelope_id=envelope.envelope_id,
                source_persona_id="anonymous", peer_persona_id="anonymous",
            ),
        )
        if not reservation.created or reservation.reservation_token is None:
            raise AnonymousOneUseDenied("val_s26_one_use_receipt_spent")
        run_ref = stable_hash("anonymous_one_use_run", {
            "fingerprint": fingerprint,
            "receipt_id": reservation.receipt.receipt_id,
        })
        try:
            outcome = await _run_val_s26(envelope, run_ref)
        except Exception:
            try:
                store.abort(
                    fingerprint, reservation_token=reservation.reservation_token,
                    reason="anonymous_one_use_run_incomplete",
                )
            except ReceiptStoreError:
                pass
            raise
        completed = store.complete(
            fingerprint, reservation_token=reservation.reservation_token,
            outcome=outcome,
        )
        if completed.outcome is None:
            raise ReceiptStoreError("anonymous one-use receipt outcome unavailable")
        return {"receipt_id": completed.receipt_id, **completed.outcome}
    except (AnonymousOneUseDenied, ReceiptStoreError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
