"""Operator execution of one exact, privately retained derived-artifact lead.

The request supplies an explicit reviewed revocation/cleanup profile. It cannot
substitute capture records, select accounts outside the signed envelope, or send
outside the profile's exact URLs. The execution receipt remains non-promoting;
an explicit local handoff may separately admit its independently checked effect.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import socket
import threading
import time
import uuid
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Callable, Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator

from core.base.scope import canonical_origin
from core.behavior.derived_artifact_experiment import (
    DERIVED_ARTIFACT_WORKFLOW,
    DerivedArtifactExperimentDenied,
    DerivedArtifactExperimentPlan,
    DerivedArtifactExperimentRunner,
    PersonaExecutorRoute,
    ProfileRequest,
    compile_derived_artifact_experiment,
    derived_artifact_receipt_fingerprint,
)
from core.behavior.derived_artifact_evaluation import ResponseAssertion
from core.behavior.derived_artifact_independent_evidence import (
    DerivedArtifactPhaseRecorder,
    DerivedArtifactResponseAssertions,
    DerivedIndependentEvidenceDenied,
)
from core.behavior.derived_artifact_promotion import (
    DerivedArtifactPromotionDenied,
    DerivedArtifactPromotionService,
)
from core.behavior.derived_artifact_reproduction import (
    DerivedArtifactReproductionTemplate,
)
from core.behavior.lineage import LocatorKind, ValueLocator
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
from core.behavior.native_scan_lead_store import (
    H1NativeScanLead,
    H1NativeScanLeadDenied,
    load_h1_scan_lead,
)
from core.behavior.h1_scan_profile_binding import (
    H1ScanProfileBinding,
    H1ScanProfileBindingDenied,
    load_h1_scan_profile,
)
from core.behavior.h1_scan_effect_outcome_store import (
    H1ScanEffectOutcome,
    H1ScanEffectOutcomeDenied,
    bind_h1_scan_effect_outcome,
    load_h1_scan_effect_outcome,
)
from core.behavior.h1_scan_effect_pending import (
    H1ScanEffectPendingDenied,
    reconcile_pending as reconcile_h1_scan_effect_pending,
    reserve_h1_scan_effect_pending,
)
from core.behavior.normalize import stable_hash
from core.behavior.receipts import (
    COMPLETED, BehavioralReceiptStore, ReceiptStoreError,
)
from core.bounty.h1_active_admission import (
    H1ActiveAdmissionError, H1ActiveSnapshot,
    fetch_h1_active_snapshot,
)
from core.bounty.h1_attribution import required_per_request_header
from core.bounty.h1_client import HackerOneClient
from core.bounty.h1_derived_assessment_session import (
    H1DerivedAssessmentSessionDenied,
    create_h1_derived_assessment_session,
)
from core.bounty.h1_request_pacing import H1RequestPacer
from core.bounty.h1_scan_link_intent import (
    H1ScanLinkIntentBlocked,
    H1ScanLinkIntentDenied,
    bind_intent as bind_h1_scan_link_intent,
    load_intent as load_h1_scan_link_intent,
    reconcile_intent as reconcile_h1_scan_link_intent,
)
from core.cortex.execution_policy import CandidateAction, ExecutionPolicy, PolicyExecutor
from core.data.h1_owned_cleanup_obligations import (
    H1OwnedCleanupObligationDenied,
    H1_OWNED_CLEANUP_OBLIGATIONS,
)
from core.epistemic.ledger import EvidenceLedger
from core.foundry.h1_airtable_research_identity import (
    AIRTABLE_RESEARCH_EMAIL_POINTER, AIRTABLE_RESEARCH_IDENTITY_FORMAT,
    airtable_research_identity_context, read_airtable_research_identity,
)
from core.foundry.authorization import AuthorizationDenied, get_envelope
from core.foundry.vault import PersonaVault
from core.server.h1_account_sources import (
    H1AccountSourceDenied, checked_h1_account_sessions,
)
from core.safety.proof_budget import ProofBudget, endpoint_key
from core.safety.provenance import ProvenanceSink
from core.server.routers.auth import verify_sensitive_token
from core.server.routers.driver import (
    PersonaWindowUnavailable,
    persona_session_binding,
)
from core.wraith.bola_replay import ReplayRequest, SNDReplayTransport


router = APIRouter(tags=["foundry"])
_LOGGER = logging.getLogger(__name__)

_REF = re.compile(r"[a-z][a-z0-9_]*:[0-9a-f]{64}\Z")
_PROFILE_HEADERS = frozenset({"accept", "content-type"})
_RECEIPT_ID = re.compile(r"behavioral-[0-9a-f]{64}\Z")
_H1_RECOVERY_TTL_SECONDS = 30 * 60
_MAX_H1_RECOVERY_CONTEXTS = 64


@dataclass(repr=False)
class _H1PromotionRecovery:
    """Private live witness for a spent receipt; never returned to the caller."""

    receipt_id: str
    receipt_root: str
    receipt_hash: str
    plan: DerivedArtifactExperimentPlan = field(repr=False)
    recorder: DerivedArtifactPhaseRecorder = field(repr=False)
    snapshot: H1ActiveSnapshot = field(repr=False)
    capture_envelope_id: str
    capture_envelope_signature: str
    reviewed_envelope_id: str
    reviewed_envelope_signature: str
    reviewed_profile_ref: str
    reproduction_template: DerivedArtifactReproductionTemplate | None = field(repr=False)
    assessment_session_id: str
    scan_lead: H1NativeScanLead | None
    scan_outcome: H1ScanEffectOutcome | None
    expires_at: float
    lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)
    promotion: dict[str, str] | None = None


_H1_RECOVERY_LOCK = threading.Lock()
_H1_RECOVERY: dict[tuple[str, str], _H1PromotionRecovery | None] = {}


class _H1PromotionDeferred(Exception):
    """The receipt and independent witness passed; local promotion did not."""

    def __init__(self, cause: Exception):
        super().__init__("h1_promotion_deferred")
        self.cause = cause


def _recovery_key(
    receipt_store: BehavioralReceiptStore, receipt_id: str,
) -> tuple[str, str]:
    return str(receipt_store._root()), receipt_id


def _purge_h1_recovery() -> None:
    now = time.monotonic()
    for key, context in list(_H1_RECOVERY.items()):
        if context is not None and context.expires_at <= now:
            del _H1_RECOVERY[key]


def _reserve_h1_recovery(key: tuple[str, str]) -> None:
    """Reserve private witness capacity before any one-shot target request."""

    with _H1_RECOVERY_LOCK:
        _purge_h1_recovery()
        if key in _H1_RECOVERY:
            raise DerivedArtifactExperimentDenied("h1_promotion_recovery_already_reserved")
        if len(_H1_RECOVERY) >= _MAX_H1_RECOVERY_CONTEXTS:
            raise DerivedArtifactExperimentDenied("h1_promotion_recovery_capacity_exceeded")
        _H1_RECOVERY[key] = None


def _retain_h1_recovery(
    key: tuple[str, str], context: _H1PromotionRecovery,
) -> None:
    with _H1_RECOVERY_LOCK:
        if key not in _H1_RECOVERY or _H1_RECOVERY[key] is not None:
            raise DerivedArtifactExperimentDenied("h1_promotion_recovery_binding_changed")
        _H1_RECOVERY[key] = context


def _release_h1_recovery_reservation(key: tuple[str, str] | None) -> None:
    if key is None:
        return
    with _H1_RECOVERY_LOCK:
        if key in _H1_RECOVERY and _H1_RECOVERY[key] is None:
            del _H1_RECOVERY[key]


def _load_h1_recovery(key: tuple[str, str]) -> _H1PromotionRecovery:
    with _H1_RECOVERY_LOCK:
        _purge_h1_recovery()
        context = _H1_RECOVERY.get(key)
    if context is None:
        raise DerivedArtifactExperimentDenied("h1_promotion_private_witness_unavailable")
    return context


def _promotion_blocked(exc: Exception) -> dict[str, str]:
    reason = (
        str(exc)
        if isinstance(exc, (
            H1DerivedAssessmentSessionDenied, DerivedArtifactPromotionDenied,
            H1ActiveAdmissionError, AuthorizationDenied, ReceiptStoreError,
            DerivedArtifactExperimentDenied, DerivedIndependentEvidenceDenied,
            H1ScanLinkIntentDenied,
            H1ScanEffectOutcomeDenied,
        )) else "canonical_promotion_unavailable"
    )
    safe_reason = (
        reason if re.fullmatch(r"[a-z][a-z0-9_]{0,127}", reason)
        else "non_code_reason"
    )
    _LOGGER.warning(
        "H1 receipt promotion deferred: failure_class=%s reason=%s",
        type(exc).__name__, safe_reason,
    )
    return {
        "state": "blocked",
        "reason": reason,
        "reconciliation_route": "/v1/foundry/behavioral-derived-artifact-promotion-reconcile",
    }


class LocatorInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: LocatorKind
    pointer: str = Field(min_length=1, max_length=1024)

    def value(self) -> ValueLocator:
        return ValueLocator(self.kind, self.pointer)


class PhaseRequestInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: Literal["GET", "POST", "PATCH", "DELETE"]
    url: str = Field(min_length=1, max_length=4096)
    body: Any = None
    headers: dict[str, str] = Field(default_factory=dict)


class DenialAssertionInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal[401, 403, 404]
    pointer: str = Field(min_length=1, max_length=256, pattern=r"^/")
    expected_value: str | int | bool


class IndependentAssertionsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    direct_denial: DenialAssertionInput
    stale_denial: DenialAssertionInput | None = None
    post_cleanup_denial: DenialAssertionInput


class ReproductionRouteInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    method: Literal["GET", "POST", "PATCH", "DELETE"]
    route_template: str = Field(min_length=1, max_length=512)


class ReproductionTemplateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    baseline: ReproductionRouteInput
    direct_control: ReproductionRouteInput
    revoke: ReproductionRouteInput
    stale_read: ReproductionRouteInput
    cleanup: ReproductionRouteInput

    def typed(self) -> DerivedArtifactReproductionTemplate:
        return DerivedArtifactReproductionTemplate.from_mapping(
            self.model_dump(mode="json")
        )


class DerivedArtifactProfileInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1, 2] = 1
    exemplar_kind: Literal["secure_exemplar", "vulnerable_exemplar"] = "secure_exemplar"
    creation_source_ref: str
    creation_marker_locator: LocatorInput
    creation_resource_locator: LocatorInput
    producer_resource_locator: LocatorInput
    producer_member_locator: LocatorInput
    producer_recipient_locator: LocatorInput
    baseline_resource_locator: LocatorInput
    revoke_resource_locator: LocatorInput
    revoke_member_locator: LocatorInput
    direct_resource_locator: LocatorInput
    cleanup_resource_locator: LocatorInput
    member_handle: str = Field(min_length=1, max_length=128)
    marker: str = Field(min_length=37, max_length=77, repr=False)
    effect_pointer: str = Field(min_length=1, max_length=256)
    revoke_pointer: str = Field(min_length=1, max_length=256)
    cleanup_pointer: str = Field(min_length=1, max_length=256)
    identity_response_format: Literal["val_settings_html", "json_email", "airtable_hydration_cookie"] = (
        "val_settings_html"
    )
    identity_email_pointer: str | None = Field(default=None, max_length=256)
    member_headers: dict[str, str] = Field(default_factory=dict)
    revoke: PhaseRequestInput
    direct_control: PhaseRequestInput
    cleanup: PhaseRequestInput
    independent_assertions: IndependentAssertionsInput | None = None
    reproduction_template: ReproductionTemplateInput | None = None
    h1_min_request_interval_seconds: float | None = Field(
        default=None, strict=True, ge=0.25, le=10.0,
    )

    @model_validator(mode="after")
    def _exemplar_contract(self) -> "DerivedArtifactProfileInput":
        if (
            (self.schema_version, self.exemplar_kind) not in {
                (1, "secure_exemplar"), (2, "vulnerable_exemplar"),
            }
            or (self.exemplar_kind == "vulnerable_exemplar"
                and (self.independent_assertions is None
                     or self.independent_assertions.stale_denial is not None))
            or (self.exemplar_kind == "secure_exemplar"
                and self.independent_assertions is not None
                and self.independent_assertions.stale_denial is None)
        ):
            raise ValueError("profile exemplar kind and denial oracle disagree")
        return self

    def reference(self) -> str:
        material = self.model_dump(mode="json")
        if self.exemplar_kind == "secure_exemplar":
            del material["schema_version"]
            del material["exemplar_kind"]
        else:
            material["independent_assertions"].pop("stale_denial", None)
        if self.independent_assertions is None:
            del material["independent_assertions"]
        if self.reproduction_template is None:
            del material["reproduction_template"]
        if self.h1_min_request_interval_seconds is None:
            del material["h1_min_request_interval_seconds"]
        if self.identity_response_format == "val_settings_html":
            del material["identity_response_format"]
            if self.identity_email_pointer is None:
                del material["identity_email_pointer"]
        return stable_hash("derived_experiment_profile", material)


class H1OriginalScanLeadInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scan_id: str = Field(
        pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    )
    capture_ref: str = Field(pattern=r"^native_ordered_capture:[0-9a-f]{64}$")
    candidate_id: str = Field(pattern=r"^artifact_lineage_candidate:[0-9a-f]{64}$")


class RunDerivedArtifactExperimentRequest(BaseModel):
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
    profile: DerivedArtifactProfileInput
    reviewed_profile_envelope_id: str | None = Field(
        default=None, pattern=r"^[0-9a-f]{32}$"
    )
    promote_confirmed_effect: bool = False
    original_scan_lead: H1OriginalScanLeadInput | None = None


class ReconcileDerivedArtifactPromotionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    receipt_id: str = Field(pattern=r"^behavioral-[0-9a-f]{64}$")


async def _h1_local_operator_token(request: Request) -> None:
    # The VAL operator dependency imports this module for profile validation,
    # so resolve the shared local-token gate only after router initialization.
    from core.server.routers.val_derived_exemplar import _operator_token

    await _operator_token(request)


def _exact_url(url: str, target_origin: str) -> bool:
    """Accept a single ordinary absolute URL on the signed target origin."""

    if (
        not isinstance(url, str)
        or any(character.isspace() or ord(character) < 32 for character in url)
        or "\\" in url
    ):
        return False
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    origin = canonical_origin(target_origin)
    return bool(
        origin is not None
        and origin.as_url() == target_origin
        and canonical_origin(url) == origin
        and parts.username is None
        and parts.password is None
        and not parts.fragment
        and parts.path.startswith("/")
        and "//" not in parts.path
        and "%" not in parts.path
        and ";" not in parts.path
        and all(segment not in {".", ".."} for segment in parts.path.split("/"))
    )


def _controlled_origin(target_origin: str) -> bool:
    """Identify owned local labs; external H1 origins use active admission."""

    origin = canonical_origin(target_origin)
    if origin is None or origin.as_url() != target_origin:
        return False
    host = origin.host
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        if host != "localhost" and host != "sentinel-lab.test" and not host.endswith(".sentinel-lab.test"):
            return False
    try:
        addresses = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        return bool(addresses) and all(
            ipaddress.ip_address(item[4][0]).is_loopback for item in addresses
        )
    except (OSError, ValueError):
        return False


def _profile_headers(headers: Mapping[str, str], *, json_body: bool = False) -> dict[str, str]:
    if not isinstance(headers, Mapping) or len(headers) > 24:
        raise DerivedArtifactExperimentDenied("profile_headers_invalid")
    output: dict[str, str] = {}
    seen: set[str] = set()
    for name, value in headers.items():
        if (
            not isinstance(name, str)
            or not isinstance(value, str)
            or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}", name)
            or len(value) > 4096
            or any(ord(character) < 32 or ord(character) == 127 for character in value)
        ):
            raise DerivedArtifactExperimentDenied("profile_headers_invalid")
        lowered = name.lower()
        if lowered in seen or lowered not in _PROFILE_HEADERS:
            raise DerivedArtifactExperimentDenied("profile_credential_or_control_header_denied")
        seen.add(lowered)
        output[name] = value
    if json_body:
        content_type = next(
            (value for name, value in output.items() if name.lower() == "content-type"),
            None,
        )
        if content_type is None:
            output["Content-Type"] = "application/json"
        elif content_type.split(";", 1)[0].strip().lower() != "application/json":
            raise DerivedArtifactExperimentDenied("profile_body_content_type_invalid")
    return output


def _profile_request(
    source: PhaseRequestInput,
    *,
    actor_persona_id: str,
    owner_persona_id: str,
    source_ref: str,
    goal: str,
) -> ProfileRequest:
    body = source.body
    if body is not None and not isinstance(body, (str, dict, list)):
        raise DerivedArtifactExperimentDenied("profile_body_invalid")
    try:
        encoded = json.dumps(body, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, OverflowError) as exc:
        raise DerivedArtifactExperimentDenied("profile_body_invalid") from exc
    if len(encoded) > 16_384 or (source.method == "GET" and body is not None):
        raise DerivedArtifactExperimentDenied("profile_body_invalid")
    return ProfileRequest.build(
        method=source.method,
        url=source.url,
        body=body,
        headers=_profile_headers(source.headers, json_body=isinstance(body, (dict, list))),
        actor_persona_id=actor_persona_id,
        target_owner_persona_id=owner_persona_id,
        expected_side_effect=goal,
        proof_goal=goal,
        source_ref=source_ref,
    )


def _bound_sender(
    transport: SNDReplayTransport, persona_id: str, session_id: str,
    *, identity_url: str | None = None,
    h1_pacer: H1RequestPacer | None = None,
    h1_researcher_username: str | None = None,
    h1_provisioned_identity: bool = False,
    h1_airtable_identity: bool = False,
    identity_scope_filter: Callable[[str], bool] | None = None,
):
    if type(h1_airtable_identity) is not bool or (h1_airtable_identity and (
            not h1_provisioned_identity or h1_researcher_username is None
            or identity_url != "https://staging.airtable.com/"
            or not callable(identity_scope_filter))):
        raise DerivedArtifactExperimentDenied("native_airtable_identity_mode_invalid")

    def authorize_identity():
        if identity_scope_filter is None or not identity_scope_filter(identity_url):
            raise DerivedArtifactExperimentDenied("native_identity_authority_changed")

    async def send(
        method: str, url: str, body: Any = None, *, headers: Mapping[str, str],
        omit_credentials: bool = False,
        provisioned_identity_verification: bool = False,
    ):
        # Header credentials would make a nominally separate browser window act
        # as another account. Native cookies are the only credential source.
        if (
            type(omit_credentials) is not bool
            or type(provisioned_identity_verification) is not bool
            or (omit_credentials and not provisioned_identity_verification)
            or (
                provisioned_identity_verification
                and (
                    not h1_provisioned_identity
                    or h1_researcher_username is None
                    or url != identity_url
                    or method != "GET"
                    or body is not None
                )
            )
        ):
            raise DerivedArtifactExperimentDenied("native_identity_mode_invalid")
        safe_headers = _profile_headers(headers)
        if h1_researcher_username is not None:
            if re.fullmatch(r"[A-Za-z0-9_-]{1,64}", h1_researcher_username) is None:
                raise DerivedArtifactExperimentDenied("h1_researcher_identity_invalid")
            safe_headers["X-HackerOne-Research"] = h1_researcher_username
        if isinstance(body, (dict, list)):
            wire_body = json.dumps(body, separators=(",", ":"), allow_nan=False)
        elif body is None or isinstance(body, str):
            wire_body = body
        else:
            raise DerivedArtifactExperimentDenied("profile_body_invalid")
        if h1_pacer is not None:
            await h1_pacer.before_request()
        if h1_airtable_identity and provisioned_identity_verification:
            return await read_airtable_research_identity(
                transport=transport, persona_id=persona_id, session_id=session_id,
                identity_url=url, researcher_username=h1_researcher_username,
                omit_credentials=omit_credentials, authorize_request=authorize_identity,
            )
        identity_mode = (
            {
                "provisioned_identity_verification": True,
                "omit_credentials": omit_credentials,
            } if provisioned_identity_verification else {}
        )
        observed = await transport.send_bound(
            persona_id,
            session_id,
            ReplayRequest(
                method=method,
                url=url,
                body=wire_body,
                headers=safe_headers,
                max_response_chars=1024 if omit_credentials else 32_768,
                redirect_mode="manual",
            ),
            **identity_mode,
        )
        if observed.persona != persona_id or observed.session_id != session_id:
            raise DerivedArtifactExperimentDenied("native_session_attestation_changed")
        if provisioned_identity_verification and observed.auth_mode != (
            "provisioned_anonymous_cookie_omit" if omit_credentials
            else "provisioned_cookie_only"
        ):
            raise DerivedArtifactExperimentDenied("native_identity_mode_changed")
        response = observed.response
        if response.body_truncated or not isinstance(response.body, str):
            raise DerivedArtifactExperimentDenied("native_response_truncated_or_invalid")
        if url == identity_url:
            return response.status, response.body
        try:
            parsed = json.loads(response.body)
        except (TypeError, ValueError):
            parsed = response.body
        return response.status, parsed

    return send


async def _promote_h1_recovery(
    context: _H1PromotionRecovery, receipt_store: BehavioralReceiptStore,
) -> dict[str, str]:
    """Re-evaluate the private witness and current H1 review without target I/O."""

    async with context.lock:
        if context.expires_at <= time.monotonic():
            raise DerivedArtifactExperimentDenied(
                "h1_promotion_private_witness_expired"
            )
        if (
            str(receipt_store._root()) != context.receipt_root
            or context.receipt_id != "behavioral-" + derived_artifact_receipt_fingerprint(
                context.plan
            )
            or context.snapshot.target_origin != context.plan.target_origin
            or context.plan.envelope_id != context.reviewed_envelope_id
            or context.plan.envelope_signature
            != context.reviewed_envelope_signature
        ):
            raise DerivedArtifactExperimentDenied(
                "h1_promotion_recovery_binding_changed"
            )
        receipt = receipt_store.load(context.receipt_id.removeprefix("behavioral-"))
        native = (
            receipt.outcome.get("native_binding")
            if receipt is not None and isinstance(receipt.outcome, dict) else None
        )
        if (
            receipt is None
            or receipt.state != COMPLETED
            or receipt.receipt_id != context.receipt_id
            or stable_hash("h1_promotion_recovery_receipt", receipt.to_dict())
            != context.receipt_hash
            or not isinstance(receipt.outcome, dict)
            or receipt.outcome.get("verdict") != "vulnerable_stale_artifact_effect"
            or receipt.outcome.get("cleanup_verified") is not True
            or receipt.outcome.get("orphaned_owned_state_possible") is not False
            or not isinstance(native, dict)
            or native.get("capture_ref")
            != stable_hash("native_ordered_capture", context.plan.capture_digest)
        ):
            raise DerivedArtifactExperimentDenied(
                "h1_promotion_receipt_binding_changed"
            )
        capture_envelope = get_envelope(context.capture_envelope_id)
        reviewed_envelope = get_envelope(context.reviewed_envelope_id)
        if (
            capture_envelope is None
            or reviewed_envelope is None
            or capture_envelope.attestation_signature
            != context.capture_envelope_signature
            or reviewed_envelope.attestation_signature
            != context.reviewed_envelope_signature
            or capture_envelope.authorized_origins != [context.plan.target_origin]
            or reviewed_envelope.authorized_origins != [context.plan.target_origin]
            or capture_envelope.provisioned_persona_ids_by_origin
            != reviewed_envelope.provisioned_persona_ids_by_origin
            or capture_envelope.signup_persona_ids_by_origin
            != reviewed_envelope.signup_persona_ids_by_origin
            or capture_envelope.signup_recipe_ids_by_origin
            != reviewed_envelope.signup_recipe_ids_by_origin
            or capture_envelope.signup_recipe_ids_by_origin_and_persona
            != reviewed_envelope.signup_recipe_ids_by_origin_and_persona
            or capture_envelope.h1_capture_urls_by_origin_and_persona
            != reviewed_envelope.h1_capture_urls_by_origin_and_persona
            or not reviewed_envelope.permits_workflow(
                f"{DERIVED_ARTIFACT_WORKFLOW}:{context.reviewed_profile_ref}"
            )
            or not reviewed_envelope.permits_workflow(
                f"{DERIVED_ARTIFACT_WORKFLOW}:"
                f"{native['capture_ref']}:"
                f"{context.reviewed_profile_ref}"
            )
        ):
            raise DerivedArtifactExperimentDenied(
                "h1_promotion_envelope_binding_changed"
            )
        capture_envelope.authorize_action(
            target_origin=context.plan.target_origin,
            workflow=DERIVED_ARTIFACT_WORKFLOW,
        )
        reviewed_envelope.authorize_action(
            target_origin=context.plan.target_origin,
            workflow=DERIVED_ARTIFACT_WORKFLOW,
        )
        context.snapshot.admit(capture_envelope)
        context.snapshot.admit(reviewed_envelope)
        independent = context.recorder.evaluate(receipt)
        if (
            independent.verdict != "vulnerable_stale_artifact_effect"
            or receipt.outcome.get("independent_evidence")
            != independent.to_dict()
        ):
            raise DerivedArtifactExperimentDenied(
                "h1_promotion_independent_evidence_changed"
            )
        try:
            if context.scan_lead is not None:
                if context.scan_outcome is None:
                    context.scan_outcome = load_h1_scan_effect_outcome(
                        lead=context.scan_lead,
                    )
                if (
                    context.scan_outcome is None
                    or context.scan_outcome.effect_receipt_id != context.receipt_id
                ):
                    raise DerivedArtifactExperimentDenied("h1_scan_effect_outcome_unavailable")
                bind_h1_scan_link_intent(
                    lead=context.scan_lead,
                    outcome=context.scan_outcome,
                    planned_child_assessment_session_id=context.assessment_session_id,
                    h1_review_digest=context.snapshot.review_digest,
                    target_origin=context.plan.target_origin,
                )
            assessment = await create_h1_derived_assessment_session(
                session_id=context.assessment_session_id,
                target_origin=context.plan.target_origin,
                snapshot=context.snapshot,
                reviewed_envelope=reviewed_envelope,
            )
            if context.promotion is None:
                observation, finding = DerivedArtifactPromotionService(
                    EvidenceLedger(receipt_store=receipt_store), receipt_store,
                ).promote(
                    plan=context.plan,
                    recorder=context.recorder,
                    receipt_id=context.receipt_id,
                    completed_receipt=receipt,
                    assessment_session_id=context.assessment_session_id,
                    reviewed_envelope=reviewed_envelope,
                    reviewed_profile_ref=context.reviewed_profile_ref,
                    reproduction_template=context.reproduction_template,
                    h1_admission=assessment.admission,
                )
                context.promotion = {
                    "state": "promoted",
                    "assessment_session_id": context.assessment_session_id,
                    "canonical_observation_id": observation.id,
                    "canonical_finding_id": finding.id,
                }
            if context.scan_lead is not None and "scan_link_ref" not in context.promotion:
                link = await reconcile_h1_scan_link_intent(context.receipt_id)
                if isinstance(link, H1ScanLinkIntentBlocked):
                    raise DerivedArtifactExperimentDenied(link.reason)
                if (
                    link.child_assessment_session_id != context.assessment_session_id
                    or link.canonical_finding_id
                    != context.promotion["canonical_finding_id"]
                ):
                    raise DerivedArtifactExperimentDenied("h1_scan_assessment_link_changed")
                context.promotion["scan_link_ref"] = link.link_ref
        except Exception as exc:
            raise _H1PromotionDeferred(exc) from exc
        return dict(context.promotion)


@router.post("/behavioral-derived-artifact-experiment")
async def run_derived_artifact_experiment_endpoint(
    req: RunDerivedArtifactExperimentRequest,
    response: Response = None,
    _: bool = Depends(verify_sensitive_token),
):
    """Run one reviewed, exact-capture experiment with two native accounts."""

    local_origin = _controlled_origin(req.target_origin)
    if (
        req.reviewed_profile_ref != req.profile.reference()
        or _REF.fullmatch(req.capture_ref) is None
        or _REF.fullmatch(req.candidate_id) is None
        or req.owner_persona_id == req.member_persona_id
        or local_origin == (req.h1_program_handle is not None)
        or (req.original_scan_lead is not None and (
            req.h1_program_handle is None or not req.promote_confirmed_effect
        ))
        or not _exact_url(req.identity_url, req.target_origin)
        or (
            req.profile.identity_response_format == "val_settings_html"
            and (
                req.identity_url != req.target_origin + "/settings"
                or req.profile.identity_email_pointer is not None
            )
        )
        or (
            req.profile.identity_response_format == "json_email"
            and (
                req.reviewed_profile_envelope_id is None
                or not req.profile.identity_email_pointer
            )
        )
        or (
            not local_origin
            and req.profile.identity_response_format not in {"json_email", AIRTABLE_RESEARCH_IDENTITY_FORMAT}
        )
        or (req.profile.identity_response_format == AIRTABLE_RESEARCH_IDENTITY_FORMAT and (
            not airtable_research_identity_context(origin=req.target_origin,
                identity_url=req.identity_url, handle=req.h1_program_handle)
            or req.profile.identity_email_pointer != AIRTABLE_RESEARCH_EMAIL_POINTER
            or req.reviewed_profile_envelope_id is None
        ))
        or (
            req.promote_confirmed_effect
            and (
                req.profile.independent_assertions is None
                or req.reviewed_profile_envelope_id is None
            )
        )
    ):
        raise HTTPException(status_code=409, detail="derived_experiment_request_invalid")
    profile = req.profile
    airtable_identity = profile.identity_response_format == AIRTABLE_RESEARCH_IDENTITY_FORMAT
    phase_inputs = (profile.revoke, profile.direct_control, profile.cleanup)
    if any(not _exact_url(item.url, req.target_origin) for item in phase_inputs):
        raise HTTPException(status_code=409, detail="derived_experiment_profile_scope_invalid")

    envelope = get_envelope(req.envelope_id)
    reviewed_envelope = (
        get_envelope(req.reviewed_profile_envelope_id)
        if req.reviewed_profile_envelope_id is not None else envelope
    )
    vault = PersonaVault()
    owner = vault.get_persona(req.owner_persona_id)
    member = vault.get_persona(req.member_persona_id)
    if envelope is None or reviewed_envelope is None or owner is None or member is None:
        raise HTTPException(status_code=404, detail="derived_experiment_context_unavailable")
    operation_token: str | None = None
    scan_lead: H1NativeScanLead | None = None
    profile_binding: H1ScanProfileBinding | None = None
    scan_outcome: H1ScanEffectOutcome | None = None
    scan_outcome_binding: dict[str, str] = {"state": "not_scan_bound"}
    recovery_key: tuple[str, str] | None = None
    recovery_context: _H1PromotionRecovery | None = None
    try:
        envelope.authorize_action(
            target_origin=req.target_origin, workflow=DERIVED_ARTIFACT_WORKFLOW
        )
        reviewed_envelope.authorize_action(
            target_origin=req.target_origin, workflow=DERIVED_ARTIFACT_WORKFLOW
        )
        h1_snapshot = None
        h1_capture_admission = None
        h1_review_admission = None
        h1_researcher_username = None
        if req.h1_program_handle is not None:
            if envelope.authorized_origins != [req.target_origin]:
                raise DerivedArtifactExperimentDenied("h1_capture_origin_binding_invalid")
            h1_client = HackerOneClient()
            h1_researcher_username = h1_client.credential_username()
            if envelope.researcher_identity != h1_researcher_username:
                raise DerivedArtifactExperimentDenied("h1_researcher_identity_mismatch")
            h1_snapshot = fetch_h1_active_snapshot(
                h1_client, handle=req.h1_program_handle,
                target_url=req.identity_url,
            )
            if required_per_request_header(
                h1_snapshot.program.policy, target_url=req.identity_url,
            ) is not None:
                raise DerivedArtifactExperimentDenied(
                    "h1_native_per_request_attribution_unavailable"
                )
            h1_capture_admission = h1_snapshot.admit(envelope)
            h1_review_admission = h1_snapshot.admit(reviewed_envelope)
        if not reviewed_envelope.permits_workflow(
            f"{DERIVED_ARTIFACT_WORKFLOW}:{req.reviewed_profile_ref}"
        ):
            raise DerivedArtifactExperimentDenied("reviewed_profile_not_envelope_bound")
        if req.reviewed_profile_envelope_id is not None and (
            reviewed_envelope.envelope_id == envelope.envelope_id
            or reviewed_envelope.researcher_identity != envelope.researcher_identity
            or reviewed_envelope.target_handle != envelope.target_handle
            or reviewed_envelope.authorization_basis != envelope.authorization_basis
            or reviewed_envelope.legal_posture != envelope.legal_posture
            or reviewed_envelope.authorized_origins != [req.target_origin]
            or reviewed_envelope.provisioned_persona_ids_by_origin
            != envelope.provisioned_persona_ids_by_origin
            or reviewed_envelope.signup_persona_ids_by_origin
            != envelope.signup_persona_ids_by_origin
            or reviewed_envelope.signup_recipe_ids_by_origin
            != envelope.signup_recipe_ids_by_origin
            or reviewed_envelope.signup_recipe_ids_by_origin_and_persona
            != envelope.signup_recipe_ids_by_origin_and_persona
            or reviewed_envelope.h1_capture_urls_by_origin_and_persona
            != envelope.h1_capture_urls_by_origin_and_persona
            or reviewed_envelope.max_accounts_per_service
            != envelope.max_accounts_per_service
            or not reviewed_envelope.permits_workflow(
                f"{DERIVED_ARTIFACT_WORKFLOW}:{req.capture_ref}:"
                f"{req.reviewed_profile_ref}"
            )
        ):
            raise DerivedArtifactExperimentDenied("reviewed_profile_capture_binding_invalid")
        signup_sessions: dict[str, str | None] = {}
        if h1_snapshot is not None:
            try:
                signup_sessions = await checked_h1_account_sessions(
                    envelope, target_origin=req.target_origin,
                    target_handle=req.h1_program_handle or "",
                    personas=(owner, member), vault=vault,
                )
            except H1AccountSourceDenied as exc:
                raise DerivedArtifactExperimentDenied(str(exc)) from exc
        else:
            provisioned = envelope.provisioned_persona_ids_by_origin.get(
                req.target_origin, (),
            )
            if (
                envelope.max_accounts_per_service < 2
                or owner.persona_id not in provisioned
                or member.persona_id not in provisioned
                or not owner.email
                or not member.email
                or owner.email.strip().casefold() == member.email.strip().casefold()
            ):
                raise DerivedArtifactExperimentDenied("provisioned_distinct_accounts_required")
        owner_binding = await persona_session_binding(owner.persona_id)
        member_binding = await persona_session_binding(member.persona_id)
        if (
            owner_binding.session_id == member_binding.session_id
            or (signup_sessions.get(owner.persona_id) is not None
                and owner_binding.session_id != signup_sessions[owner.persona_id])
            or (signup_sessions.get(member.persona_id) is not None
                and member_binding.session_id != signup_sessions[member.persona_id])
            or not _exact_url(owner_binding.current_url, req.target_origin)
            or not _exact_url(member_binding.current_url, req.target_origin)
        ):
            raise DerivedArtifactExperimentDenied("native_persona_sessions_invalid")
        if req.original_scan_lead is not None:
            if h1_snapshot is None:
                raise DerivedArtifactExperimentDenied("h1_scan_lead_requires_h1_review")
            scan_lead = load_h1_scan_lead(
                scan_id=req.original_scan_lead.scan_id,
                capture_ref=req.original_scan_lead.capture_ref,
                candidate_id=req.original_scan_lead.candidate_id,
                expected_program_handle=h1_snapshot.handle,
                expected_review_digest=h1_snapshot.review_digest,
                expected_target_origin=req.target_origin,
                expected_source_persona_id=owner.persona_id,
                expected_peer_persona_id=member.persona_id,
                expected_source_session_id=owner_binding.session_id,
                expected_peer_session_id=member_binding.session_id,
            )
            from core.server.h1_initial_cleanup import require_initial_cleanup

            await require_initial_cleanup(scan_lead)
            profile_binding = load_h1_scan_profile(
                lead=scan_lead, profile_ref=req.reviewed_profile_ref,
                reviewed_envelope_id=reviewed_envelope.envelope_id,
                reviewed_envelope_signature=reviewed_envelope.attestation_signature,
            )
            if (
                profile_binding.fresh_capture_ref != req.capture_ref
                or profile_binding.fresh_candidate_id != req.candidate_id
                or profile_binding.exemplar_kind != req.profile.exemplar_kind
            ):
                raise DerivedArtifactExperimentDenied(
                    "h1_scan_profile_fresh_capture_changed"
                )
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
        phase_recorder = (
            DerivedArtifactPhaseRecorder(captured.ordered_records)
            if profile.independent_assertions is not None else None
        )
        consumer = ledger.rehydrate_artifact_consumer(candidate)
        if not _exact_url(consumer.url, req.target_origin):
            raise DerivedArtifactExperimentDenied("captured_consumer_outside_scope")
        member_headers = _profile_headers(profile.member_headers)
        source_ref = stable_hash("derived_profile", req.reviewed_profile_ref)
        revoke = _profile_request(
            profile.revoke, actor_persona_id=owner.persona_id,
            owner_persona_id=owner.persona_id, source_ref=source_ref,
            goal="revoke_member",
        )
        direct_control = _profile_request(
            profile.direct_control, actor_persona_id=member.persona_id,
            owner_persona_id=owner.persona_id, source_ref=source_ref,
            goal="direct_read_control",
        )
        cleanup = _profile_request(
            profile.cleanup, actor_persona_id=owner.persona_id,
            owner_persona_id=owner.persona_id, source_ref=source_ref,
            goal="cleanup_owned_resource",
        )
        exact_urls = frozenset({
            req.identity_url, consumer.url, revoke.url, direct_control.url, cleanup.url,
        })
        scope_material = {
            "origin": req.target_origin,
            "profile_ref": req.reviewed_profile_ref,
            "capture_ref": req.capture_ref,
            "capture_envelope_signature": envelope.attestation_signature,
            "reviewed_envelope_signature": reviewed_envelope.attestation_signature,
            "urls": sorted(exact_urls),
        }
        if h1_snapshot is not None:
            scope_material["h1_program_handle"] = h1_snapshot.handle
            scope_material["h1_review_digest"] = h1_snapshot.review_digest
            scope_material["h1_scope_digest"] = h1_snapshot.scope.digest
        scope_ref = stable_hash("derived_exact_scope", scope_material)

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
                and envelope.is_approved()
                and envelope.authorizes_origin(url)
                and reviewed_envelope.is_approved()
                and reviewed_envelope.authorizes_origin(url)
            )

        budget = ProofBudget(
            max_total_requests=17 if airtable_identity else 13,
            max_requests_per_endpoint=8 if airtable_identity else 5,
            max_cross_object_reads=0,
            max_privilege_mutations=2,
            max_creates=0,
            allow_delete=False,
            allow_real_user_data_access=False,
        )
        policy = ExecutionPolicy("bounty_safe", scope_filter=in_scope, budget=budget)
        provenance = ProvenanceSink()
        provenance.record_context(
            target=req.target_origin,
            proof_mode=policy.mode,
            policy_digest=policy.digest(),
        )
        transport = SNDReplayTransport(scope_filter=in_scope)
        h1_pacer = (
            H1RequestPacer(
                minimum_interval_seconds=(
                    profile.h1_min_request_interval_seconds or 1.0
                )
            )
            if h1_snapshot is not None else None
        )
        owner_sender = _bound_sender(
            transport, owner.persona_id, owner_binding.session_id,
            identity_url=req.identity_url,
            h1_pacer=h1_pacer,
            h1_researcher_username=h1_researcher_username,
            h1_provisioned_identity=airtable_identity,
            h1_airtable_identity=airtable_identity, identity_scope_filter=in_scope,
        )
        member_sender = _bound_sender(
            transport, member.persona_id, member_binding.session_id,
            identity_url=req.identity_url,
            h1_pacer=h1_pacer,
            h1_researcher_username=h1_researcher_username,
            h1_provisioned_identity=airtable_identity,
            h1_airtable_identity=airtable_identity, identity_scope_filter=in_scope,
        )
        if phase_recorder is not None:
            owner_sender = phase_recorder.wrap(
                owner_sender, persona_id=owner.persona_id
            )
            member_sender = phase_recorder.wrap(
                member_sender, persona_id=member.persona_id
            )
        owner_executor = PolicyExecutor(
            owner_sender, policy, provenance,
        )
        member_executor = PolicyExecutor(
            member_sender, policy, provenance,
        )
        plan = compile_derived_artifact_experiment(
            ledger, candidate,
            target_origin=req.target_origin,
            owner_persona_id=owner.persona_id,
            member_persona_id=member.persona_id,
            creation_source_ref=profile.creation_source_ref,
            creation_marker_locator=profile.creation_marker_locator.value(),
            creation_resource_locator=profile.creation_resource_locator.value(),
            producer_resource_locator=profile.producer_resource_locator.value(),
            producer_member_locator=profile.producer_member_locator.value(),
            producer_recipient_locator=profile.producer_recipient_locator.value(),
            baseline_resource_locator=profile.baseline_resource_locator.value(),
            revoke_resource_locator=profile.revoke_resource_locator.value(),
            revoke_member_locator=profile.revoke_member_locator.value(),
            direct_resource_locator=profile.direct_resource_locator.value(),
            cleanup_resource_locator=profile.cleanup_resource_locator.value(),
            member_handle=profile.member_handle,
            member_email=member.email,
            marker=profile.marker,
            effect_pointer=profile.effect_pointer,
            revoke_pointer=profile.revoke_pointer,
            cleanup_pointer=profile.cleanup_pointer,
            member_headers=member_headers,
            revoke=revoke,
            direct_control=direct_control,
            cleanup=cleanup,
            envelope=reviewed_envelope,
            executor=member_executor,
            scope_ref=scope_ref,
        )
        reproduction_template = (
            profile.reproduction_template.typed()
            if profile.reproduction_template is not None else None
        )
        if reproduction_template is not None:
            reproduction_template.validate_against_plan(plan)
        # Reject inadmissible or over-budget profiles before identity traffic.
        identity_action = CandidateAction("GET", req.identity_url)
        phases = (
            plan.baseline, plan.direct_control, plan.revoke, plan.stale_read,
            plan.direct_control, plan.owner_control, plan.cleanup, plan.cleanup_verify,
            plan.owner_cleanup_verify,
        )
        # The larger endpoint ceiling is only for the eight identity reads.
        # Preserve the existing five-request ceiling for effect-phase endpoints.
        if airtable_identity and any(count > 5 for count in Counter(
                endpoint_key(item.url) for item in phases).values()):
            raise DerivedArtifactExperimentDenied("experiment_budget_unavailable")
        identity_reads_per_check = 4 if airtable_identity else 2
        decisions = [policy.evaluate_action(identity_action)] * identity_reads_per_check
        decisions.extend(policy.evaluate_action(item.action()) for item in phases)
        decisions.extend(policy.evaluate_action(identity_action) for _ in range(identity_reads_per_check))
        if not all(decision.allowed for decision in decisions):
            raise DerivedArtifactExperimentDenied("experiment_preflight_policy_denied")
        reservation, _reason = budget.try_reserve([
            (decision.action_class, endpoint_key(url))
            for decision, url in zip(
                decisions,
                (
                    *(req.identity_url for _ in range(identity_reads_per_check)),
                    *(item.url for item in phases),
                    *(req.identity_url for _ in range(identity_reads_per_check)),
                ),
            )
        ])
        if reservation is None:
            raise DerivedArtifactExperimentDenied("experiment_budget_unavailable")
        budget.release_reservation(reservation)
        receipt_store = BehavioralReceiptStore()
        if (
            req.promote_confirmed_effect
            and receipt_store.load(derived_artifact_receipt_fingerprint(plan)) is not None
        ):
            raise DerivedArtifactExperimentDenied("experiment_authority_already_spent")
        if h1_snapshot is not None and req.promote_confirmed_effect:
            recovery_key = _recovery_key(
                receipt_store,
                "behavioral-" + derived_artifact_receipt_fingerprint(plan),
            )
            _reserve_h1_recovery(recovery_key)
        if scan_lead is not None and profile_binding is not None:
            reserve_h1_scan_effect_pending(
                lead=scan_lead,
                profile_binding=profile_binding,
                effect_receipt_id=(
                    "behavioral-" + derived_artifact_receipt_fingerprint(plan)
                ),
            )
        # Airtable includes its two explicit anonymous controls per identity pair;
        # legacy profiles retain the existing thirteen-request budget.
        account_binding = await verify_native_persona_accounts(
            target_origin=req.target_origin,
            identity_url=req.identity_url,
            source_persona=owner,
            peer_persona=member,
            source_executor=owner_executor,
            peer_executor=member_executor,
            response_format=profile.identity_response_format,
            email_pointer=profile.identity_email_pointer,
            require_anonymous_denial=airtable_identity,
        )
        # Keep independent phase evidence at nine requests; the final identity
        # reads use the same policy and native sessions without entering that
        # phase recorder.
        owner_recheck_executor = PolicyExecutor(
            _bound_sender(
                transport, owner.persona_id, owner_binding.session_id,
                identity_url=req.identity_url,
                h1_pacer=h1_pacer,
                h1_researcher_username=h1_researcher_username,
                h1_provisioned_identity=airtable_identity,
                h1_airtable_identity=airtable_identity, identity_scope_filter=in_scope,
            ), policy, provenance,
        )
        member_recheck_executor = PolicyExecutor(
            _bound_sender(
                transport, member.persona_id, member_binding.session_id,
                identity_url=req.identity_url,
                h1_pacer=h1_pacer,
                h1_researcher_username=h1_researcher_username,
                h1_provisioned_identity=airtable_identity,
                h1_airtable_identity=airtable_identity, identity_scope_filter=in_scope,
            ), policy, provenance,
        )

        async def native_identity_recheck():
            return await verify_native_persona_accounts(
                target_origin=req.target_origin,
                identity_url=req.identity_url,
                source_persona=owner,
                peer_persona=member,
                source_executor=owner_recheck_executor,
                peer_executor=member_recheck_executor,
                response_format=profile.identity_response_format,
                email_pointer=profile.identity_email_pointer,
                require_anonymous_denial=airtable_identity,
            )
        if phase_recorder is not None:
            reviewed = profile.independent_assertions
            if reviewed is None:
                raise DerivedIndependentEvidenceDenied("reviewed_assertions_invalid")

            def denial(item: DenialAssertionInput) -> ResponseAssertion:
                return ResponseAssertion(
                    item.status,
                    ValueLocator(LocatorKind.RESPONSE_JSON, item.pointer),
                    item.expected_value,
                )

            phase_recorder.start(plan, DerivedArtifactResponseAssertions(
                revocation_ack=ResponseAssertion(
                    200,
                    ValueLocator(LocatorKind.RESPONSE_JSON, plan.revoke_pointer),
                    plan.member_handle,
                ),
                direct_denial=denial(reviewed.direct_denial),
                stale_denial=(
                    denial(reviewed.stale_denial)
                    if reviewed.stale_denial is not None else None
                ),
                cleanup_ack=ResponseAssertion(
                    200,
                    ValueLocator(LocatorKind.RESPONSE_JSON, plan.cleanup_pointer),
                    True,
                ),
                post_cleanup_denial=denial(reviewed.post_cleanup_denial),
                exemplar_kind=profile.exemplar_kind,
            ))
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
        native_binding["binding_ref"] = stable_hash("derived_native_binding", native_binding)
        result = await DerivedArtifactExperimentRunner(
            {
                owner.persona_id: PersonaExecutorRoute(owner.persona_id, owner_executor),
                member.persona_id: PersonaExecutorRoute(member.persona_id, member_executor),
            },
            receipt_store,
        ).run(
            plan, envelope=reviewed_envelope, ledger=ledger,
            native_binding=native_binding, identity_url=req.identity_url,
            native_identity_recheck=native_identity_recheck,
            phase_recorder=phase_recorder,
            exemplar_kind=profile.exemplar_kind,
        )
        durable_cleanup_obligation_verified = False
        cleanup_obligation_reconciliation_reason: str | None = None
        if h1_snapshot is not None and result.cleanup_verified:
            try:
                durable_cleanup_obligation_verified = await H1_OWNED_CLEANUP_OBLIGATIONS.close_verified(
                    capture_ref=req.capture_ref,
                    candidate_id=req.candidate_id,
                    receipt_id=result.receipt.receipt_id,
                )
            except Exception as exc:
                # The independently verified receipt decides finding authority.
                # A journal write failure must not require replaying spent
                # target traffic or strand an otherwise reportable finding.
                cleanup_obligation_reconciliation_reason = (
                    str(exc) if isinstance(exc, H1OwnedCleanupObligationDenied)
                    else "h1_cleanup_obligation_journal_unavailable"
                )
        if scan_lead is not None and profile_binding is not None:
            if (
                result.cleanup_verified
                and result.verdict in {
                    "secure_revocation_honored", "vulnerable_stale_artifact_effect",
                }
            ):
                try:
                    scan_outcome = bind_h1_scan_effect_outcome(
                        lead=scan_lead, profile_binding=profile_binding,
                        effect_receipt_id=result.receipt.receipt_id,
                        verdict=result.verdict,
                        cleanup_verified=result.cleanup_verified,
                    )
                except Exception as exc:
                    # The receipt has spent its target traffic. Preserve that
                    # result and make this local evidence-bind failure explicit.
                    reason = (
                        str(exc) if isinstance(exc, (
                            H1ScanEffectOutcomeDenied, H1NativeScanLeadDenied,
                            ReceiptStoreError,
                        )) else "h1_scan_effect_outcome_bind_unavailable"
                    )
                    scan_outcome_binding = {
                        "state": "blocked", "reason": reason,
                    }
                else:
                    scan_outcome_binding = {
                        "state": "bound", "outcome_ref": scan_outcome.outcome_ref,
                    }
            else:
                scan_outcome_binding = {
                    "state": "ineligible", "reason": "effect_or_cleanup_unverified",
                }
        if (
            recovery_key is not None
            and result.verdict == "vulnerable_stale_artifact_effect"
            and result.cleanup_verified
            and phase_recorder is not None
            and h1_snapshot is not None
        ):
            recovery_context = _H1PromotionRecovery(
                receipt_id=result.receipt.receipt_id,
                receipt_root=recovery_key[0],
                receipt_hash=stable_hash(
                    "h1_promotion_recovery_receipt", result.receipt.to_dict()
                ),
                plan=plan,
                recorder=phase_recorder,
                snapshot=h1_snapshot,
                capture_envelope_id=envelope.envelope_id,
                capture_envelope_signature=envelope.attestation_signature,
                reviewed_envelope_id=reviewed_envelope.envelope_id,
                reviewed_envelope_signature=reviewed_envelope.attestation_signature,
                reviewed_profile_ref=req.reviewed_profile_ref,
                reproduction_template=reproduction_template,
                assessment_session_id=str(uuid.uuid4()),
                scan_lead=scan_lead,
                scan_outcome=scan_outcome,
                expires_at=time.monotonic() + _H1_RECOVERY_TTL_SECONDS,
            )
            _retain_h1_recovery(recovery_key, recovery_context)
        canonical_promotion: dict[str, str] = {"state": "not_requested"}
        if req.promote_confirmed_effect:
            if phase_recorder is None:
                raise DerivedArtifactExperimentDenied("independent_evidence_required")
            if result.verdict != "vulnerable_stale_artifact_effect":
                canonical_promotion = {
                    "state": "ineligible", "reason": "not_confirmed_stale_effect",
                }
            elif h1_snapshot is not None:
                if recovery_context is None:
                    canonical_promotion = {
                        "state": "ineligible", "reason": "independent_cleanup_unverified",
                    }
                else:
                    try:
                        canonical_promotion = await _promote_h1_recovery(
                            recovery_context, receipt_store,
                        )
                    except _H1PromotionDeferred as exc:
                        # The receipt has already spent its target traffic.
                        # Always return its result and permit only local retry.
                        canonical_promotion = _promotion_blocked(exc.cause)
                    except Exception as exc:
                        canonical_promotion = _promotion_blocked(exc)
            else:
                assessment_session_id = str(uuid.uuid4())
                try:
                    observation, finding = DerivedArtifactPromotionService(
                        EvidenceLedger(receipt_store=receipt_store), receipt_store,
                    ).promote(
                        plan=plan,
                        recorder=phase_recorder,
                        receipt_id=result.receipt.receipt_id,
                        completed_receipt=result.receipt,
                        assessment_session_id=assessment_session_id,
                        reviewed_envelope=reviewed_envelope,
                        reviewed_profile_ref=req.reviewed_profile_ref,
                        reproduction_template=reproduction_template,
                        h1_admission=None,
                    )
                except DerivedArtifactPromotionDenied as exc:
                    raise HTTPException(
                        status_code=409, detail=f"canonical_promotion_denied:{exc}"
                    ) from exc
                canonical_promotion = {
                    "state": "promoted",
                    "assessment_session_id": assessment_session_id,
                    "canonical_observation_id": observation.id,
                    "canonical_finding_id": finding.id,
                }
    except (
        AuthorizationDenied, DerivedArtifactExperimentDenied,
        H1ActiveAdmissionError, H1DerivedAssessmentSessionDenied,
        H1NativeScanLeadDenied, H1ScanProfileBindingDenied,
        H1ScanEffectPendingDenied,
        H1OwnedCleanupObligationDenied,
        NativeAccountBindingDenied, NativeCaptureStoreError,
        PersonaWindowUnavailable, ReceiptStoreError,
        DerivedIndependentEvidenceDenied, ValueError,
    ) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    finally:
        _release_h1_recovery_reservation(recovery_key)
        if operation_token is not None:
            release_native_ordered_capture_operation(req.capture_ref, operation_token)

    if h1_snapshot is not None and response is not None:
        response.headers["Cache-Control"] = "no-store"
    return {
        "mode": DERIVED_ARTIFACT_WORKFLOW,
        "capture_ref": req.capture_ref,
        "candidate_id": candidate.candidate_id,
        "profile_ref": req.reviewed_profile_ref,
        "plan_ref": plan.plan_ref,
        "receipt_id": result.receipt.receipt_id,
        "receipt_state": result.receipt.state,
        "verdict": result.verdict,
        "baseline_valid": result.baseline_valid,
        "direct_control_precondition_valid": result.direct_control_precondition_valid,
        "revocation_observed": result.revocation_observed,
        "stale_effect_observed": result.stale_effect_observed,
        "direct_control_denied": result.direct_control_denied,
        "cleanup_verified": result.cleanup_verified,
        "durable_cleanup_obligation_verified": durable_cleanup_obligation_verified,
        "cleanup_obligation_reconciliation_required": (
            cleanup_obligation_reconciliation_reason is not None
        ),
        "cleanup_obligation_reconciliation_reason": cleanup_obligation_reconciliation_reason,
        "cleanup_obligation_reconciliation_route": (
            "/v1/foundry/h1-owned-cleanup-obligations/reconcile"
            if cleanup_obligation_reconciliation_reason is not None else None
        ),
        "orphaned_owned_state_possible": result.receipt.outcome.get(
            "orphaned_owned_state_possible", not result.cleanup_verified
        ),
        "cleanup_attention_required": result.receipt.outcome.get(
            "cleanup_attention_required", not result.cleanup_verified
        ),
        "phase_evidence_ref": result.receipt.outcome.get("phase_evidence", {}).get("evidence_ref"),
        "native_binding_ref": result.receipt.outcome["native_binding"]["binding_ref"],
        "independent_evidence": result.receipt.outcome.get("independent_evidence"),
        "canonical_promotion": canonical_promotion,
        "original_scan_lead": (
            req.original_scan_lead.model_dump()
            if req.original_scan_lead is not None else None
        ),
        "lead_manifest_digest": (
            scan_lead.lead_manifest_digest if scan_lead is not None else None
        ),
        "scan_outcome_binding": scan_outcome_binding,
        "scan_outcome_reconciliation_route": (
            "/v1/foundry/behavioral-derived-artifact-scan-outcome-reconcile"
            if scan_lead is not None and scan_outcome_binding["state"] == "blocked"
            else None
        ),
        "provenance_root": (
            result.receipt.outcome.get("provenance_root")
            if result.receipt.outcome else None
        ),
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.post("/behavioral-derived-artifact-promotion-reconcile")
async def reconcile_derived_artifact_promotion_endpoint(
    req: ReconcileDerivedArtifactPromotionRequest,
    response: Response,
    _: None = Depends(_h1_local_operator_token),
) -> dict[str, Any]:
    """Retry only local H1 promotion from a spent receipt and private witness."""

    if _RECEIPT_ID.fullmatch(req.receipt_id) is None:
        raise HTTPException(status_code=409, detail="h1_promotion_receipt_invalid")
    response.headers["Cache-Control"] = "no-store"
    receipt_store = BehavioralReceiptStore()
    try:
        try:
            context = _load_h1_recovery(_recovery_key(receipt_store, req.receipt_id))
        except DerivedArtifactExperimentDenied as exc:
            if str(exc) != "h1_promotion_private_witness_unavailable":
                raise
            intent = load_h1_scan_link_intent(req.receipt_id)
            if intent is None:
                raise
            link = await reconcile_h1_scan_link_intent(req.receipt_id)
            promotion = (
                {"state": "blocked", "reason": link.reason}
                if isinstance(link, H1ScanLinkIntentBlocked) else {
                    "state": "promoted",
                    "assessment_session_id": link.child_assessment_session_id,
                    "canonical_finding_id": link.canonical_finding_id,
                    "scan_link_ref": link.link_ref,
                }
            )
        else:
            promotion = await _promote_h1_recovery(context, receipt_store)
    except (
        DerivedArtifactExperimentDenied, DerivedIndependentEvidenceDenied,
        AuthorizationDenied, H1ActiveAdmissionError, ReceiptStoreError,
        H1ScanLinkIntentDenied,
    ) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except _H1PromotionDeferred as exc:
        promotion = _promotion_blocked(exc.cause)
    except Exception as exc:
        raise HTTPException(
            status_code=409, detail="h1_promotion_recovery_validation_unavailable"
        ) from exc
    return {
        "receipt_id": req.receipt_id,
        "receipt_state": "completed",
        "verdict": "vulnerable_stale_artifact_effect",
        "cleanup_verified": True,
        "canonical_promotion": promotion,
        "target_traffic_sent": False,
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


@router.post("/behavioral-derived-artifact-scan-outcome-reconcile")
async def reconcile_derived_artifact_scan_outcome_endpoint(
    req: ReconcileDerivedArtifactPromotionRequest,
    response: Response,
    _: None = Depends(_h1_local_operator_token),
) -> dict[str, Any]:
    """Bind one spent scan effect to its parent without contacting a target."""

    response.headers["Cache-Control"] = "no-store"
    try:
        outcome = reconcile_h1_scan_effect_pending(req.receipt_id)
    except H1ScanEffectPendingDenied as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {
        "receipt_id": outcome.effect_receipt_id,
        "receipt_state": "completed",
        "scan_id": outcome.scan_id,
        "original_candidate_id": outcome.parent_candidate_id,
        "verdict": outcome.verdict,
        "cleanup_verified": outcome.cleanup_verified,
        "outcome_ref": outcome.outcome_ref,
        "target_traffic_sent": False,
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
    }
