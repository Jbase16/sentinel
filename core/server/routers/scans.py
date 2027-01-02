from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional
from urllib.parse import urljoin, urlparse

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, PrivateAttr, field_validator, model_validator

from core.server.state import get_state
from core.server.routers.auth import verify_sensitive_token, verify_token
from core.errors import SentinelError, ErrorCode, ToolError
from core.data.db import Database
from core.bounty.h1_attribution import required_per_request_header
from core.safety.proof_mode import ProofMode
from core.wraith.active_proof import OwnedLabManifest

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/scans", tags=["scans"])


class BehavioralOneClickProfile(BaseModel):
    """Exact pre-authorized profile for one behavioral URL phase."""

    mode: Literal[
        "paired_persona",
        "role_monotonicity",
        "capability_effect",
        "workflow_effect",
        "concurrency_effect",
        "anonymous_passive",
        "h1_derived_artifact_capture",
        "h1_doppler_share",
        "val_s26_race",
    ] = "paired_persona"
    completion: Literal["continue_scan", "behavioral_phase_only"] = "continue_scan"
    envelope_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    source_persona_id: Optional[str] = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    peer_persona_id: Optional[str] = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    peer_target_url: Optional[str] = Field(default=None, min_length=8, max_length=4096)
    prior_source_records: Optional[List[Dict[str, Any]]] = Field(
        default=None,
        min_length=1,
        max_length=20_000,
    )
    prior_peer_records: Optional[List[Dict[str, Any]]] = Field(
        default=None,
        min_length=1,
        max_length=20_000,
    )
    role_monotonicity: Optional[Dict[str, Any]] = None
    capability_effect: Optional[Dict[str, Any]] = None
    workflow_effect: Optional[Dict[str, Any]] = None
    concurrency_effect: Optional[Dict[str, Any]] = None

    @model_validator(mode="after")
    def validate_profile_shape(self) -> "BehavioralOneClickProfile":
        if self.role_monotonicity is not None and self.capability_effect is not None:
            raise ValueError(
                "role monotonicity and capability effect profiles are mutually "
                "exclusive"
            )
        if self.workflow_effect is not None and (
            self.role_monotonicity is not None or self.capability_effect is not None
        ):
            raise ValueError(
                "active behavioral profiles are mutually exclusive"
            )
        if self.concurrency_effect is not None and (
            self.role_monotonicity is not None
            or self.capability_effect is not None
            or self.workflow_effect is not None
        ):
            raise ValueError("active behavioral profiles are mutually exclusive")
        if self.mode in {"h1_doppler_share", "val_s26_race"}:
            if self.completion != "behavioral_phase_only":
                raise ValueError(
                    "accountless HTTP experiment requires behavioral_phase_only completion"
                )
            if any(
                value is not None
                for value in (
                    self.source_persona_id, self.peer_persona_id,
                    self.peer_target_url, self.prior_source_records,
                    self.prior_peer_records, self.role_monotonicity,
                    self.capability_effect, self.workflow_effect,
                    self.concurrency_effect,
                )
            ):
                raise ValueError(
                    "accountless HTTP experiment forbids personas and paired capture artifacts"
                )
            return self
        if self.mode == "anonymous_passive":
            if (
                self.source_persona_id is not None
                or self.peer_persona_id is not None
                or self.peer_target_url is not None
                or self.prior_source_records is not None
                or self.prior_peer_records is not None
                or self.role_monotonicity is not None
                or self.capability_effect is not None
                or self.workflow_effect is not None
                or self.concurrency_effect is not None
            ):
                raise ValueError(
                    "anonymous passive one-click forbids persona identities "
                    "and paired capture artifacts"
                )
            return self
        if self.source_persona_id is None or self.peer_persona_id is None:
            raise ValueError("paired-persona one-click requires both persona identities")
        if self.source_persona_id == self.peer_persona_id:
            raise ValueError("behavioral one-click personas must be distinct")
        if self.mode == "h1_derived_artifact_capture":
            if self.completion != "behavioral_phase_only":
                raise ValueError(
                    "H1 derived artifact capture requires behavioral_phase_only completion"
                )
            if any(
                value is not None
                for value in (
                    self.prior_source_records,
                    self.prior_peer_records,
                    self.role_monotonicity,
                    self.capability_effect,
                    self.workflow_effect,
                    self.concurrency_effect,
                )
            ):
                raise ValueError(
                    "H1 derived artifact capture forbids prior and active profiles"
                )
        elif self.peer_target_url is not None:
            raise ValueError("peer target URL requires H1 derived artifact capture")
        if (self.prior_source_records is None) != (
            self.prior_peer_records is None
        ):
            raise ValueError("prior behavioral capture requires both personas")
        if self.mode == "role_monotonicity":
            if self.role_monotonicity is None:
                raise ValueError(
                    "role-monotonicity one-click requires an exact role specification"
                )
            if self.completion != "behavioral_phase_only":
                raise ValueError(
                    "role-monotonicity one-click requires behavioral_phase_only "
                    "completion"
                )
        elif self.role_monotonicity is not None:
            raise ValueError(
                "role-monotonicity specification requires role_monotonicity mode"
            )
        if self.mode == "capability_effect":
            if self.capability_effect is None:
                raise ValueError(
                    "capability-effect one-click requires an exact capability "
                    "specification"
                )
            if self.completion != "behavioral_phase_only":
                raise ValueError(
                    "capability-effect one-click requires behavioral_phase_only "
                    "completion"
                )
        elif self.capability_effect is not None:
            raise ValueError(
                "capability-effect specification requires capability_effect mode"
            )
        if self.mode == "workflow_effect":
            if self.workflow_effect is None:
                raise ValueError("workflow-effect one-click requires an exact specification")
            if self.completion != "behavioral_phase_only":
                raise ValueError(
                    "workflow-effect one-click requires behavioral_phase_only completion"
                )
        elif self.workflow_effect is not None:
            raise ValueError("workflow-effect specification requires workflow_effect mode")
        if self.mode == "concurrency_effect":
            if self.concurrency_effect is None:
                raise ValueError("concurrency-effect one-click requires an exact specification")
            if self.completion != "behavioral_phase_only":
                raise ValueError(
                    "concurrency-effect one-click requires behavioral_phase_only completion"
                )
        elif self.concurrency_effect is not None:
            raise ValueError(
                "concurrency-effect specification requires concurrency_effect mode"
            )
        return self

    @property
    def is_anonymous_passive(self) -> bool:
        return self.mode == "anonymous_passive"

    @property
    def is_h1_derived_artifact_capture(self) -> bool:
        return self.mode == "h1_derived_artifact_capture"

    @property
    def is_h1_doppler_share(self) -> bool:
        return self.mode == "h1_doppler_share"

    @property
    def is_val_s26_race(self) -> bool:
        return self.mode == "val_s26_race"

    @property
    def is_behavioral_phase_only(self) -> bool:
        return self.is_anonymous_passive or self.completion == "behavioral_phase_only"


def _bounded_behavioral_phase_summary(
    *,
    phase_status: str,
    result: Optional[Dict[str, Any]] = None,
    finding: Optional[Dict[str, Any]] = None,
    reason: Optional[str] = None,
    expected_session_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the small redacted behavioral status exposed to operators."""

    result = result if isinstance(result, dict) else {}
    finding = finding if isinstance(finding, dict) else {}
    receipt = result.get("orchestration_receipt")
    receipt = receipt if isinstance(receipt, dict) else {}
    execution = result.get("execution")
    execution = execution if isinstance(execution, dict) else {}
    observation = result.get("observation")
    observation = observation if isinstance(observation, dict) else {}
    adaptive = result.get("adaptive_execution")
    adaptive = adaptive if isinstance(adaptive, dict) else {}
    independent = result.get("independent_proof")
    independent = independent if isinstance(independent, dict) else {}
    canonical_result = _capability_effect_canonical_result(result) or (
        _workflow_effect_promotion_result(
            result, expected_session_id=expected_session_id
        )
    )

    if canonical_result:
        finding_id = (
            canonical_result.get("canonical_finding_id")
            if canonical_result.get("promotion_state") == "promoted"
            else None
        )
    else:
        finding_id = (
            finding.get("id")
            or result.get("finding_ref")
            or result.get("finding_candidate_ref")
        )
    finding_type = finding.get("type")
    if not isinstance(finding_id, str):
        finding_id = None
    if not isinstance(finding_type, str):
        finding_type = None

    def bounded_string(value: Any, *, limit: int = 512) -> Optional[str]:
        if not isinstance(value, str):
            return None
        cleaned = " ".join(value.split())
        return cleaned[:limit] or None

    cleanup_status = bounded_string(result.get("cleanup_status"), limit=64)
    if cleanup_status is None:
        cleanup_status = bounded_string(execution.get("status"), limit=64)
    if cleanup_status is None:
        result_status = bounded_string(result.get("status"), limit=64)
        if result_status in {"cleanup_failed", "aborted"}:
            cleanup_status = result_status

    cleanup_steps = execution.get(
        "cleanup_steps_completed",
        result.get("cleanup_steps_completed"),
    )
    if (
        isinstance(cleanup_steps, bool)
        or not isinstance(cleanup_steps, int)
        or cleanup_steps < 0
    ):
        cleanup_steps = None

    observation_count = observation.get("discovered_public_page_count")
    if (
        isinstance(observation_count, bool)
        or not isinstance(observation_count, int)
        or observation_count < 0
    ):
        observation_count = None

    requests_sent = execution.get("requests_sent")
    if (
        isinstance(requests_sent, bool)
        or not isinstance(requests_sent, int)
        or not 0 <= requests_sent <= 100_000
    ):
        requests_sent = None

    return {
        "status": phase_status,
        "result_status": bounded_string(result.get("status"), limit=64),
        "finding_id": bounded_string(finding_id, limit=256),
        "finding_type": bounded_string(finding_type, limit=256),
        "assessment_session_id": bounded_string(
            canonical_result.get("assessment_session_id"),
            limit=256,
        ),
        "promotion_state": bounded_string(
            canonical_result.get("promotion_state"),
            limit=64,
        ),
        "canonical_observation_id": bounded_string(
            canonical_result.get("canonical_observation_id"),
            limit=256,
        ),
        "canonical_finding_id": bounded_string(
            canonical_result.get("canonical_finding_id"),
            limit=256,
        ),
        "receipt_id": bounded_string(receipt.get("receipt_id"), limit=256),
        "receipt_state": bounded_string(receipt.get("state"), limit=64),
        "receipt_reused": (
            receipt.get("reused")
            if isinstance(receipt.get("reused"), bool)
            else None
        ),
        "cleanup_status": cleanup_status,
        "cleanup_steps_completed": cleanup_steps,
        "profile_mode": bounded_string(result.get("mode"), limit=96),
        "observation_classification": bounded_string(
            observation.get("classification"),
            limit=96,
        ),
        "observation_count": observation_count,
        "requests_sent": requests_sent,
        "adaptive_execution_status": bounded_string(
            adaptive.get("status"),
            limit=64,
        ),
        "independent_proof_status": bounded_string(
            independent.get("status"),
            limit=64,
        ),
        "reason": bounded_string(reason),
    }


def _account_research_context(
    profile: BehavioralOneClickProfile, account_profile: Any,
) -> Dict[str, str]:
    """Public references for the existing guided continuation; never credentials."""
    if not profile.is_h1_derived_artifact_capture:
        raise ValueError("h1_account_research_mode_invalid")
    return {
        "mode": profile.mode, "envelope_id": profile.envelope_id,
        "source_persona_id": profile.source_persona_id,
        "peer_persona_id": profile.peer_persona_id,
        "program_handle": account_profile.program_handle,
        "origin": account_profile.origin,
        "identity_url": account_profile.identity_url,
        "email_pointer": account_profile.email_pointer,
        "auth_mode": account_profile.auth_mode,
    }


def _bounded_h1_artifact_lineage(result: Dict[str, Any]) -> Dict[str, Any]:
    """Expose only hashed lead references from a nonexecuting H1 witness."""

    lineage = result.get("native_artifact_lineage")
    if not isinstance(lineage, dict):
        raise ValueError("H1 witness did not return artifact lineage")
    status = lineage.get("status")
    capture_ref = lineage.get("capture_ref")
    candidates = lineage.get("candidates")
    candidate_count = lineage.get("candidate_count")
    if (
        status not in {"analyzed", "skipped"}
        or not isinstance(candidates, list)
        or type(candidate_count) is not int
        or candidate_count != len(candidates)
        or candidate_count > 128
        or lineage.get("executable") is not False
        or lineage.get("finding_authority") is not False
        or lineage.get("promotion_authority") is not False
    ):
        raise ValueError("H1 witness returned invalid artifact lineage")
    if status == "analyzed":
        if (
            not isinstance(capture_ref, str)
            or re.fullmatch(r"native_ordered_capture:[0-9a-f]{64}", capture_ref) is None
        ):
            raise ValueError("H1 witness returned invalid capture reference")
    elif capture_ref is not None or candidates:
        raise ValueError("H1 witness returned an invalid skipped capture")

    public_candidates = []
    for candidate in candidates:
        if not isinstance(candidate, dict):
            raise ValueError("H1 witness returned invalid candidate")
        candidate_id = candidate.get("candidate_id")
        if (
            not isinstance(candidate_id, str)
            or re.fullmatch(r"artifact_lineage_candidate:[0-9a-f]{64}", candidate_id)
            is None
        ):
            raise ValueError("H1 witness returned invalid candidate reference")
        required_sources = candidate.get("required_source_refs")
        if required_sources is not None and (
            not isinstance(required_sources, list)
            or not required_sources
            or len(required_sources) > 4_096
            or any(
                not isinstance(ref, str)
                or re.fullmatch(r"source_ref:[0-9a-f]{64}", ref) is None
                for ref in required_sources
            )
        ):
            raise ValueError("H1 witness returned invalid source references")
        public_candidates.append({
            "candidate_id": candidate_id,
            "required_source_refs": required_sources,
        })
    return {
        "status": status,
        "capture_ref": capture_ref,
        "candidate_count": candidate_count,
        "candidates": public_candidates,
        "executable": False,
        "finding_authority": False,
        "promotion_authority": False,
    }


async def _persist_h1_native_scan_leads(
    req: ScanRequest, *, session: Any, result: Dict[str, Any],
    public_lineage: Dict[str, Any],
) -> None:
    """Bind actionable native leads to this registered, current H1 scan."""

    if public_lineage["candidate_count"] == 0:
        return

    import uuid

    from core.base.scope import canonical_origin
    from core.base.session import ScanSession
    from core.behavior.native_capture_store import (
        NativeCaptureStoreError, load_native_ordered_capture,
    )
    from core.behavior.native_scan_lead_store import (
        H1NativeScanLeadDenied, persist_h1_scan_lead_manifest,
    )

    scope_context = getattr(session, "scope_context", None)
    admission = getattr(scope_context, "h1_active_admission", None)
    receipt = result.get("orchestration_receipt")
    target_origin = canonical_origin(req.target)
    try:
        scan_uuid = uuid.UUID(session.id)
    except (AttributeError, TypeError, ValueError) as exc:
        raise H1NativeScanLeadDenied("h1_scan_lead_scan_id_invalid") from exc
    if (
        not isinstance(session, ScanSession)
        or scan_uuid.version != 4 or str(scan_uuid) != session.id
        or getattr(session, "target", None) != req.target
        or req.mode != "bug_bounty" or not isinstance(req.bounty_handle, str)
        or getattr(scope_context, "scan_id", None) != session.id
        or getattr(scope_context, "mode", None) != "bounty"
        or admission is None or admission.handle != req.bounty_handle
        or target_origin is None or admission.target_origin != target_origin.as_url()
        or admission.authorization_envelope_id != req.behavioral_one_click.envelope_id
        or not admission.allows(req.target)
        or not isinstance(receipt, dict) or receipt.get("state") != "completed"
        or receipt.get("reused") is not False
        or not isinstance(receipt.get("receipt_id"), str)
    ):
        raise H1NativeScanLeadDenied("h1_scan_lead_scan_admission_invalid")
    state = get_state()
    if await state.get_session(session.id) is not session:
        raise H1NativeScanLeadDenied("h1_scan_lead_scan_unregistered")
    persisted = await Database.instance().get_session(session.id)
    if (
        not isinstance(persisted, dict)
        or persisted.get("id") != session.id
        or persisted.get("target") != req.target
    ):
        raise H1NativeScanLeadDenied("h1_scan_lead_scan_persistence_mismatch")
    try:
        capture = load_native_ordered_capture(
            public_lineage["capture_ref"],
            expected_target_origin=admission.target_origin,
            expected_source_persona_id=req.behavioral_one_click.source_persona_id,
            expected_peer_persona_id=req.behavioral_one_click.peer_persona_id,
            expected_envelope_id=admission.authorization_envelope_id,
            expected_envelope_signature=admission.authorization_signature,
        )
    except NativeCaptureStoreError as exc:
        raise H1NativeScanLeadDenied("h1_scan_lead_capture_unavailable") from exc
    if tuple(item["candidate_id"] for item in public_lineage["candidates"]) != capture.candidate_ids:
        raise H1NativeScanLeadDenied("h1_scan_lead_candidate_mismatch")
    try:
        manifest = persist_h1_scan_lead_manifest(
            scan_id=session.id, scan_target_url=req.target,
            scan_peer_target_url=req.behavioral_one_click.peer_target_url,
            program_handle=admission.handle, review_digest=admission.review_digest,
            envelope_id=admission.authorization_envelope_id,
            envelope_signature=admission.authorization_signature,
            target_origin=admission.target_origin,
            source_persona_id=req.behavioral_one_click.source_persona_id,
            peer_persona_id=req.behavioral_one_click.peer_persona_id,
            source_session_id=capture.source_session_id,
            peer_session_id=capture.peer_session_id,
            witness_receipt_id=receipt["receipt_id"], capture=capture,
        )
    except (NativeCaptureStoreError, OSError) as exc:
        raise H1NativeScanLeadDenied("h1_scan_lead_capture_unavailable") from exc
    public_lineage["lead_manifest_digest"] = manifest.lead_manifest_digest
    for public_candidate, lead in zip(public_lineage["candidates"], manifest.leads):
        public_candidate["shape_ref"] = lead.shape_ref


def _capability_effect_canonical_result(result: Any) -> Dict[str, Any]:
    """Return a complete R5D10 canonical-result status, never a candidate."""

    if not isinstance(result, dict):
        return {}
    if result.get("kind") != "capability_effect_one_click":
        return {}
    promotion = result.get("capability_effect_promotion")
    if not isinstance(promotion, dict):
        return {}
    if (
        promotion.get("schema_version") != 1
        or promotion.get("slice") != "R5D10"
        or promotion.get("promotion_state")
        not in {"promoted", "canonical_result_inactive"}
    ):
        return {}
    for field_name in (
        "assessment_session_id",
        "canonical_observation_id",
        "canonical_finding_id",
    ):
        value = promotion.get(field_name)
        if not isinstance(value, str) or not value.strip():
            return {}
    return promotion


def _workflow_effect_promotion_result(
    result: Any, *, expected_session_id: Optional[str]
) -> Dict[str, Any]:
    """Project only a workflow status bound to this Scan's original session."""

    if (
        not isinstance(result, dict)
        or result.get("kind") != "workflow_invariant_effect_one_click"
        or not isinstance(expected_session_id, str)
        or not expected_session_id
    ):
        return {}
    promotion = result.get("workflow_effect_promotion")
    if (
        not isinstance(promotion, dict)
        or promotion.get("schema_version") != 1
        or promotion.get("slice") != "R5E9f"
        or promotion.get("assessment_session_id") != expected_session_id
        or not isinstance(promotion.get("promotion_state"), str)
        or not isinstance(promotion.get("source_receipt_id"), str)
    ):
        return {}
    source_receipt_id = promotion["source_receipt_id"]
    digest = source_receipt_id.removeprefix("behavioral-")
    if (
        not source_receipt_id.startswith("behavioral-")
        or len(digest) != 64
        or any(character not in "0123456789abcdef" for character in digest)
    ):
        return {}
    if promotion["promotion_state"] in {"promoted", "canonical_result_inactive"}:
        if any(
            not isinstance(promotion.get(name), str) or not promotion[name]
            for name in ("canonical_observation_id", "canonical_finding_id")
        ):
            return {}
    return promotion


def _record_behavioral_phase_summary(
    session: Any,
    summary: Dict[str, Any],
) -> None:
    """Attach status only to the currently active matching scan session."""

    state = get_state()
    scan_state = state.scan_state
    session_id = getattr(session, "id", None)
    if (
        not isinstance(scan_state, dict)
        or not isinstance(session_id, str)
        or scan_state.get("session_id") != session_id
    ):
        return
    scan_state["behavioral_one_click"] = summary
    session.behavioral_one_click_summary = dict(summary)


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=2048)
    modules: Optional[List[str]] = None
    force: bool = False
    mode: str = "standard"
    # Use the target's saved Foundry configuration and existing signed account
    # authority. The flag does not grant authority or authorize an unseen flow.
    account_flow: bool = False
    _account_research_context: Dict[str, str] | None = PrivateAttr(default=None)
    # Required authority binding for Wraith's high-impact capability/exfiltration
    # helpers. ``owned_lab`` mode alone grants those helpers no execution right.
    owned_lab_manifest: Optional[OwnedLabManifest] = None
    # Optional signed source of owned identities for autonomous, witness-only
    # cross-principal election. The request does not name either persona.
    authorization_envelope_id: Optional[str] = Field(
        default=None, pattern=r"^[0-9a-f]{32}$"
    )
    # A staged signup may require its own narrower signed H1 execution
    # envelope. The election envelope still binds the selected personas and
    # exact recipe; this ID alone grants no account or scan authority.
    signup_execution_envelope_id: Optional[str] = Field(
        default=None, pattern=r"^[0-9a-f]{32}$"
    )
    # A reviewed H1 scope snapshot may authorize an ordinary scan without
    # electing paired native personas or changing its execution profile.
    h1_scope_review_envelope_id: Optional[str] = Field(
        default=None, pattern=r"^[0-9a-f]{32}$"
    )
    # Optional per-scan knowledge configuration used by internal verification tools.
    # These are intentionally kept minimal and opt-in; missing config simply disables
    # the corresponding internal tools (wraith_persona_diff / wraith_oob_probe).
    personas: Optional[List[Dict[str, Any]]] = None
    oob: Optional[Dict[str, Any]] = None
    # Bug bounty scope rules. List of scope strings:
    #   "*.example.com"          — wildcard domain (matches all subdomains)
    #   "example.com/api"        — domain + path prefix
    #   "!staging.example.com"   — explicit exclusion (prefix with !)
    #   "10.0.0.0/24"            — CIDR block
    #   "/regex/"                — regex pattern (surrounded by slashes)
    # If omitted, non-bounty scans are bound to the sealed primary origin.
    # Bug-bounty scans require an explicit program scope.
    scope: Optional[List[str]] = None
    scope_strict: bool = False
    
    # Bounty Integration
    bounty_handle: Optional[str] = None
    bounty_json: Optional[Dict[str, Any]] = None

    # Researcher attribution headers, injected on EVERY outbound request (both
    # authenticated and unauthenticated) at the net-adapter choke point. This is
    # the mechanism for programs that require you to identify your traffic — e.g.
    # Whatnot mandates ``X-HackerOne-Research: <handle>`` on unauthenticated
    # probes. Send {"X-HackerOne-Research": "<your-h1-handle>"} here. Omitted =
    # no attribution header (permissive default; fine for lab targets).
    identity_headers: Optional[Dict[str, str]] = None

    # Phase 2H: program-policy enforcement.
    # ``restrictions`` is the parsed body of a ``<program>-restrictions.json``
    # file produced by ``sentinel-ingest``. When set, the engine applies the
    # corresponding ``PolicyEnforcement`` *before* scan execution — refusing
    # the scan entirely if any hard restriction has ``enforcement: block_scan``,
    # otherwise injecting banned_tools / rate limits / strict-scope into
    # ExecutionPolicy + ScopeContext.
    # Operators set this via ``pysentinel --restrictions <path>``; the CLI
    # reads the file and passes the parsed dict in the request body.
    restrictions: Optional[Dict[str, Any]] = None

    # Explicit opt-in bridge to the controlled behavioral URL phase. The
    # ordinary scan path never guesses an envelope or persona identity.
    behavioral_one_click: Optional[BehavioralOneClickProfile] = None

    @field_validator("target")
    @classmethod
    def validate_target(cls, v: str) -> str:
        v = v.strip()
        if not v:
            logger.warning("Scan start rejected: empty target")
            raise ValueError("Target cannot be empty")
        dangerous_patterns = [";", "&&", "||", "`", "$(", "\n", "\r", "|"]
        for pattern in dangerous_patterns:
            if pattern in v:
                logger.warning(f"Scan start rejected: dangerous character '{pattern}' in target: {v}")
                raise ValueError(f"Invalid character in target: {pattern}")
        
        # Validate URL format
        try:
            parsed = urlparse(v)
            if not parsed.scheme:
                logger.warning(f"Scan start rejected: missing URL scheme in target: {v}")
                raise ValueError("Invalid target URL: missing scheme (e.g., http:// or https://)")
            if parsed.scheme not in ("http", "https"):
                logger.warning(f"Scan start rejected: invalid scheme '{parsed.scheme}' in target: {v}")
                raise ValueError("Invalid target URL: scheme must be http or https")
            if not parsed.netloc:
                logger.warning(f"Scan start rejected: missing network location in target: {v}")
                raise ValueError("Invalid target URL: missing network location")
        except ValueError:
            raise
        except Exception as e:
            logger.warning(f"Scan start rejected: URL parsing error for target '{v}': {str(e)}")
            raise ValueError(f"Invalid target URL: {str(e)}")
        
        return v

    @field_validator("modules")
    @classmethod
    def validate_modules(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        if v is None:
            return v
        from core.toolkit.tools import TOOLS
        valid_tools = set(TOOLS.keys())
        invalid = [tool for tool in v if tool not in valid_tools]
        if invalid:
            raise ValueError(f"Invalid tool names: {', '.join(invalid)}")
        return v

    @field_validator("mode")
    @classmethod
    def validate_mode(cls, v: str) -> str:
        raw = str(v or "").strip().lower()
        aliases = {
            "standard": "standard",
            "bug_bounty": "bug_bounty",
            "bug-bounty": "bug_bounty",
            "bugbounty": "bug_bounty",
            "stealth": "stealth",
            "passive": "passive",
            "recon": "passive",
            "owned_lab": "owned_lab",
            "owned-lab": "owned_lab",
        }
        normalized = aliases.get(raw)
        if not normalized:
            allowed = ", ".join(
                sorted({"standard", "bug_bounty", "stealth", "passive", "owned_lab"})
            )
            raise ValueError(f"Invalid scan mode '{v}'. Allowed modes: {allowed}")
        return normalized

    @field_validator("personas")
    @classmethod
    def validate_personas(cls, v: Optional[List[Dict[str, Any]]]) -> Optional[List[Dict[str, Any]]]:
        if v is None:
            return None
        if not isinstance(v, list):
            raise ValueError("personas must be a list")
        if len(v) > 8:
            raise ValueError("personas list too large (max 8)")
        from core.identity import PrincipalIdentityBinding

        for idx, item in enumerate(v):
            if not isinstance(item, dict):
                raise ValueError(f"personas[{idx}] must be an object")
            name = item.get("name")
            if name is not None and (not isinstance(name, str) or not name.strip()):
                raise ValueError(f"personas[{idx}].name must be a non-empty string")
            if item.get("identity_binding") is not None:
                try:
                    PrincipalIdentityBinding.from_mapping(item["identity_binding"])
                except ValueError as exc:
                    raise ValueError(f"personas[{idx}]: {exc}") from exc
        return v
    @field_validator("oob")
    @classmethod
    def validate_oob(cls, v: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if v is None:
            return None
        if not isinstance(v, dict):
            raise ValueError("oob must be an object")
        base_domain = v.get("base_domain")
        if base_domain is not None and (not isinstance(base_domain, str) or not base_domain.strip()):
            raise ValueError("oob.base_domain must be a non-empty string when provided")
        provider = v.get("provider")
        if provider is not None and not isinstance(provider, str):
            raise ValueError("oob.provider must be a string when provided")
        return v

    @field_validator("scope")
    @classmethod
    def validate_scope(cls, v: Optional[List[str]]) -> Optional[List[str]]:
        if v is None:
            return None
        if not isinstance(v, list):
            raise ValueError("scope must be a list of strings")
        if len(v) > 256:
            raise ValueError("scope list too large (max 256 entries)")
        cleaned: List[str] = []
        for idx, entry in enumerate(v):
            if not isinstance(entry, str):
                raise ValueError(f"scope[{idx}] must be a string")
            entry = entry.strip()
            if not entry or entry.startswith("#"):
                continue  # silently drop blank lines / comments
            cleaned.append(entry)
        return cleaned or None

    @model_validator(mode="after")
    def validate_behavioral_one_click_mode(self) -> "ScanRequest":
        if self.account_flow and (
            self.mode != "bug_bounty" or self.bounty_json is not None
            or self.personas or self.behavioral_one_click is not None
            or self.authorization_envelope_id is not None
            or self.signup_execution_envelope_id is not None
            or self.h1_scope_review_envelope_id is not None
        ):
            raise ValueError(
                "Foundry account flow requires bug_bounty mode and cannot share "
                "explicit personas, normalized scope JSON, or another account profile"
            )
        if self.bounty_handle and self.bounty_json:
            raise ValueError("Choose a HackerOne handle or normalized scope JSON, not both")
        if self.bounty_json is not None:
            if "data" in self.bounty_json and "in_scope" not in self.bounty_json:
                raise ValueError(
                    "Raw HackerOne API JSON is unsupported; use the program handle "
                    "or normalized scope JSON with handle, in_scope, and out_of_scope"
                )
            handle = self.bounty_json.get("handle")
            if not isinstance(handle, str) or not handle.strip():
                raise ValueError("Normalized HackerOne scope requires a program handle")
            for category in ("in_scope", "out_of_scope"):
                assets = self.bounty_json.get(category)
                if not isinstance(assets, list):
                    raise ValueError(f"Normalized HackerOne scope requires a {category} list")
                for index, asset in enumerate(assets):
                    if not isinstance(asset, dict):
                        raise ValueError(f"{category}[{index}] must be an asset object")
                    if not isinstance(asset.get("asset_identifier"), str) or not asset["asset_identifier"].strip():
                        raise ValueError(f"{category}[{index}] requires asset_identifier")
                    if not isinstance(asset.get("asset_type"), str) or not asset["asset_type"].strip():
                        raise ValueError(f"{category}[{index}] requires asset_type")
                    if "eligible_for_bounty" in asset and type(asset["eligible_for_bounty"]) is not bool:
                        raise ValueError(f"{category}[{index}] has invalid eligible_for_bounty")
                    if "eligible_for_submission" in asset and (
                        type(asset["eligible_for_submission"]) is not bool
                        or asset["eligible_for_submission"] != (category == "in_scope")
                    ):
                        raise ValueError(f"{category}[{index}] conflicts with eligible_for_submission")
                    if "instruction" in asset and asset["instruction"] is not None and not isinstance(asset["instruction"], str):
                        raise ValueError(f"{category}[{index}] has invalid instruction")
        if self.h1_scope_review_envelope_id is not None:
            if not (self.bounty_handle or self.bounty_json):
                raise ValueError("H1 scope review requires a HackerOne scope source")
            if self.behavioral_one_click is not None or self.authorization_envelope_id is not None:
                raise ValueError("H1 scope review envelope is for ordinary scans only")
        if self.behavioral_one_click is not None and self.mode != "bug_bounty":
            raise ValueError(
                "behavioral_one_click requires bug_bounty scan mode"
            )
        if (
            self.behavioral_one_click is not None
            and self.behavioral_one_click.is_h1_derived_artifact_capture
            and not self.bounty_handle
        ):
            raise ValueError("H1 derived artifact capture requires a live program handle")
        if (
            self.behavioral_one_click is not None
            and self.behavioral_one_click.is_h1_doppler_share
        ):
            from core.server.routers import h1_doppler_share_trial as trial

            if self.target != trial.HOME or self.bounty_handle != "doppler":
                raise ValueError("H1 Share experiment requires exact Doppler target and live handle")
        if (
            self.behavioral_one_click is not None
            and self.behavioral_one_click.is_val_s26_race
        ):
            from core.server.routers import anonymous_one_use as val

            if (
                self.target != val._CREATE_URL
                or self.bounty_handle is not None
                or self.bounty_json is not None
                or self.scope != [val.VAL_ORIGIN]
            ):
                raise ValueError("VAL S26 race requires exact owned target and origin scope")
        if self.authorization_envelope_id is not None:
            if self.mode not in {"bug_bounty", "owned_lab"}:
                raise ValueError(
                    "autonomous cross-principal election requires bug_bounty or owned_lab mode"
                )
            if self.behavioral_one_click is not None or self.personas:
                raise ValueError(
                    "autonomous election cannot share a scan with explicit persona profiles"
                )
        elif self.signup_execution_envelope_id is not None:
            raise ValueError(
                "signup execution envelope requires autonomous election"
            )
        return self


def _should_run_active_verification(mode: str, *, passive_only: bool) -> bool:
    """Keep owned-lab proof traffic on the same explicit phase as bounty verification."""

    normalized = str(mode or "").strip().lower()
    return normalized in {"bug_bounty", "bounty", "owned_lab"} and not passive_only


def _behavioral_scan_scope_authorizer(session: Any):
    """Intersect the live scan registry with its structured H1 snapshot."""

    scope_context = getattr(session, "scope_context", None)
    if scope_context is None:
        return None
    from core.base.scope import ScopeDecision
    from core.net.egress import scope_context_authorizer

    h1_path_scope = getattr(session, "h1_path_scope", None)
    if h1_path_scope is not None:
        from core.net.egress import same_origin_authorizer

        target_origin = same_origin_authorizer(session.target)

        def authorize_path(url: str) -> bool:
            try:
                return target_origin(url) and h1_path_scope.resolve(url).allowed
            except Exception:
                return False

        return authorize_path

    scan_authorizer = scope_context_authorizer(scope_context)
    h1_registry = getattr(session, "h1_scope_registry", None)
    if h1_registry is None:
        return scan_authorizer

    def authorize(url: str) -> bool:
        try:
            return (
                scan_authorizer(url)
                and h1_registry.resolve(url).verdict == ScopeDecision.ALLOW
            )
        except Exception:
            return False

    return authorize


def _resolve_business_logic_proof_mode(
    req: ScanRequest,
    *,
    environment_limit: Optional[str] = None,
) -> str:
    """Resolve the business-logic posture without granting ambient authority."""
    resolved = ProofMode.for_scan_mode(
        req.mode,
        environment_limit=environment_limit,
    )
    if req.mode == "bug_bounty" and resolved == ProofMode.LAB:
        raise RuntimeError("refusing bug_bounty business logic in LAB proof mode")
    return resolved


async def _run_anonymous_passive_one_click_phase(
    req: ScanRequest,
    *,
    session: Any,
) -> Dict[str, Any]:
    """Execute the envelope-gated anonymous GET-only observation boundary."""

    profile = req.behavioral_one_click
    if profile is None or not profile.is_anonymous_passive:
        raise HTTPException(status_code=409, detail="anonymous passive profile is required")
    scope_context = getattr(session, "scope_context", None)
    if scope_context is None:
        raise HTTPException(status_code=409, detail="scan scope context is unavailable")

    from core.behavior.passive_visibility import (
        AnonymousPassiveVisibilityBoundary,
        PassiveHTTPResponse,
        PassiveVisibilityConfig,
        PassiveVisibilityDenied,
    )
    from core.foundry.authorization import get_envelope
    from core.net.adapter import SentinelHTTPClient
    from core.net.http_factory import create_async_client

    rate = scope_context.policy.max_rps_per_host
    if type(rate) not in (int, float) or rate <= 0:
        raise HTTPException(status_code=409, detail="passive_visibility_rate_limit_invalid")

    envelope = get_envelope(profile.envelope_id)
    if envelope is None:
        raise HTTPException(
            status_code=404,
            detail=f"envelope {profile.envelope_id!r} not found",
        )
    if envelope.h1_capture_urls_by_origin_and_persona:
        raise HTTPException(
            status_code=409, detail="H1 capture URL binding requires H1 leads mode",
        )

    scan_authorizer = _behavioral_scan_scope_authorizer(session)
    config = PassiveVisibilityConfig()
    last_request_started: float | None = None
    transport_requests_sent = 0

    async def fetch(url: str) -> PassiveHTTPResponse:
        nonlocal last_request_started, transport_requests_sent
        underlying = create_async_client(follow_redirects=False)
        client = SentinelHTTPClient(scope_context, underlying_client=underlying)
        if scan_authorizer is not None:
            client.broker.authorize = scan_authorizer
        current_url = url
        request_count = 0
        try:
            for hop in range(6):
                if transport_requests_sent >= config.max_total_requests:
                    raise PassiveVisibilityDenied("passive_visibility_request_budget_exhausted")
                # Link collection and redirects are sequential. Honor the
                # per-host policy for each actual transport request.
                if last_request_started is not None:
                    await asyncio.sleep(max(0.0, last_request_started + 1.0 / rate - time.monotonic()))
                last_request_started = time.monotonic()
                transport_requests_sent += 1
                request_count += 1
                response = await client.get(
                    current_url,
                    headers={
                        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
                        "Cache-Control": "no-cache",
                    },
                )
                location = response.headers.get("location")
                if response.status_code in {301, 302, 303, 307, 308} and location:
                    if hop == 5:
                        raise PassiveVisibilityDenied("passive_visibility_redirect_limit_reached")
                    destination = urljoin(current_url, location)
                    if scan_authorizer is None or not scan_authorizer(destination):
                        raise PassiveVisibilityDenied("passive_visibility_redirect_out_of_scope")
                    current_url = destination
                    continue
                return PassiveHTTPResponse(
                    status=response.status_code,
                    headers={key.lower(): value for key, value in response.headers.items()},
                    body=response.text,
                    final_url=current_url,
                    request_count=request_count,
                )
            raise PassiveVisibilityDenied("passive_visibility_redirect_limit_reached")
        finally:
            await client.aclose()

    try:
        return await AnonymousPassiveVisibilityBoundary(
            target_url=req.target,
            authorization=envelope,
            fetch=fetch,
            config=config,
            admit_url=(
                scan_authorizer
                if getattr(session, "h1_path_scope", None) is not None
                else None
            ),
        ).observe()
    except PassiveVisibilityDenied as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


def _completed_behavioral_provenance_root(outcome: Dict[str, Any]) -> str:
    """Select the receipt's canonical proof root without trusting response data."""

    def valid_root(value: Any) -> bool:
        return (
            isinstance(value, str)
            and len(value) == 64
            and all(character in "0123456789abcdef" for character in value)
        )

    execution = outcome.get("execution")
    for candidate in (
        outcome.get("provenance_root"),
        execution.get("provenance_root") if isinstance(execution, dict) else None,
    ):
        if valid_root(candidate):
            return candidate

    roots = set()

    def collect(value: Any) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if key == "provenance_root" and valid_root(item):
                    roots.add(item)
                else:
                    collect(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                collect(item)

    collect(outcome)
    if len(roots) != 1:
        raise ValueError("completed behavioral receipt has no unambiguous proof root")
    return roots.pop()


async def _route_completed_behavioral_finding(
    req: ScanRequest,
    *,
    session: Any,
    result: Dict[str, Any],
    finding: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """Relay one terminal proof through the canonical evidence funnel."""

    profile = req.behavioral_one_click
    session_id = getattr(session, "id", None)
    if (
        profile is None
        or profile.is_anonymous_passive
        or profile.source_persona_id is None
        or profile.peer_persona_id is None
        or not isinstance(session_id, str)
        or not session_id
    ):
        raise ValueError("behavioral proof requires an exact paired scan session")

    receipt_summary = result.get("orchestration_receipt")
    if not isinstance(receipt_summary, dict):
        if result.get("kind") in {
            "graph_bound_prerequisite_execution",
            "role_protected_effect_execution",
        }:
            raise ValueError(
                "specialized behavioral finding requires a durable "
                "orchestration receipt"
            )
        return None

    from core.base.task_router import CompletedBehavioralProof, TaskRouter
    from core.behavior.receipts import (
        COMPLETED,
        BehavioralReceiptStore,
        ReceiptStoreError,
        redacted_receipt_context,
    )

    receipt_id = receipt_summary.get("receipt_id")
    if receipt_summary.get("state") != COMPLETED or not isinstance(receipt_id, str):
        raise ValueError("behavioral finding requires a completed orchestration receipt")
    fingerprint = receipt_id.removeprefix("behavioral-")
    try:
        receipt = BehavioralReceiptStore().load(fingerprint)
    except (OSError, ReceiptStoreError) as exc:
        raise ValueError("completed behavioral receipt could not be loaded") from exc
    if (
        receipt is None
        or receipt.receipt_id != receipt_id
        or receipt.state != COMPLETED
        or not isinstance(receipt.outcome, dict)
    ):
        raise ValueError("behavioral finding receipt is not durably completed")
    target = urlparse(req.target)
    expected_context = redacted_receipt_context(
        target_origin=f"{target.scheme}://{target.netloc}",
        envelope_id=profile.envelope_id,
        source_persona_id=profile.source_persona_id,
        peer_persona_id=profile.peer_persona_id,
    )
    if receipt.context != expected_context:
        raise ValueError(
            "behavioral finding receipt context does not match exact scan request"
        )
    if result.get("kind") != receipt.outcome.get("kind"):
        raise ValueError(
            "behavioral finding result kind does not match completed receipt"
        )
    if (
        receipt.outcome.get("finding_confirmed") is not True
        and receipt.outcome.get("oracle_verdict") != "confirmed"
    ):
        raise ValueError("behavioral finding receipt is not oracle-confirmed")
    if receipt.outcome.get("kind") == "graph_bound_prerequisite_execution":
        from core.behavior.prerequisite_one_click import (
            GraphBoundPrerequisiteFindingCandidate,
        )

        expected_finding = (
            GraphBoundPrerequisiteFindingCandidate.from_completed_outcome(
                receipt.outcome
            ).to_finding()
        )
        if finding != expected_finding:
            raise ValueError(
                "graph-bound finding does not match its completed receipt"
            )
        finding = expected_finding
    if receipt.outcome.get("kind") == "role_protected_effect_execution":
        from core.behavior.role_monotonicity_one_click import (
            RoleMonotonicityFindingCandidate,
        )

        expected_finding = (
            RoleMonotonicityFindingCandidate.from_completed_outcome(
                receipt.outcome
            ).to_finding()
        )
        if finding != expected_finding:
            raise ValueError(
                "role monotonicity finding does not match its completed receipt"
            )
        finding = expected_finding
    proof = CompletedBehavioralProof(
        receipt_id=receipt.receipt_id,
        provenance_root=_completed_behavioral_provenance_root(receipt.outcome),
    )

    from core.behavior.normalize import stable_hash
    from core.foundry.authorization import get_envelope
    from core.foundry.identity_adapter import identity_from_vault_persona
    from core.foundry.vault import PersonaVault
    from core.identity import CredentialFreshness, scanner_evidence_context

    envelope = get_envelope(profile.envelope_id)
    persona = PersonaVault().get_persona(profile.source_persona_id)
    if envelope is None or persona is None:
        raise ValueError("behavioral proof identity source is unavailable")
    knowledge = getattr(session, "knowledge", {})
    knowledge = knowledge if isinstance(knowledge, dict) else {}
    reset_epoch = knowledge.get("target_reset_epoch", 0)
    if isinstance(reset_epoch, bool) or not isinstance(reset_epoch, int):
        reset_epoch = 0
    identity = identity_from_vault_persona(
        envelope,
        persona,
        session_id=session_id,
        target_origin=req.target,
        target_reset_epoch=reset_epoch,
        world_id=persona.persona_id,
        target_actor_id="actor:unresolved",
        tenant_id="tenant:unresolved",
        credential_epoch=0,
        credential_freshness=CredentialFreshness.UNKNOWN,
        resource_id=stable_hash("resource", req.target),
        representation_id=stable_hash(
            "representation",
            {"kind": "completed_behavioral_receipt", "receipt_id": receipt.receipt_id},
        ),
    )
    operation = scanner_evidence_context(
        session_id=session_id,
        authorization_envelope_id=identity.authorization_envelope_id,
        authorization_envelope_ref=identity.authorization_envelope_ref,
        target=req.target,
        tool_name="behavioral_proof",
        exec_id=receipt.receipt_id,
        exit_code=0,
        world_id=persona.persona_id,
    )
    routed = await TaskRouter.instance().handle_tool_output(
        tool_name="behavioral_proof",
        stdout=json.dumps(
            {
                "schema_version": 1,
                "receipt_id": receipt.receipt_id,
                "state": receipt.state,
                "outcome": receipt.outcome,
            },
            sort_keys=True,
            separators=(",", ":"),
        ),
        stderr="",
        rc=0,
        metadata={
            "target": req.target,
            "session_id": session_id,
            "args": [receipt.receipt_id],
        },
        identity=identity,
        operation_family=operation.operation_family,
        operation_instance=operation.operation_instance,
        scanner_findings=(finding,),
        completed_behavioral_proof=proof,
    )
    canonical_findings = routed.get("findings")
    if not isinstance(canonical_findings, list) or len(canonical_findings) != 1:
        raise ValueError("completed behavioral proof did not yield exactly one finding")
    return canonical_findings[0]


def _behavioral_result_finding(
    result: Dict[str, Any],
) -> Optional[Dict[str, Any]]:
    """Restore a public native result's finding without inventing authority."""

    finding = result.get("finding")
    if (
        not isinstance(finding, dict)
        and result.get("kind") == "fresh_omission_confirmation"
        and result.get("finding_authority") is True
    ):
        from core.behavior.omission_confirmation import (
            OmissionCapabilityFinding,
        )

        try:
            finding = OmissionCapabilityFinding(
                finding_id=result.get("finding_ref"),
                confirmation_id=result.get("confirmation_id"),
                experiment_id=result.get("experiment_id"),
                terminal_operation_id=result.get("terminal_operation_id"),
                lifecycle_id=result.get("lifecycle_id"),
                provenance_root=result.get("provenance_root"),
            ).to_finding()
        except (TypeError, ValueError) as exc:
            raise SentinelError(
                ErrorCode.SCAN_INITIALIZATION_ERROR,
                "Cached behavioral finding failed validation",
                details={"phase": "behavioral_one_click"},
            ) from exc
    if (
        not isinstance(finding, dict)
        and result.get("kind") == "graph_bound_prerequisite_execution"
        and result.get("finding_confirmed") is True
    ):
        from core.behavior.prerequisite_one_click import (
            GraphBoundPrerequisiteFindingCandidate,
        )

        try:
            finding = (
                GraphBoundPrerequisiteFindingCandidate.from_completed_outcome(
                    result
                ).to_finding()
            )
        except (TypeError, ValueError, RuntimeError) as exc:
            raise SentinelError(
                ErrorCode.SCAN_INITIALIZATION_ERROR,
                "Cached graph-bound behavioral finding failed validation",
                details={"phase": "behavioral_one_click"},
            ) from exc
    if (
        not isinstance(finding, dict)
        and result.get("kind") == "role_protected_effect_execution"
        and result.get("finding_confirmed") is True
    ):
        from core.behavior.role_monotonicity_one_click import (
            RoleMonotonicityFindingCandidate,
        )

        try:
            finding = (
                RoleMonotonicityFindingCandidate.from_completed_outcome(
                    result
                ).to_finding()
            )
        except (TypeError, ValueError, RuntimeError) as exc:
            raise SentinelError(
                ErrorCode.SCAN_INITIALIZATION_ERROR,
                "Cached role-monotonicity finding failed validation",
                details={"phase": "behavioral_one_click"},
            ) from exc
    return finding if isinstance(finding, dict) else None


async def _handoff_ordinary_orchestration_result(
    req: ScanRequest,
    *,
    session: Any,
    family: Any,
    result: Dict[str, Any],
) -> Any:
    """Route one confirmed native result and call the existing R7 resolver."""

    from core.server.ordinary_orchestration import (
        OrdinaryClickFamily,
        resolve_submission_candidate_handoff,
    )

    finding = _behavioral_result_finding(result)
    if isinstance(finding, dict):
        canonical_finding = await _route_completed_behavioral_finding(
            req,
            session=session,
            result=result,
            finding=finding,
        )
        if canonical_finding is not None:
            finding = canonical_finding
        await session.findings.add_finding_async(finding, persist=True)
        finding_id = finding.get("id")
        if not isinstance(finding_id, str) or not finding_id:
            raise ValueError("confirmed behavioral finding has no canonical id")
        session.log(
            "[behavior] Added the confirmed behavioral finding to this scan "
            f"session ({finding_id})."
        )
        return resolve_submission_candidate_handoff(
            session_id=session.id,
            finding_id=finding_id,
        )

    canonical_result = _capability_effect_canonical_result(result)
    if (
        family is OrdinaryClickFamily.D
        and canonical_result.get("promotion_state") == "promoted"
    ):
        return resolve_submission_candidate_handoff(
            session_id=canonical_result["assessment_session_id"],
            finding_id=canonical_result["canonical_finding_id"],
        )
    return None


def _accountless_scan_result(
    *, kind: str, mode: str, status: str, receipt_id: str,
    receipt_state: str, request_count: Optional[int],
    classification: Optional[str] = None,
    effect_state: Optional[str] = None,
    owned_state_possible: Optional[bool] = None,
) -> Dict[str, Any]:
    """Keep only receipt-bound, content-free fields in scan results."""

    result: Dict[str, Any] = {
        "kind": kind,
        "mode": mode,
        "status": status,
        "finding": None,
        "finding_confirmed": False,
        "finding_authority": False,
        "promotion_authority": False,
        "cleanup_verified": False,
        "observation": {"classification": classification or status},
        "orchestration_receipt": {
            "receipt_id": receipt_id,
            "state": receipt_state,
        },
    }
    if request_count is not None:
        result["execution"] = {"requests_sent": request_count}
    if effect_state is not None:
        result["effect_state"] = effect_state
    if owned_state_possible is not None:
        result["orphaned_owned_state_possible"] = owned_state_possible
    return result


async def _run_h1_doppler_share_one_click_phase(
    req: ScanRequest, *, session: Any,
) -> Dict[str, Any]:
    """Use the server-owned scan and current H1 admission for one Share trial."""

    from core.server.routers import h1_doppler_share_trial as trial
    from core.server.routers.h1_doppler_share_scan import (
        run_h1_doppler_share_scan_attempt,
    )

    profile = req.behavioral_one_click
    scope_context = getattr(session, "scope_context", None)
    admission = getattr(scope_context, "h1_active_admission", None)
    scan_authorizer = _behavioral_scan_scope_authorizer(session)
    identity_headers = getattr(scope_context, "identity_headers", {})
    required_header = getattr(scope_context, "h1_required_per_request_header", None)
    required_header_present = (
        required_header is None
        or (
            isinstance(required_header, str)
            and isinstance(identity_headers, dict)
            and any(
                isinstance(name, str)
                and name.casefold() == required_header.casefold()
                and isinstance(value, str) and bool(value.strip())
                for name, value in identity_headers.items()
            )
        )
    )
    if (
        profile is None or not profile.is_h1_doppler_share
        or req.target != trial.HOME or req.bounty_handle != "doppler"
        or getattr(session, "target", None) != req.target
        or getattr(scope_context, "scan_id", None) != session.id
        or admission is None or admission.handle != "doppler"
        or admission.target_origin != trial.ORIGIN
        or admission.authorization_envelope_id != profile.envelope_id
        or not required_header_present
        or scan_authorizer is None
        or not all(
            admission.allows(url) and scan_authorizer(url)
            for url in (trial.HOME, trial.SEND)
        )
    ):
        raise HTTPException(status_code=409, detail="h1_share_scan_admission_unavailable")

    raw = await run_h1_doppler_share_scan_attempt(
        session=session, envelope_id=profile.envelope_id,
        scan_scope_filter=scan_authorizer,
    )
    if not isinstance(raw, dict):
        raise HTTPException(status_code=409, detail="h1_share_scan_result_invalid")
    status = raw.get("status")
    receipt = raw.get("orchestration_receipt")
    count = raw.get("application_request_count")
    effect_state = raw.get("effect_state")
    owned_state_possible = raw.get("orphaned_owned_state_possible")
    if (
        raw.get("kind") != "h1_doppler_share_scan_attempt"
        or raw.get("mode") != "h1_doppler_share"
        or status not in {
            "paired_read_denied_observed",
            "concurrent_double_read_candidate_cleanup_unverified",
            "aborted",
        }
        or raw.get("finding") is not None
        or raw.get("finding_confirmed") is not False
        or raw.get("finding_authority") is not False
        or raw.get("promotion_authority") is not False
        or raw.get("cleanup_verified") is not False
        or not isinstance(receipt, dict)
        or not isinstance(receipt.get("receipt_id"), str)
        or re.fullmatch(r"behavioral-[0-9a-f]{64}", receipt["receipt_id"]) is None
        or not (
            (status != "aborted" and effect_state == "completed"
             and receipt.get("state") == "completed")
            or (status == "aborted" and effect_state == "aborted"
                and receipt.get("state") == "aborted")
            or (status == "aborted" and effect_state == "not_started"
                and receipt.get("state") in {"completed", "aborted"}
                and raw.get("source_create_receipt_id") == receipt["receipt_id"])
            or (status == "aborted" and effect_state == "unsettled"
                and receipt.get("state") == "completed"
                and raw.get("source_create_receipt_id") == receipt["receipt_id"]
                and count is None)
        )
        or type(owned_state_possible) is not bool
        or (receipt.get("state") == "completed" and owned_state_possible is not True)
        or (status != "aborted" and count != 6)
        or (effect_state == "not_started" and receipt.get("state") == "completed"
            and count != 2)
        or (
            count is not None
            and (type(count) is not int or not 0 <= count <= 6)
        )
    ):
        raise HTTPException(status_code=409, detail="h1_share_scan_result_invalid")
    return _accountless_scan_result(
        kind="h1_doppler_share_scan_attempt", mode="h1_doppler_share",
        status=status, receipt_id=receipt["receipt_id"],
        receipt_state=receipt["state"], request_count=count,
        effect_state=effect_state, owned_state_possible=owned_state_possible,
    )


async def _run_val_s26_race_one_click_phase(
    req: ScanRequest, *, session: Any,
) -> Dict[str, Any]:
    """Enter the owned HTTP lab through its mounted bounded race route."""

    from core.server.routers import anonymous_one_use as val

    profile = req.behavioral_one_click
    scope_context = getattr(session, "scope_context", None)
    registry = getattr(scope_context, "registry", None)
    scan_authorizer = _behavioral_scan_scope_authorizer(session)
    if (
        profile is None or not profile.is_val_s26_race
        or req.target != val._CREATE_URL
        or getattr(session, "target", None) != req.target
        or getattr(scope_context, "scan_id", None) != session.id
        or req.bounty_handle is not None or req.bounty_json is not None
        or registry is None or not registry.permits_unrestricted_origin(req.target)
        or scan_authorizer is None or not scan_authorizer(req.target)
    ):
        raise HTTPException(status_code=409, detail="val_s26_race_scan_admission_unavailable")
    observed = await val.run_val_s26_race(
        val.RunValAnonymousOneUseRequest(
            envelope_id=profile.envelope_id,
            reviewed_profile_ref=val._RACE_PROFILE_REF,
            target_origin=val.VAL_ORIGIN,
        ),
        _=True,
    )
    if (
        not isinstance(observed, dict)
        or observed.get("kind") != "anonymous_one_use_race_experiment"
        or observed.get("reviewed_profile_ref") != val._RACE_PROFILE_REF
        or observed.get("verdict") not in {
            "one_use_honored_under_overlap",
            "concurrent_double_reveal_observed_cleanup_unverified",
        }
        or observed.get("request_count") != 5
        or observed.get("overlap_arrivals_bound") is not True
        or observed.get("cleanup_verified") is not False
        or observed.get("finding_authority") is not False
        or observed.get("promotion_authority") is not False
        or not isinstance(observed.get("receipt_id"), str)
        or re.fullmatch(r"behavioral-[0-9a-f]{64}", observed["receipt_id"]) is None
    ):
        raise HTTPException(status_code=409, detail="val_s26_race_scan_result_invalid")
    return _accountless_scan_result(
        kind="anonymous_one_use_race_experiment", mode="val_s26_race",
        status="observed", receipt_id=observed["receipt_id"],
        receipt_state="completed", request_count=5,
        classification=observed["verdict"],
    )


async def _run_behavioral_one_click_phase(
    req: ScanRequest,
    *,
    session: Any,
) -> Optional[Dict[str, Any]]:
    """Run the exact Foundry URL boundary before ordinary scan traffic."""

    profile = req.behavioral_one_click
    if profile is None:
        return None

    ordinary_orchestration_config = None
    if (
        not profile.is_anonymous_passive
        and not profile.is_h1_derived_artifact_capture
        and not profile.is_h1_doppler_share
        and not profile.is_val_s26_race
    ):
        from core.server.ordinary_orchestration import (
            OrdinaryClickOrchestrationConfig,
        )

        ordinary_orchestration_config = (
            OrdinaryClickOrchestrationConfig.from_environment()
        )
    ordinary_orchestration_enabled = bool(
        ordinary_orchestration_config is not None
        and ordinary_orchestration_config.enabled
    )
    workflow_promotion_status: Dict[str, Any] = {}
    _record_behavioral_phase_summary(
        session,
        _bounded_behavioral_phase_summary(
            phase_status=(
                "observing" if ordinary_orchestration_enabled else "running"
            )
        ),
    )

    if profile.is_anonymous_passive:
        session.log(
            "[behavior] Running an envelope-gated anonymous passive capture; "
            "adaptive execution and ordinary scan tools are disabled."
        )
    else:
        session.log(
            "[behavior] Running the pre-authorized one-click URL phase before "
            "ordinary scan traffic."
        )
    try:
        if profile.is_h1_doppler_share:
            result = await _run_h1_doppler_share_one_click_phase(
                req, session=session,
            )
        elif profile.is_val_s26_race:
            result = await _run_val_s26_race_one_click_phase(
                req, session=session,
            )
        elif profile.is_anonymous_passive:
            result = await _run_anonymous_passive_one_click_phase(
                req,
                session=session,
            )
        else:
            from core.server.routers.foundry import (
                RunBehavioralAuthorizationFromURLRequest,
                run_behavioral_authorization_from_url_endpoint,
            )

            foundry_request = RunBehavioralAuthorizationFromURLRequest(
                target_url=req.target,
                envelope_id=profile.envelope_id,
                source_persona_id=profile.source_persona_id,
                peer_persona_id=profile.peer_persona_id,
                peer_target_url=profile.peer_target_url,
                witness_only=profile.is_h1_derived_artifact_capture,
                h1_program_handle=(
                    req.bounty_handle
                    if profile.is_h1_derived_artifact_capture else None
                ),
                prior_source_records=profile.prior_source_records,
                prior_peer_records=profile.prior_peer_records,
                role_monotonicity=profile.role_monotonicity,
                capability_effect=profile.capability_effect,
                workflow_effect=profile.workflow_effect,
                concurrency_effect=profile.concurrency_effect,
            )
            foundry_request._assessment_session_id = session.id
            if profile.is_h1_derived_artifact_capture:
                foundry_request._scan_attempt_id = hashlib.sha256(
                    f"h1_native_capture_scan:{session.id}".encode("utf-8")
                ).hexdigest()[:32]
            foundry_request._scan_scope_filter = (
                _behavioral_scan_scope_authorizer(session)
            )
            if req.account_flow and profile.is_h1_derived_artifact_capture:
                expected_sessions = session.knowledge.get("account_research_native_sessions")
                if (
                    not isinstance(expected_sessions, dict)
                    or set(expected_sessions) != {profile.source_persona_id, profile.peer_persona_id}
                    or not all(isinstance(value, str) and value for value in expected_sessions.values())
                    or len(set(expected_sessions.values())) != 2
                ):
                    raise ValueError("h1_account_research_sessions_unavailable")
                foundry_request._expected_native_session_ids = dict(expected_sessions)
            if ordinary_orchestration_enabled:
                from core.server.ordinary_orchestration import (
                    OrdinaryClickFamily,
                    run_ordinary_click_orchestration,
                )

                def observe_state(state: Any) -> None:
                    _record_behavioral_phase_summary(
                        session,
                        _bounded_behavioral_phase_summary(
                            phase_status=state.value,
                        ),
                    )

                async def handle_result(
                    family: Any,
                    native_result: Any,
                ) -> Any:
                    native_value = dict(native_result)
                    if (
                        family is OrdinaryClickFamily.D
                        and profile.workflow_effect is not None
                        and native_value.get("kind")
                        == "workflow_invariant_effect_one_click"
                        and "workflow_effect_promotion" in native_value
                    ):
                        promotion = _workflow_effect_promotion_result(
                            native_value, expected_session_id=session.id
                        )
                        if not promotion:
                            raise SentinelError(
                                ErrorCode.AUTH_PERMISSION_DENIED,
                                "Workflow promotion did not match this scan session",
                                details={"phase": "behavioral_one_click"},
                            )
                        workflow_promotion_status.update(promotion)
                    return await _handoff_ordinary_orchestration_result(
                        req,
                        session=session,
                        family=family,
                        result=native_value,
                    )

                orchestration = await run_ordinary_click_orchestration(
                    foundry_request,
                    assessment_session_id=session.id,
                    handle_result=handle_result,
                    observe_state=observe_state,
                    config=ordinary_orchestration_config,
                )
                result = orchestration.to_dict()
            else:
                result = await run_behavioral_authorization_from_url_endpoint(
                    foundry_request,
                    _=True,
                )
    except HTTPException as exc:
        phase_status = "incomplete"
        if ordinary_orchestration_enabled:
            if exc.status_code in {401, 403, 404, 409}:
                phase_status = "blocked"
        else:
            phase_status = (
                "refused"
                if exc.status_code in {401, 403, 404, 409}
                else "failed"
            )
        _record_behavioral_phase_summary(
            session,
            _bounded_behavioral_phase_summary(
                phase_status=phase_status,
                reason=str(exc.detail),
            ),
        )
        error_code = (
            ErrorCode.AUTH_PERMISSION_DENIED
            if exc.status_code in {401, 403, 404, 409}
            else ErrorCode.SCAN_INITIALIZATION_ERROR
        )
        raise SentinelError(
            error_code,
            "Behavioral one-click phase was refused before ordinary scan traffic",
            details={
                "phase": "behavioral_one_click",
                "status_code": exc.status_code,
                "reason": str(exc.detail)[:512],
            },
        ) from exc
    except asyncio.CancelledError:
        _record_behavioral_phase_summary(
            session,
            _bounded_behavioral_phase_summary(
                phase_status=(
                    "incomplete" if ordinary_orchestration_enabled else "aborted"
                ),
                reason="scan cancelled during behavioral execution",
            ),
        )
        raise
    except Exception:
        _record_behavioral_phase_summary(
            session,
            _bounded_behavioral_phase_summary(
                phase_status=(
                    "incomplete" if ordinary_orchestration_enabled else "failed"
                ),
                reason="unexpected behavioral orchestration failure",
            ),
        )
        raise

    if not isinstance(result, dict):
        _record_behavioral_phase_summary(
            session,
            _bounded_behavioral_phase_summary(
                phase_status=(
                    "incomplete" if ordinary_orchestration_enabled else "failed"
                ),
                reason="behavioral phase returned an invalid result",
            ),
        )
        raise SentinelError(
            ErrorCode.SCAN_INITIALIZATION_ERROR,
            "Behavioral one-click phase returned an invalid result",
            details={"phase": "behavioral_one_click"},
        )

    h1_artifact_lineage = None
    if profile.is_h1_derived_artifact_capture:
        try:
            if (
                result.get("kind") != "cross_principal_witness_only"
                or result.get("finding") is not None
                or result.get("finding_confirmed") is not False
                or result.get("finding_authority") is not False
                or result.get("promotion_authority") is not False
            ):
                raise ValueError("H1 capture returned an invalid witness result")
            h1_artifact_lineage = _bounded_h1_artifact_lineage(result)
            await _persist_h1_native_scan_leads(
                req, session=session, result=result,
                public_lineage=h1_artifact_lineage,
            )
        except (ValueError, OSError) as exc:
            _record_behavioral_phase_summary(
                session,
                _bounded_behavioral_phase_summary(
                    phase_status="refused",
                    reason=str(exc),
                ),
            )
            raise SentinelError(
                ErrorCode.AUTH_PERMISSION_DENIED,
                "H1 derived artifact capture did not return a valid witness",
                details={"phase": "behavioral_one_click"},
            ) from exc

    if ordinary_orchestration_enabled:
        phase_status = result.get("status")
        if phase_status not in {
            "observing",
            "acquiring",
            "blocked",
            "proving",
            "cleaning",
            "confirmed",
            "exhausted",
            "incomplete",
        }:
            phase_status = "incomplete"
        summary = _bounded_behavioral_phase_summary(
            phase_status=phase_status,
            result=result,
        )
        if workflow_promotion_status:
            summary.update({
                "assessment_session_id": workflow_promotion_status[
                    "assessment_session_id"
                ],
                "promotion_state": workflow_promotion_status["promotion_state"],
                "canonical_observation_id": workflow_promotion_status.get(
                    "canonical_observation_id"
                ),
                "canonical_finding_id": workflow_promotion_status.get(
                    "canonical_finding_id"
                ),
                "finding_id": (
                    workflow_promotion_status.get("canonical_finding_id")
                    if workflow_promotion_status["promotion_state"] == "promoted"
                    else None
                ),
            })
        _record_behavioral_phase_summary(session, summary)
        session.log(
            "[behavior] Ordinary-click family sequence reached its bounded "
            f"terminal state (status={phase_status})."
        )
        return result

    if (
        result.get("kind") == "workflow_invariant_effect_one_click"
        and "workflow_effect_promotion" in result
        and not _workflow_effect_promotion_result(
            result, expected_session_id=session.id
        )
    ):
        _record_behavioral_phase_summary(
            session,
            _bounded_behavioral_phase_summary(
                phase_status="refused",
                reason="workflow promotion does not match this scan session",
            ),
        )
        raise SentinelError(
            ErrorCode.AUTH_PERMISSION_DENIED,
            "Workflow promotion did not match this scan session",
            details={"phase": "behavioral_one_click"},
        )

    finding = _behavioral_result_finding(result)

    if isinstance(finding, dict):
        canonical_finding = await _route_completed_behavioral_finding(
            req,
            session=session,
            result=result,
            finding=finding,
        )
        if canonical_finding is not None:
            finding = canonical_finding
            result["finding"] = canonical_finding
        await session.findings.add_finding_async(finding, persist=True)
        session.log(
            "[behavior] Added the confirmed behavioral finding to this scan "
            f"session ({finding.get('id', 'unknown')})."
        )
    else:
        session.log(
            "[behavior] One-click URL phase completed without a confirmed finding "
            f"(status={result.get('status', 'unknown')})."
        )

    result_status = result.get("status")
    execution = result.get("execution")
    execution_status = (
        execution.get("status") if isinstance(execution, dict) else None
    )
    canonical_result = _capability_effect_canonical_result(result) or (
        _workflow_effect_promotion_result(
            result, expected_session_id=session.id
        )
    )
    if result.get("kind") == "passive_visibility_observation":
        phase_status = "passive_visibility_observed"
    elif canonical_result:
        phase_status = (
            "confirmed_finding"
            if canonical_result.get("promotion_state") == "promoted"
            else "completed_no_finding"
        )
    elif isinstance(finding, dict) or result.get("finding_confirmed") is True:
        phase_status = "confirmed_finding"
    elif "cleanup_failed" in {result_status, execution_status}:
        phase_status = "cleanup_uncertain"
    elif "aborted" in {result_status, execution_status}:
        phase_status = "aborted"
    else:
        phase_status = "completed_no_finding"
    summary = _bounded_behavioral_phase_summary(
        phase_status=phase_status,
        result=result,
        finding=finding,
        expected_session_id=session.id,
    )
    if profile.is_val_s26_race:
        summary["experiment_verdict"] = result["observation"]["classification"]
    if profile.is_h1_doppler_share:
        summary["effect_state"] = result["effect_state"]
        summary["owned_state_possible"] = result["orphaned_owned_state_possible"]
    if h1_artifact_lineage is not None:
        summary.update({
            "finding_id": None,
            "finding_type": None,
            "promotion_state": None,
            "canonical_observation_id": None,
            "canonical_finding_id": None,
        })
        summary["native_artifact_lineage"] = h1_artifact_lineage
        summary["profile_mode"] = profile.mode
        if req.account_flow:
            summary["account_flow_research"] = dict(req._account_research_context or {})
    _record_behavioral_phase_summary(session, summary)
    if (
        h1_artifact_lineage is not None
        and "lead_manifest_digest" in h1_artifact_lineage
        and getattr(session, "behavioral_one_click_summary", None) == summary
    ):
        # The private manifest is durable at this point. Save the matching
        # public scan summary now so a later guided handoff survives a runner
        # interruption before its terminal session save.
        db = Database.instance()
        await db.init()
        await db.blackbox.enqueue(db._save_session_impl, session.to_dict())
        await db.blackbox.flush()
    return result

def _log_sink_sync(msg: str) -> None:
    state = get_state()
    loop = None
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = state.api_loop

    if loop is not None:
        try:
            if state.log_queue.full():
                logger.warning("Log queue overflow, dropping entry.")
            else:
                state.log_queue.put_nowait(msg)
        except Exception:
            pass


def _extract_graph_attack_paths_from_graph_dto(graph_dto: Dict[str, Any]) -> List[List[str]]:
    """
    Convert graph attack_chains payload to list-of-steps format.
    Never rebuild the graph here; empty or malformed chains degrade to [].
    """
    graph_attack_paths: List[List[str]] = []
    chains_from_dto = graph_dto.get("attack_chains", [])
    if not isinstance(chains_from_dto, list):
        logger.debug("[Results] attack_chains payload is not a list; returning empty graph_attack_paths")
        return graph_attack_paths

    for chain in chains_from_dto[:25]:
        if not isinstance(chain, dict):
            continue
        labels = chain.get("labels", [])
        if isinstance(labels, list) and labels:
            graph_attack_paths.append([str(label) for label in labels])
            continue
        node_ids = chain.get("node_ids", [])
        if isinstance(node_ids, list) and node_ids:
            graph_attack_paths.append([str(node_id) for node_id in node_ids])
    return graph_attack_paths


def _extract_attack_paths_from_graph_dto(graph_dto: Dict[str, Any]) -> List[List[str]]:
    """
    Backward-compat helper alias.
    Deprecated: use _extract_graph_attack_paths_from_graph_dto.
    """
    return _extract_graph_attack_paths_from_graph_dto(graph_dto)

async def begin_scan_logic(req: ScanRequest) -> str:
    state = get_state()
    
    from core.base.session import ScanSession
    from core.cortex.events import get_event_bus
    from core.engine.scanner_engine import ScannerEngine
    from core.toolkit.tools import get_installed_tools
    from core.cortex.reasoning import reasoning_engine
    from core.cortex.events import GraphEvent, GraphEventType

    async with state.scan_lock:
        if state.active_scan_task and not state.active_scan_task.done():
            if req.force:
                logger.info("Force-killing active scan...")
                state.cancel_requested.set()
                state.active_scan_task.cancel()
                try:
                    await state.active_scan_task
                except asyncio.CancelledError:
                    pass
                state.active_scan_task = None
            else:
                raise SentinelError(
                    ErrorCode.SCAN_ALREADY_RUNNING,
                    "Cannot start scan while another is active",
                    details={"active_target": state.scan_state.get("target")}
                )

        previous_session_id = state.scan_state.get("session_id")
        if previous_session_id:
            try:
                await state.unregister_session(previous_session_id)
            except Exception:
                pass

        state.cancel_requested.clear()

        # ─── Scope enforcement ────────────────────────────────────────────
        from core.base.scope import ScopeRegistry, ScopeRule, AssetType, ScopeDecision
        from core.base.context import ScopeContext
        from core.base.execution_policy import ExecutionPolicy as TransportExecutionPolicy
        from core.cortex.capability_tiers import ExecutionMode
        
        registry = ScopeRegistry()
        manual_denies = []
        
        # 1. Parse manual scope lines
        if req.scope:
            for line in req.scope:
                # Strip inline comments emitted by sentinel-ingest's scope_compiler.
                # Lines may look like: "gitlab.com  # max_severity=critical"
                # We split on the two-space-hash marker so legitimate single-#
                # patterns (rare but possible) don't get truncated.
                if "  #" in line:
                    line = line.split("  #", 1)[0].strip()
                if not line:
                    continue
                decision = ScopeDecision.DENY if line.startswith("!") else ScopeDecision.ALLOW
                target_str = line.lstrip("!")
                # Rough inference for AssetType
                if target_str.startswith("*."):
                    asset_type = AssetType.WILDCARD
                elif "/" in target_str and target_str[0].isdigit():
                    asset_type = AssetType.CIDR
                elif "://" in target_str:
                    asset_type = AssetType.URL
                    # A scheme-qualified host with no path is an origin scope,
                    # so its same-origin application paths remain reachable.
                    # An explicit path stays an exact URL allowance.
                    try:
                        parsed_scope = urlparse(target_str)
                        if (
                            parsed_scope.scheme in {"http", "https"}
                            and parsed_scope.netloc
                            and not parsed_scope.path
                            and not parsed_scope.params
                            and not parsed_scope.query
                            and not parsed_scope.fragment
                            and parsed_scope.username is None
                            and parsed_scope.password is None
                        ):
                            asset_type = AssetType.ORIGIN
                    except ValueError:
                        pass
                elif "/" in target_str:
                    asset_type = AssetType.PATH
                else:
                    asset_type = AssetType.DOMAIN
                    
                manual_rule = ScopeRule(
                    asset_type=asset_type, target=target_str, decision=decision
                )
                registry.add_rule(manual_rule)
                if decision == ScopeDecision.DENY:
                    manual_denies.append(manual_rule)
        
        # 2. Parse HackerOne integrations. When H1 is present, manual allows
        # cannot widen its structured scope; manual denies can still narrow it.
        account_flow_plan = None
        if req.account_flow and not req.bounty_handle:
            from core.server.h1_account_flow import resolve_account_program

            try:
                req.bounty_handle = await resolve_account_program(req.target)
            except (ValueError, RuntimeError, OSError) as exc:
                raise SentinelError(
                    ErrorCode.SCAN_TARGET_INVALID,
                    "Could not resolve a unique current HackerOne program for the URL",
                    details={"integration": "hackerone", "reason": str(exc)},
                ) from exc
        h1_registry = None
        h1_snapshot = None
        h1_program_snapshot = None
        h1_dto = None
        h1_active_snapshot = None
        h1_active_admission = None
        active_h1_scan = bool(
            req.bounty_handle
            and req.mode == "bug_bounty"
            and not (
                req.behavioral_one_click is not None
                and req.behavioral_one_click.is_anonymous_passive
            )
        )
        if req.bounty_json:
            from core.bounty.h1_client import HackerOneClient, parse_to_registry, H1ScopeDTO, H1ScopeElement
            # Convert dict to DTO
            dto = H1ScopeDTO(handle=req.bounty_json.get("handle", "unknown"))
            for item in req.bounty_json.get("in_scope", []):
                dto.in_scope.append(H1ScopeElement(
                    asset_identifier=item.get("asset_identifier", ""),
                    asset_type=item.get("asset_type", "URL"),
                    eligible_for_bounty=item.get("eligible_for_bounty", False),
                    instruction=item.get("instruction", "")
                ))
            for item in req.bounty_json.get("out_of_scope", []):
                dto.out_of_scope.append(H1ScopeElement(
                    asset_identifier=item.get("asset_identifier", ""),
                    asset_type=item.get("asset_type", "URL"),
                    eligible_for_bounty=item.get("eligible_for_bounty", False),
                    instruction=item.get("instruction", "")
                ))
            h1_dto = dto
            
        elif req.bounty_handle:
            from core.bounty.h1_client import HackerOneClient, parse_to_registry
            from core.bounty.h1_active_admission import (
                H1ActiveAdmissionError, fetch_h1_active_snapshot,
            )
            client = HackerOneClient()
            try:
                if active_h1_scan:
                    h1_active_snapshot = fetch_h1_active_snapshot(
                        client, handle=req.bounty_handle, target_url=req.target,
                    )
                    dto = h1_active_snapshot.dto
                    h1_program_snapshot = h1_active_snapshot.program
                else:
                    dto = client.fetch_via_api(req.bounty_handle)
                    h1_program_snapshot = client.fetch_program_via_api(req.bounty_handle)
            except H1ActiveAdmissionError as exc:
                reason = str(exc)
                message = {
                    "h1_active_program_closed": "HackerOne program is not open for submissions",
                    "h1_active_native_path_scope_unsupported": (
                        "HackerOne path-specific assets require path-aware admission "
                        "across every scan phase"
                    ),
                    "h1_active_unmodeled_scope_exclusion": (
                        "HackerOne scope has an unmodeled asset exclusion"
                    ),
                    "h1_active_report_category_exclusion_invalid": (
                        "HackerOne report-category exclusions are incomplete"
                    ),
                    "h1_active_target_not_bounty_eligible": (
                        "Target is outside bounty-eligible HackerOne scope"
                    ),
                }.get(reason, "Unable to load current HackerOne active admission")
                raise SentinelError(
                    ErrorCode.SCAN_TARGET_INVALID,
                    message,
                    details={
                        "integration": "hackerone",
                        "program_handle": req.bounty_handle,
                        "reason": reason,
                    },
                ) from exc
            except ValueError as exc:
                raise SentinelError(
                    ErrorCode.SCAN_TARGET_INVALID,
                    "Unable to load HackerOne program scope and conduct",
                    details={
                        "integration": "hackerone",
                        "program_handle": req.bounty_handle,
                        "reason": str(exc),
                    },
                ) from exc
            h1_dto = dto

        if h1_dto is not None:
            h1_registry = ScopeRegistry(bounty_mode=True)
            native_origin_urls = h1_active_snapshot is not None
            h1_snapshot = parse_to_registry(
                h1_dto, h1_registry, native_origin_urls=native_origin_urls,
            )
            registry = ScopeRegistry()
            parse_to_registry(
                h1_dto, registry, native_origin_urls=native_origin_urls,
            )
            for manual_rule in manual_denies:
                registry.add_rule(manual_rule)

        # The anonymous phase-only boundary uses first-party GETs through an
        # admitted broker. It can apply exact H1 URL rules on every request;
        # ordinary tools and native WebKit capture cannot yet do so.
        h1_path_scope = None
        h1_path_decision = None
        path_limited_passive = bool(
            h1_snapshot is not None
            and h1_snapshot.has_path_specific_assets
            and h1_program_snapshot is not None
            and req.behavioral_one_click is not None
            and req.behavioral_one_click.is_anonymous_passive
        )
        if path_limited_passive:
            if req.scope:
                raise SentinelError(
                    ErrorCode.SCAN_TARGET_INVALID,
                    "Path-limited passive H1 scans require the fetched program scope alone",
                    details={"target": req.target, "integration": "hackerone"},
                )
            from core.bounty.h1_path_scope import H1PathScope, H1PathScopeError

            try:
                h1_path_scope = H1PathScope(h1_dto)
                h1_path_decision = h1_path_scope.resolve(req.target)
            except H1PathScopeError as exc:
                raise SentinelError(
                    ErrorCode.SCAN_TARGET_INVALID,
                    "HackerOne path scope cannot be enforced for this passive scan",
                    details={
                        "target": req.target,
                        "integration": "hackerone",
                        "reason": str(exc),
                    },
                ) from exc
            if not h1_path_decision.allowed:
                raise SentinelError(
                    ErrorCode.SCAN_TARGET_INVALID,
                    "Target is outside the HackerOne HTTP path scope",
                    details={
                        "target": req.target,
                        "integration": "hackerone",
                        "reason": h1_path_decision.reason_code,
                    },
                )

        # A scan without a separate program scope is still bound to the sealed
        # primary target. Explicit URLs authorize one canonical origin; a bare
        # host authorizes that host because the operator did not select a
        # scheme/port. Unknown destinations are never implicitly admitted.
        if (
            str(req.mode).strip().lower() not in {"bug_bounty", "bounty"}
            and not req.scope
            and not req.bounty_json
            and not req.bounty_handle
        ):
            from core.base.scope import canonical_origin

            if "://" in req.target:
                target_origin = canonical_origin(req.target)
                if target_origin is not None:
                    registry.add_rule(
                        ScopeRule(
                            AssetType.ORIGIN,
                            target_origin.as_url(),
                            ScopeDecision.ALLOW,
                        )
                    )
            else:
                target_host = registry.normalize(req.target).host
                if target_host:
                    registry.add_rule(
                        ScopeRule(
                            AssetType.DOMAIN,
                            target_host,
                            ScopeDecision.ALLOW,
                        )
                    )

        # 3. Create Context
        # Map the validated scan-mode vocabulary (standard/bug_bounty/stealth/
        # passive) onto the two execution tiers (research/bounty). bug_bounty is
        # the ONLY mode that engages bounty-grade strict scope + the active
        # verification phase.
        #
        # BUG THIS FIXES: the old `ExecutionMode(req.mode)` silently fell back to
        # RESEARCH for *every* value except the literal "bounty" — and the
        # request validator never emits "bounty" (it emits "bug_bounty"). So
        # selecting bug_bounty produced ExecutionMode.RESEARCH, the
        # conservative-deny scope gate (is_bounty) never engaged, and
        # out-of-scope hosts (e.g. scanme.nmap.org) leaked into the scan.
        _MODE_TO_EXEC = {
            "bug_bounty": ExecutionMode.BOUNTY,
            "bounty": ExecutionMode.BOUNTY,
            "standard": ExecutionMode.RESEARCH,
            "stealth": ExecutionMode.RESEARCH,
            "passive": ExecutionMode.RESEARCH,
            "owned_lab": ExecutionMode.RESEARCH,
        }
        emode = _MODE_TO_EXEC.get(str(req.mode).strip().lower(), ExecutionMode.RESEARCH)

        # Phase 2H: Apply program-policy enforcement BEFORE constructing the
        # ScopeContext so banned_tools / rate limit / scope_strict are baked
        # into the ExecutionPolicy that ScopeContext holds. ``req.restrictions``
        # is the parsed body of a ``<program>-restrictions.json`` produced by
        # ``sentinel-ingest``; the policy_enforcer translates it into the
        # PolicyEnforcement struct, then we copy fields onto ExecutionPolicy.
        execution_policy = TransportExecutionPolicy.for_scan_mode(req.mode)
        enforcement = None
        scope_strict_effective = req.scope_strict
        if req.restrictions:
            from core.intel.policy_enforcer import enforce as _enforce_restrictions
            enforcement = _enforce_restrictions(req.restrictions)

            # Hard block: if any restriction's enforcement is "block_scan"
            # with severity "hard", refuse the scan with a clear reason.
            if enforcement.scan_blocked:
                logger.warning(
                    "Scan request rejected by hard restriction: %s",
                    enforcement.scan_blocked_reason,
                )
                raise SentinelError(
                    ErrorCode.SCAN_TARGET_INVALID,
                    f"Scan blocked by program policy: {enforcement.scan_blocked_reason}",
                    details={
                        "blocked_reason": enforcement.scan_blocked_reason,
                        "warnings": enforcement.warnings,
                    },
                )

            # Soft enforcement: bake disabled tools + rate limit into the
            # ExecutionPolicy that ScopeContext holds.
            enforcement.apply_to_execution_policy(execution_policy)

            # Scope-strict: a NO_THIRD_PARTY restriction enforces strict scope
            # regardless of what the operator requested. Restrictions tighten,
            # never loosen.
            if enforcement.scope_strict:
                scope_strict_effective = True

            # Required attestations: log them. The CLI is responsible for
            # asking the operator BEFORE sending the request; if those got
            # bypassed, the engine logs but does not block (the operator may
            # have a legitimate non-CLI flow).
            for attestation in enforcement.required_attestations:
                logger.info("[policy] required attestation: %s", attestation)
            for warning in enforcement.warnings:
                logger.warning("[policy] %s", warning)

        # Researcher attribution headers (e.g. X-HackerOne-Research: <handle>).
        # The net adapter injects these on every outbound request, unauthenticated
        # probes included. Sanitize: strip CR/LF (header-injection guard) and drop
        # empty entries. Empty dict = no header.
        identity_headers: Dict[str, str] = {}
        for _k, _v in (req.identity_headers or {}).items():
            _key = str(_k).strip()
            _val = str(_v).replace("\r", "").replace("\n", "").strip()
            if _key and _val:
                identity_headers[_key] = _val
        if emode == ExecutionMode.BOUNTY and not identity_headers:
            logger.warning(
                "[scope] BOUNTY scan with no attribution headers — many programs "
                "require identifying your traffic (e.g. X-HackerOne-Research) on "
                "unauthenticated probes; unattributed requests may be ineligible."
            )

        # Fail-fast: the primary target itself must be in scope.
        check_decision = registry.resolve(req.target)
        is_bounty = emode == ExecutionMode.BOUNTY
        if not path_limited_passive and (
            check_decision.verdict == ScopeDecision.DENY
            or (check_decision.verdict == ScopeDecision.UNKNOWN and (is_bounty or scope_strict_effective))
        ):
            # reason_code may be a plain str or an enum depending on the resolver
            # path — don't assume `.value` (an unguarded access here turned a clean
            # "out of scope" 400 into an unhandled 500).
            _rc = getattr(check_decision.reason_code, "value", check_decision.reason_code)
            # verdict has the SAME str-or-enum ambiguity as reason_code — guard it too,
            # or an out-of-scope target crashes with a 500 instead of this clean error.
            _verdict = getattr(check_decision.verdict, "value", check_decision.verdict)
            raise SentinelError(
                ErrorCode.SCAN_TARGET_INVALID,
                f"Target is outside the declared scope: {_rc}",
                details={"target": req.target, "verdict": _verdict},
            )

        h1_decision = h1_registry.resolve(req.target) if h1_registry else None
        if (
            not path_limited_passive
            and h1_decision is not None
            and h1_decision.verdict != ScopeDecision.ALLOW
        ):
            raise SentinelError(
                ErrorCode.SCAN_TARGET_INVALID,
                "Target is outside the HackerOne structured scope",
                details={"target": req.target, "integration": "hackerone"},
            )
        if (
            h1_snapshot is not None
            and h1_snapshot.has_path_specific_assets
            and not path_limited_passive
            and h1_active_snapshot is None
        ):
            raise SentinelError(
                ErrorCode.SCAN_TARGET_INVALID,
                "HackerOne path-specific assets require path-aware admission "
                "across every scan phase; this scope is currently unsupported",
                details={"target": req.target, "integration": "hackerone"},
            )
        if (
            h1_snapshot is not None
            and h1_snapshot.has_unmodeled_exclusions
            and h1_active_snapshot is None
        ):
            raise SentinelError(
                ErrorCode.SCAN_TARGET_INVALID,
                "HackerOne scope has an unmodeled asset exclusion; "
                "HTTP admission is refused until its boundary is understood",
                details={"target": req.target, "integration": "hackerone"},
            )
        if h1_program_snapshot is not None and not h1_program_snapshot.accepts_submissions:
            raise SentinelError(
                ErrorCode.SCAN_TARGET_INVALID,
                "HackerOne program is not open for submissions",
                details={
                    "integration": "hackerone",
                    "program_handle": h1_program_snapshot.handle,
                    "submission_state": h1_program_snapshot.submission_state,
                    "program_digest": h1_program_snapshot.digest,
                },
            )

        if req.account_flow:
            from core.server.h1_account_flow import prepare_account_flow

            if h1_active_snapshot is None or not registry.permits_unrestricted_origin(req.target):
                raise SentinelError(
                    ErrorCode.SCAN_TARGET_INVALID,
                    "Foundry accounts require current HackerOne native origin admission",
                )
            try:
                account_flow_plan = await prepare_account_flow(
                    target_url=req.target, current=h1_active_snapshot,
                    scope_filter=lambda url: registry.resolve(url).verdict == ScopeDecision.ALLOW,
                )
            except (ValueError, OSError) as exc:
                raise SentinelError(
                    ErrorCode.SCAN_TARGET_INVALID,
                    "Foundry account preparation could not be admitted",
                    details={"integration": "hackerone", "reason": str(exc)},
                ) from exc
            if account_flow_plan.profile.research_mode == "h1_derived_artifact_capture":
                req.behavioral_one_click = BehavioralOneClickProfile(
                    mode="h1_derived_artifact_capture", completion="behavioral_phase_only",
                    envelope_id=account_flow_plan.election_envelope_id,
                    source_persona_id=account_flow_plan.persona_ids[0],
                    peer_persona_id=account_flow_plan.persona_ids[1],
                )
                req._account_research_context = _account_research_context(
                    req.behavioral_one_click, account_flow_plan.profile,
                )
            else:
                req.authorization_envelope_id = account_flow_plan.election_envelope_id

        native_behavioral = (
            req.authorization_envelope_id is not None
            or (
                req.behavioral_one_click is not None
                and not req.behavioral_one_click.is_anonymous_passive
                and not req.behavioral_one_click.is_h1_doppler_share
                and not req.behavioral_one_click.is_val_s26_race
            )
        )
        if native_behavioral and (
            not registry.permits_unrestricted_origin(req.target)
            or (
                h1_registry is not None
                and h1_active_snapshot is None
                and not h1_registry.permits_unrestricted_origin(req.target)
            )
        ):
            raise SentinelError(
                ErrorCode.SCAN_TARGET_INVALID,
                "Native behavioral capture requires unrestricted origin scope",
                details={"target": req.target, "integration": "hackerone" if h1_registry else None},
            )

        if h1_snapshot is not None and (
            h1_snapshot.has_instructions
            or h1_program_snapshot is not None
            or req.behavioral_one_click is not None
            or req.authorization_envelope_id is not None
            or req.h1_scope_review_envelope_id is not None
        ):
            from core.foundry.authorization import get_envelope

            envelope_id = (
                req.behavioral_one_click.envelope_id
                if req.behavioral_one_click is not None
                else (
                    req.authorization_envelope_id
                    or req.h1_scope_review_envelope_id
                )
            )
            envelope = get_envelope(envelope_id)
            scope_marker = f"h1_scope_sha256:{h1_snapshot.digest}"
            if h1_program_snapshot is not None:
                if h1_active_snapshot is not None:
                    review_marker = h1_active_snapshot.required_basis_marker
                else:
                    review_digest = hashlib.sha256(json.dumps(
                        {
                            "scope_digest": h1_snapshot.digest,
                            "program_digest": h1_program_snapshot.digest,
                        },
                        sort_keys=True, separators=(",", ":"),
                    ).encode("utf-8")).hexdigest()
                    review_marker = f"h1_review_sha256:{review_digest}"
            else:
                review_marker = scope_marker
            requires_scope_review = (
                h1_snapshot.has_instructions
                or h1_program_snapshot is not None
                or req.h1_scope_review_envelope_id is not None
            )
            if (
                envelope is None
                or (envelope_id is not None and envelope.envelope_id != envelope_id)
                or not envelope.is_approved()
                or envelope.target_handle != h1_snapshot.handle
                or not envelope.authorizes_origin(req.target)
                or (
                    requires_scope_review
                    and review_marker not in envelope.authorization_basis.split()
                )
            ):
                raise SentinelError(
                    ErrorCode.SCAN_TARGET_INVALID,
                    "HackerOne scope or asset instructions lack a matching "
                    "reviewed authorization envelope",
                    details={
                        "integration": "hackerone",
                        "program_handle": h1_snapshot.handle,
                        "scope_digest": h1_snapshot.digest,
                        "program_digest": (
                            h1_program_snapshot.digest
                            if h1_program_snapshot is not None else None
                        ),
                        "submission_state": (
                            h1_program_snapshot.submission_state
                            if h1_program_snapshot is not None else None
                        ),
                        "required_basis_marker": (
                            review_marker if requires_scope_review else None
                        ),
                    },
                )
            if h1_active_snapshot is not None:
                h1_active_admission = h1_active_snapshot.admit(envelope)

        # Resource-owning session objects are created only after synchronous
        # admission succeeds. Rejected requests must not attach root log
        # handlers or subscribe pressure graphs to global stores.
        session = ScanSession(req.target)
        if h1_snapshot is not None:
            selected_asset = (
                h1_snapshot.assets[h1_path_decision.matched_asset_index]
                if path_limited_passive and h1_path_decision.matched_asset_index is not None
                else h1_snapshot.asset_for_rule(h1_decision.matched_rule_id)
            )
            session.h1_scope_registry = h1_registry
            session.h1_scope_snapshot = h1_snapshot
            if h1_path_scope is not None:
                session.h1_path_scope = h1_path_scope
            if h1_program_snapshot is not None:
                session.h1_program_snapshot = h1_program_snapshot
            session.knowledge["h1_scope"] = {
                "source": (
                    "h1_active_scope" if h1_active_snapshot is not None
                    else "legacy_normalized_json" if req.bounty_json
                    else "h1_program_scope"
                ),
                "current_h1_reviewed": h1_active_snapshot is not None,
                "handle": h1_snapshot.handle,
                "digest": h1_snapshot.digest,
                "program_digest": (
                    h1_program_snapshot.digest
                    if h1_program_snapshot is not None else None
                ),
                "submission_state": (
                    h1_program_snapshot.submission_state
                    if h1_program_snapshot is not None else None
                ),
                "program_metadata_verified": h1_program_snapshot is not None,
                "active_review_digest": (
                    h1_active_admission.review_digest
                    if h1_active_admission is not None else None
                ),
                "exclusions_digest": (
                    h1_active_admission.exclusions_digest
                    if h1_active_admission is not None else None
                ),
                "matched_asset": (
                    {
                        "identifier": selected_asset.asset_identifier,
                        "source_asset_type": selected_asset.source_asset_type,
                        "asset_type": selected_asset.asset_type.value,
                        "eligible_for_bounty": selected_asset.eligible_for_bounty,
                        "instruction": selected_asset.instruction,
                    }
                    if selected_asset is not None else None
                ),
            }
            if h1_active_snapshot is not None:
                report_hold = h1_active_snapshot.report_hold
                session.h1_report_review = {
                    "schema_version": 1,
                    "source": "h1_active_scope",
                    "review_digest": h1_active_snapshot.review_digest,
                    "report_prohibitions_count": (
                        h1_active_snapshot.report_prohibitions_count
                    ),
                    "report_hold": report_hold,
                    "automatic_report_eligible": (
                        h1_active_snapshot.automatic_report_eligible
                    ),
                    "automatic_submission_eligible": (
                        h1_active_snapshot.automatic_submission_eligible
                    ),
                }
                session.knowledge["h1_scope"]["report_hold"] = report_hold
            elif req.bounty_json:
                # A caller-supplied normalized scope has no fetched current
                # conduct or exclusions. Preserve its scan behavior but never
                # present its output as a current H1 reviewed report draft.
                session.h1_report_review = {
                    "schema_version": 1,
                    "source": "legacy_normalized_json",
                    "review_digest": h1_snapshot.digest,
                    "report_prohibitions_count": 0,
                    "report_hold": True,
                    "automatic_report_eligible": False,
                    "automatic_submission_eligible": False,
                }
                session.knowledge["h1_scope"]["report_hold"] = True
        if req.personas:
            session.knowledge["personas"] = req.personas
        if req.oob:
            session.knowledge["oob"] = req.oob

        from core.identity import scan_admission_binding

        admission_id, admission_ref = scan_admission_binding(
            session_id=session.id,
            target=req.target,
            request_material=req.model_dump(mode="json"),
            policy_material={
                "allow_methods": list(execution_policy.allow_methods),
                "allow_payload_size": execution_policy.allow_payload_size,
                "disallow_destructive_patterns": execution_policy.disallow_destructive_patterns,
                "require_headers": dict(execution_policy.require_headers),
                "max_rps_per_host": execution_policy.max_rps_per_host,
                "allowed_tools": (
                    sorted(execution_policy.allowed_tools)
                    if execution_policy.allowed_tools is not None
                    else None
                ),
                "banned_tools": (
                    sorted(execution_policy.banned_tools)
                    if execution_policy.banned_tools is not None
                    else None
                ),
                "allow_authentication": execution_policy.allow_authentication,
            },
            h1_active_review_digest=(
                h1_active_admission.review_digest
                if h1_active_admission is not None else None
            ),
        )
        scope_context = ScopeContext(
            registry=registry,
            policy=execution_policy,
            mode=emode.value,
            strict_scope=scope_strict_effective,
            identity_headers=identity_headers,
            scan_id=session.id,
            authorization_envelope_id=admission_id,
            authorization_envelope_ref=admission_ref,
            h1_active_admission=h1_active_admission,
            h1_required_per_request_header=(
                required_per_request_header(
                    h1_active_snapshot.program.policy, target_url=req.target,
                )
                if h1_active_snapshot is not None else None
            ),
        )

        # Bind ScopeContext physically to the session
        session.scope_context = scope_context
        # ─────────────────────────────────────────────────────────────────

        session.set_external_log_sink(_log_sink_sync)
        await state.register_session(session.id, session)

        db = Database.instance()
        await db.init()
        await db.blackbox.enqueue(db._save_session_impl, session.to_dict())

        installed_tools = list(get_installed_tools().keys())
        requested_tools = list(dict.fromkeys(req.modules or []))
        allowed_tools = (
            [t for t in requested_tools if t in installed_tools]
            if requested_tools
            else installed_tools
        )
        if (
            req.behavioral_one_click is not None
            and req.behavioral_one_click.is_behavioral_phase_only
        ):
            # This profile is the complete scan. Ordinary tools and active
            # verification would exceed its explicitly bounded authority.
            allowed_tools = []
        # Phase 2H: subtract any banned_tools the policy enforcement set
        # (e.g. nuclei_mutating disabled by NO_DOS). banned_tools is a Set;
        # check for None defensively since older policies may not have it.
        banned = execution_policy.banned_tools or set()
        if banned:
            removed = [t for t in allowed_tools if t in banned]
            if removed:
                logger.info(
                    "[policy] removing %d tool(s) banned by program policy: %s",
                    len(removed), sorted(removed),
                )
            allowed_tools = [t for t in allowed_tools if t not in banned]
        
        state.scan_state = {
            "target": req.target,
            "modules": req.modules,
            "mode": req.mode,
            "status": "running",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "session_id": session.id,
            # Will hold dispatch_tool closure once scan runner starts
            "_dispatch_tool": None,
        }

        event_bus = get_event_bus()
        event_bus.emit_scan_started(req.target, allowed_tools, session.id)

        # ─── ActionDispatcher → tool execution bridge ───────────────────
        from core.base.action_dispatcher import ActionDispatcher
        _action_dispatcher = ActionDispatcher.instance()

        # Capture immutable identifiers (not mutable objects) so the closure
        # can safely verify liveness without holding stale references.
        _bound_session_id = session.id
        _bound_target = req.target

        def _on_action_approved(action: Dict) -> None:
            """Fire-and-forget: schedule approved tool execution on the event loop.

            Called from whatever thread emits the signal (may be AI thread).
            We only touch thread-safe primitives here and defer real work
            to the event loop via run_coroutine_threadsafe.
            """
            tool_name = action.get("tool", "")
            if not tool_name:
                return

            # Guard: verify the scan that wired us is still the active one.
            current_state = get_state()
            active_sid = (current_state.scan_state or {}).get("session_id")
            if active_sid != _bound_session_id:
                logger.warning(
                    "[ActionBridge] Stale callback: bound to session %s but active is %s — skipping",
                    _bound_session_id, active_sid,
                )
                return

            loop = current_state.api_loop
            if loop is None or loop.is_closed():
                logger.warning("[ActionBridge] No event loop for approved action %s", action.get("id"))
                return
            asyncio.run_coroutine_threadsafe(
                _dispatch_approved_action(action), loop,
            )

        async def _dispatch_approved_action(action: Dict) -> None:
            """Submit an AI-approved proposal to the scan's canonical admission."""
            tool_name = action.get("tool", "")
            args = action.get("args", [])
            target_url = action.get("target") or _bound_target

            current_state = get_state()
            live_session = None
            for _sid, _sess in current_state.session_manager.items():
                if _sid == _bound_session_id:
                    live_session = _sess
                    break
            if live_session is None:
                logger.warning("[ActionBridge] Session %s no longer active — dropping action %s",
                               _bound_session_id, action.get("id"))
                return

            dispatch_tool = (current_state.scan_state or {}).get("_dispatch_tool")
            if not callable(dispatch_tool):
                live_session.log(
                    "[ActionDispatcher] Approved proposal has no active canonical executor"
                )
                return

            try:
                await dispatch_tool(
                    tool_name,
                    args=args,
                    target=target_url,
                    source="ai_action_dispatcher",
                    reason=action.get("reason") or "operator-approved AI proposal",
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                live_session.log(f"[ActionDispatcher] Tool failed ({tool_name}): {exc}")
                logger.error("[ActionBridge] Approved action failed: %s", exc, exc_info=True)

        async def _recheck_h1_active_phase(phase: str) -> None:
            """Fail closed on H1 review drift before a later active phase."""

            if h1_active_snapshot is None:
                return
            from core.bounty.h1_active_admission import (
                H1ActiveAdmissionError, recheck_h1_active_snapshot,
            )
            from core.bounty.h1_client import HackerOneClient

            try:
                await asyncio.to_thread(
                    recheck_h1_active_snapshot,
                    HackerOneClient(), h1_active_snapshot,
                )
            except H1ActiveAdmissionError as exc:
                raise SentinelError(
                    ErrorCode.SCAN_TARGET_INVALID,
                    "Current HackerOne conduct or scope changed during scan",
                    details={
                        "integration": "hackerone",
                        "program_handle": h1_active_snapshot.handle,
                        "phase": phase,
                        "reason": str(exc),
                    },
                ) from exc

        async def _runner() -> None:
            start_time = time.time()
            tool_outcomes = {"attempted": 0, "succeeded": 0, "failed": 0}
            original_witness_persisted = False
            try:
                if account_flow_plan is not None:
                    from core.server.h1_account_flow import execute_account_flow

                    state.scan_state["account_flow"] = {
                        "status": "preparing", "program_handle": req.bounty_handle,
                    }
                    await _recheck_h1_active_phase("accounts")
                    try:
                        if req.behavioral_one_click is not None:
                            native_sessions: dict[str, str] = {}
                            state.scan_state["account_flow"] = await execute_account_flow(
                                account_flow_plan, session_bindings=native_sessions,
                            )
                            session.knowledge["account_research_native_sessions"] = native_sessions
                            state.scan_state["account_flow"]["research"] = dict(
                                req._account_research_context or {},
                            )
                        else:
                            state.scan_state["account_flow"] = await execute_account_flow(account_flow_plan)
                    except asyncio.CancelledError:
                        state.scan_state["account_flow"] = {
                            "status": "cancelled", "program_handle": req.bounty_handle,
                        }
                        raise
                    except Exception as exc:
                        reason = getattr(exc, "detail", str(exc))
                        if not isinstance(reason, str) or not re.fullmatch(r"[a-z0-9_]{1,160}", reason):
                            reason = "account_preparation_failed"
                        state.scan_state["account_flow"] = {
                            "status": "incomplete", "program_handle": req.bounty_handle,
                            "reason": reason,
                        }
                        raise
                if req.behavioral_one_click is not None:
                    await _recheck_h1_active_phase("behavioral")
                await _run_behavioral_one_click_phase(req, session=session)
                behavioral_phase_only = bool(
                    req.behavioral_one_click is not None
                    and req.behavioral_one_click.is_behavioral_phase_only
                )
                if behavioral_phase_only:
                    if req.behavioral_one_click.is_anonymous_passive:
                        session.log(
                            "[behavior] Anonymous passive profile completed; ordinary "
                            "reasoning, tools, verification, and receipts remain skipped."
                        )
                    else:
                        session.log(
                            "[behavior] Behavioral phase-only profile completed; "
                            "ordinary reasoning, tools, and verification remain skipped."
                        )
                else:
                    _action_dispatcher.action_approved.connect(
                        _on_action_approved
                    )
                    logger.info(
                        "[ActionBridge] Wired action_approved → tool execution "
                        "for session %s",
                        session.id,
                    )

                from core.base.config import get_config
                from core.cortex.execution_policy import (
                    DENIED_STATUS,
                    ExecutionPolicy as CanonicalExecutionPolicy,
                    PolicyExecutor,
                )
                from core.cortex.tool_execution_admission import (
                    CanonicalToolExecutionAdmission,
                    ToolExecutionProposal,
                    ToolPolicyInputError,
                    ToolProposalAdmissionDenied,
                )
                from core.net.egress import scope_context_authorizer
                from core.safety.proof_mode import ProofMode

                async def _execute_tool_transport(
                    method: str,
                    target_url: str,
                    body: Optional[Dict[str, Any]] = None,
                    **_kwargs: Any,
                ) -> tuple[int, List[Dict]]:
                    if method != "EXECUTE" or not isinstance(body, dict):
                        raise ToolError(
                            "unknown",
                            126,
                            "Canonical tool transport received an invalid action",
                        )
                    tool = str(body.get("tool") or "").strip().lower()
                    args = body.get("args") or []
                    source = str(body.get("source") or "unknown")
                    findings = []
                    exit_code = 0
                    tool_error: Optional[Dict[str, Any]] = None
                    failure_recorded = False

                    if tool not in allowed_tools:
                        session.log(f"⚠️ [Security] Tool '{tool}' blocked")
                        raise ToolError(tool, 126, "Tool is not allowed for this scan")

                    tool_outcomes["attempted"] += 1
                    engine = ScannerEngine(session=session)
                    try:
                        session.log(
                            f"[CanonicalExecution] {source} executing {tool} "
                            f"against {target_url}"
                        )
                        event_bus.emit_tool_invoked(
                            tool=tool,
                            target=target_url,
                            args=args,
                            scan_id=session.id,
                        )
                        if state.cancel_requested.is_set():
                            return 200, []

                        async for log_line in engine.scan(
                            target_url,
                            selected_tools=[tool],
                            cancel_flag=state.cancel_requested,
                        ):
                            session.log(log_line)

                        findings = engine.get_last_results() or []
                        tool_error = engine.consume_last_tool_error()
                        exit_code = 130 if state.cancel_requested.is_set() else 0
                        if tool_error and "exit_code" in tool_error:
                            exit_code = int(tool_error["exit_code"])
                        if tool_error:
                            tool_outcomes["failed"] += 1
                            failure_recorded = True
                            raise ToolError(
                                tool,
                                exit_code,
                                str(tool_error.get("stderr", "Tool execution failed")),
                            )
                        tool_outcomes["succeeded"] += 1
                        return 200, findings
                    except asyncio.CancelledError:
                        # Local task cancellation (e.g., from Strategos tool timeout)
                        # should NOT poison the global scan state.
                        if not state.cancel_requested.is_set():
                            tool_outcomes["failed"] += 1
                            failure_recorded = True
                        raise
                    except ToolError as exc:
                        if not failure_recorded:
                            tool_outcomes["failed"] += 1
                            failure_recorded = True
                        if tool_error is None:
                            tool_error = dict(exc.details)
                            exit_code = int(exc.details.get("exit_code", 1))
                        raise
                    except Exception as exc:
                        session.log(f"[Strategos] Tool failed ({tool}): {exc}")
                        exit_code = exit_code or 1
                        tool_error = {
                            "tool": tool,
                            "exit_code": exit_code,
                            "stderr": "Tool execution raised an internal error",
                        }
                        tool_outcomes["failed"] += 1
                        failure_recorded = True
                        raise ToolError(
                            tool,
                            exit_code,
                            "Tool execution raised an internal error",
                        ) from exc
                    finally:
                        event_bus.emit_tool_completed(
                            tool=tool,
                            exit_code=exit_code,
                            findings_count=len(findings),
                            scan_id=session.id,
                            error=tool_error,
                        )

                proposal_executor = PolicyExecutor(
                    _execute_tool_transport,
                    CanonicalExecutionPolicy(
                        ProofMode.for_scan_mode(req.mode),
                        scope_filter=scope_context_authorizer(scope_context),
                    ),
                )
                proposal_admission = CanonicalToolExecutionAdmission(
                    executor=proposal_executor,
                    allowed_tools=allowed_tools,
                    safe_tools=get_config().scan.safe_tools,
                )

                async def dispatch_tool(
                    tool: str,
                    *,
                    args: Optional[List[str]] = None,
                    target: Optional[str] = None,
                    source: str = "strategos",
                    reason: str = "Strategos selected the tool for the active intent",
                ) -> List[Dict]:
                    try:
                        policy_snapshot = (
                            reasoning_engine.strategos.tool_policy_snapshot(tool)
                            if source == "strategos"
                            else None
                        )
                    except ToolPolicyInputError as exc:
                        tool_outcomes["attempted"] += 1
                        tool_outcomes["failed"] += 1
                        raise ToolError(tool, 1, str(exc)) from exc
                    proposal = ToolExecutionProposal.build(
                        source=source,
                        tool=tool,
                        args=args or (),
                        target=target or req.target,
                        reason=reason,
                        policy_snapshot=policy_snapshot,
                    )
                    try:
                        status, response = await proposal_admission.admit_and_execute(proposal)
                    except ToolProposalAdmissionDenied as exc:
                        tool_outcomes["attempted"] += 1
                        tool_outcomes["failed"] += 1
                        raise ToolError(tool, 126, str(exc)) from exc
                    if status == DENIED_STATUS:
                        tool_outcomes["attempted"] += 1
                        tool_outcomes["failed"] += 1
                        reason = (
                            response.get("_policy_denied", "canonical execution denied")
                            if isinstance(response, dict)
                            else "canonical execution denied"
                        )
                        raise ToolError(tool, 126, str(reason))
                    if not isinstance(response, list):
                        raise ToolError(
                            tool,
                            1,
                            "Canonical tool transport returned an invalid result",
                        )
                    return response

                if not behavioral_phase_only:
                    await _recheck_h1_active_phase("reasoning")
                    # Store dispatch_tool on state for external callers
                    state.scan_state["_dispatch_tool"] = dispatch_tool

                    if req.authorization_envelope_id is not None:
                        from core.server.cross_principal_scan import (
                            run_cross_principal_election,
                        )

                        election = await run_cross_principal_election(
                            req, session=session
                        )
                        state.scan_state["cross_principal_election"] = election
                        session.log(
                            "[behavior] Cross-principal election: "
                            f"{election['status']} ({election['reason']})"
                        )

                    await reasoning_engine.start_scan(
                        target=req.target,
                        available_tools=allowed_tools,
                        mode=req.mode,
                        dispatch_tool=dispatch_tool,
                        log_fn=session.log,
                        knowledge=session.knowledge,
                    )

                    if (
                        tool_outcomes["attempted"] > 0
                        and tool_outcomes["succeeded"] == 0
                        and tool_outcomes["failed"] > 0
                    ):
                        raise SentinelError(
                            ErrorCode.TOOL_EXEC_FAILED,
                            "Scan failed because every attempted tool failed",
                            details=dict(tool_outcomes),
                        )

                # --- Phase 3: active verification (Run #26 wiring) -----------
                # In bug_bounty or explicit owned_lab mode, after recon, probe a
                # curated set of common parameterized endpoints on in-scope hosts using
                # VulnVerifier (boundary payloads, error/timing detection).
                # Confirmed verifications are added to the session as HIGH-
                # severity findings — they appear in the Findings tab, the AI
                # briefing, and reports, with zero extra plumbing.
                # Every probe is hard-gated through the same sealed scope
                # registry the scan uses for tools (single source of truth).
                if _should_run_active_verification(
                    req.mode,
                    passive_only=behavioral_phase_only,
                ):
                    await _recheck_h1_active_phase("active_verification")
                    try:
                        from core.wraith.verify_phase import run_verify_phase
                        # Build candidate target set: original + any hosts the
                        # recon already discovered (subdomain findings etc.).
                        target_set: set[str] = {req.target}
                        for _f in session.findings.get_all():
                            if not isinstance(_f, dict):
                                continue
                            _t = _f.get("target")
                            if isinstance(_t, str) and _t:
                                target_set.add(_t)
                            _meta = _f.get("metadata")
                            if isinstance(_meta, dict):
                                _h = _meta.get("host")
                                if isinstance(_h, str) and _h:
                                    target_set.add(_h)
                        # Active verification is always bound to the sealed
                        # session registry.  ``scope_strict`` also changes
                        # admission-time UNKNOWN handling, but it must not be
                        # the switch that decides whether target traffic is
                        # scope-checked at all.
                        scope_filter = None
                        _sc = getattr(session, "scope_context", None)
                        if _sc is not None and getattr(_sc, "registry", None) is not None:
                            from core.net.egress import scope_context_authorizer
                            scope_filter = scope_context_authorizer(_sc)
                        # Pass personas through so the verify phase can run
                        # authenticated identity contexts (enables IDOR /
                        # authenticated-SQLi confirmation). Personas were
                        # already validated by the ScanRequest model.
                        confirmed_findings = await run_verify_phase(
                            session=session,
                            targets=list(target_set),
                            scope_filter=scope_filter,
                            personas=req.personas,
                        )
                        if confirmed_findings:
                            session.findings.bulk_add(confirmed_findings, persist=True)
                            session.log(
                                f"[verify_phase] added {len(confirmed_findings)} "
                                f"confirmed-vuln finding(s) to session"
                            )

                        # --- Phase 2: close the loop — verify omega chains ------
                        # Synthesize hypothesized exploit chains (omega/NEXUS) over
                        # this scan's findings, then live-test each chain's steps
                        # with the SAME VulnVerifier + scope discipline as the probe
                        # phase above. A chain whose steps confirm is PROMOTED to a
                        # verified, evidenced killchain and persisted as a HIGH
                        # issue; unconfirmed chains are never asserted. Best-effort,
                        # scope+host gated, budget-bounded — never kills the scan.
                        try:
                            from core.cortex.chain_arbiter import OmegaChainProposer, ChainContext
                            from core.cortex.chain_verifier import ChainVerifier
                            from core.web.contracts.enums import VulnerabilityClass
                            from core.wraith.mutation_engine import MutationEngine
                            from core.wraith.vuln_verifier import VulnVerifier
                            from urllib.parse import urlparse as _urlparse

                            # Use the just-confirmed findings DIRECTLY (not only
                            # session.findings.get_all(), whose in-memory view can
                            # lag the bulk_add above). Without this, the chain
                            # synthesis raced the persist and saw the SQLi but not
                            # its missing_auth companion → no enabling pair → 0
                            # chains. confirmed_findings is the guaranteed set.
                            _chain_findings = list(confirmed_findings or [])
                            _chain_findings.extend(session.findings.get_all())
                            from core.cortex.chain_hunter import ChainHunter
                            if _chain_findings:
                                _name_to_vc = {
                                    "idor": VulnerabilityClass.IDOR,
                                    "ssrf": VulnerabilityClass.SSRF,
                                    "open redirect": VulnerabilityClass.OPEN_REDIRECT,
                                    "reflected xss": VulnerabilityClass.XSS,
                                    "sqli": VulnerabilityClass.SQLI,
                                    "path traversal": VulnerabilityClass.PATH_TRAVERSAL,
                                }
                                # Hosts the scan actually discovered in-scope — chain
                                # steps may only be probed against these.
                                _inscope_hosts = set()
                                for _t in target_set:
                                    _u = _t if "://" in _t else f"https://{_t}"
                                    _net = _urlparse(_u).netloc
                                    if _net:
                                        _inscope_hosts.add(_net.lower())
                                # First persona enables authenticated IDOR; else anon.
                                _id_headers: Dict[str, str] = {}
                                _id_cookies: Dict[str, str] = {}
                                if req.personas:
                                    try:
                                        from core.wraith.persona_auth import authenticate_persona
                                        _id_headers, _id_cookies = await authenticate_persona(
                                            req.personas[0],
                                            scope_filter=scope_filter,
                                        )
                                    except Exception:
                                        _id_headers, _id_cookies = {}, {}
                                _authed = bool(_id_headers or _id_cookies)
                                _cv_verifier = VulnVerifier(session)
                                _cv_engine = MutationEngine(scope_filter=scope_filter)
                                _cv_probes = {"n": 0}
                                _CV_CAP = 30  # hard cap on chain + escalation probes

                                async def _verify_step(vclass_name: str, url: str):
                                    if _cv_probes["n"] >= _CV_CAP:
                                        return None, "probe budget exhausted"
                                    if (_urlparse(url).netloc or "").lower() not in _inscope_hosts:
                                        return None, "host not in discovered scope"
                                    if scope_filter is not None and not scope_filter(url):
                                        return None, "out of scope"
                                    if vclass_name == "idor" and not (_id_headers or _id_cookies):
                                        return None, "idor needs an authenticated identity"
                                    vc = _name_to_vc.get(vclass_name, VulnerabilityClass.GENERIC)
                                    _cv_probes["n"] += 1
                                    results, _ = await _cv_verifier.verify_finding(
                                        engine=_cv_engine, finding={}, url=url, vuln_class=vc,
                                        headers=_id_headers, cookies=_id_cookies, budget=3,
                                    )
                                    if results:
                                        return True, f"confirmed (confidence={float(results[0][0]):.2f})"
                                    return None, "no signal"  # inconclusive — never a refutation

                                # ── Self-directing hunt (phase 3) ──────────────
                                # synthesize → verify → expand, iterated. A proven
                                # chain's terminal primitive unlocks follow-on vuln
                                # classes (omega enablement); we discover+verify
                                # THOSE specifically, fold confirmations back in,
                                # and re-synthesize — deepening toward higher goals
                                # until it converges. All within one probe budget.
                                async def _synthesize(_findings):
                                    return await OmegaChainProposer().propose(ChainContext(
                                        target=req.target, findings=_findings,
                                        issues=session.issues.get_all(),
                                    ))

                                async def _verify_chains(_chains):
                                    return (await ChainVerifier().verify(_chains, _verify_step))["verified"]

                                async def _expand(_fresh, _findings):
                                    from core.omega.nexus_phase import PRIMITIVE_ENABLEMENT
                                    from core.aegis.nexus.primitives import PrimitiveType
                                    from core.cortex.chain_verifier import PRIMITIVE_TO_VULN_CLASS
                                    from core.wraith.candidate_discovery import discover_candidates
                                    _want = set()
                                    for _v in _fresh:
                                        _raw = getattr(_v.proposal, "raw", {}) or {}
                                        _steps = _raw.get("steps", []) if isinstance(_raw, dict) else []
                                        if not _steps:
                                            continue
                                        try:
                                            _term = PrimitiveType(str(_steps[-1].get("primitive_type")))
                                        except Exception:
                                            continue
                                        for _nxt in PRIMITIVE_ENABLEMENT.get(_term, []):
                                            _vc = PRIMITIVE_TO_VULN_CLASS.get(_nxt.value)
                                            if _vc:
                                                _want.add(_vc)
                                    if not _want or _cv_probes["n"] >= _CV_CAP:
                                        return []
                                    _out: List[Dict[str, Any]] = []
                                    # Capability escalation (phase 4): if a follow-on
                                    # needs auth and we don't have it, PERFORM a login
                                    # SQLi to acquire a session, then probe
                                    # authenticated. This is what lets the hunt
                                    # breach the auth wall instead of converging.
                                    if ("idor" in _want) and not (_id_headers or _id_cookies):
                                        try:
                                            from core.wraith.active_proof import run_capability_acquisition
                                            # The full library tries login-SQLi, then
                                            # default credentials. Forge-elevation
                                            # (alg:none / weak HMAC) fires only when a
                                            # token is already held + verifiable.
                                            _cap_outcome = await run_capability_acquisition(
                                                scan_mode=req.mode,
                                                target=req.target,
                                                manifest=req.owned_lab_manifest,
                                                scope_filter=scope_filter,
                                            )
                                            _cap = _cap_outcome.value if _cap_outcome.admitted else None
                                            if not _cap_outcome.admitted:
                                                session.log(
                                                    f"[capability] active proof refused: "
                                                    f"{_cap_outcome.reason}"
                                                )
                                        except Exception as _cap_exc:
                                            logger.warning("[scan] capability acquire failed: %s", _cap_exc)
                                            _cap = None
                                        if _cap:
                                            _id_headers.update(_cap.headers or {})
                                            _id_cookies.update(_cap.cookies or {})
                                            session.log(f"[capability] session acquired ({_cap.acquirer}) — {_cap.provenance}")
                                            _out.append({
                                                "type": "Authentication Bypass (active verification)",
                                                "severity": "HIGH", "tool": "capability", "target": req.target,
                                                "message": f"session acquired via {_cap.provenance}",
                                                "tags": ["verified", "auth_bypass", "capability", _cap.acquirer],
                                                "families": ["confirmed_vuln"],
                                                "metadata": {"vuln_class": "missing_auth",
                                                             "acquirer": _cap.acquirer,
                                                             "provenance": _cap.provenance},
                                            })
                                    for _url, _label, _vc_name in await discover_candidates(
                                        req.target, scope_filter, max_candidates=60
                                    ):
                                        if _vc_name not in _want or _cv_probes["n"] >= _CV_CAP:
                                            continue
                                        _verdict, _ev = await _verify_step(_vc_name, _url)
                                        if _verdict is True:
                                            # Dynamic — a capability acquired above
                                            # may have authenticated us mid-expand.
                                            _now_authed = bool(_id_headers or _id_cookies)
                                            _out.append({
                                                "type": f"{_vc_name} (active verification)",
                                                "severity": "HIGH", "tool": "vuln_verifier", "target": _url,
                                                "message": f"{_vc_name} confirmed during chain escalation",
                                                "tags": ["verified", "escalation", _vc_name],
                                                "families": ["confirmed_vuln"],
                                                "metadata": {"vuln_class": _vc_name, "authenticated": _now_authed},
                                            })
                                            if not _now_authed:
                                                _out.append({
                                                    "type": "Missing Authentication (active verification)",
                                                    "severity": "MEDIUM", "tool": "vuln_verifier", "target": _url,
                                                    "message": f"unauthenticated {_vc_name} during escalation",
                                                    "tags": ["verified", "missing_auth", "escalation"],
                                                    "families": ["confirmed_vuln"],
                                                    "metadata": {"vuln_class": "missing_auth", "enabled_via": _vc_name},
                                                })
                                    return _out

                                try:
                                    _hunt = await ChainHunter(max_iterations=2).hunt(
                                        _chain_findings, synthesize=_synthesize,
                                        verify_chains=_verify_chains, expand=_expand,
                                    )
                                finally:
                                    _close = getattr(_cv_engine, "close", None)
                                    if callable(_close):
                                        try:
                                            _maybe = _close()
                                            if hasattr(_maybe, "__await__"):
                                                await _maybe
                                        except Exception:
                                            pass

                                for _vc_res in _hunt.verified:
                                    _chain = _vc_res.proposal
                                    session.issues.add_issue({
                                        "title": f"Verified Exploit Chain → {_chain.goal}",
                                        "severity": "HIGH",
                                        "target": req.target,
                                        "data": {
                                            "goal": _chain.goal,
                                            "steps": _chain.steps,
                                            "epistemic": "verified",
                                            "method": "omega-nexus synthesis + live step verification (self-directed)",
                                            "verification": _vc_res.to_dict().get("verification", {}),
                                        },
                                    }, persist=True)
                                # Surface the escalation evidence (auth bypass / IDOR
                                # confirmed mid-hunt) as findings, not just internal
                                # hunt state — they're real verified vulns.
                                if _hunt.findings_added:
                                    session.findings.bulk_add(_hunt.findings_added, persist=True)

                                # DEMONSTRATE data_exfiltration: a chain that *reaches*
                                # the goal proves the steps; here we actually PERFORM the
                                # exfil (bounded UNION dump on the chain's SQLi step) and
                                # attach the dumped rows as proof. Reaching → demonstrated.
                                _exfil_done: set = set()
                                for _vc_res in _hunt.verified:
                                    _chain = _vc_res.proposal
                                    if "exfil" not in str(_chain.goal or "").lower():
                                        continue
                                    _raw = getattr(_chain, "raw", {}) or {}
                                    _sqli_url = next(
                                        (s.get("url") for s in (_raw.get("steps", []) if isinstance(_raw, dict) else [])
                                         if isinstance(s, dict) and str(s.get("primitive_type")) == "sqli_pattern" and s.get("url")),
                                        None,
                                    )
                                    if not _sqli_url or _sqli_url in _exfil_done:
                                        continue
                                    _exfil_done.add(_sqli_url)
                                    if (scope_filter is not None and not scope_filter(_sqli_url)) or _cv_probes["n"] >= _CV_CAP:
                                        continue
                                    try:
                                        from core.wraith.active_proof import run_union_exfiltration
                                        from urllib.parse import parse_qsl as _parse_qsl
                                        _ex_param = next((k for k, _ in _parse_qsl(_urlparse(_sqli_url).query)), "q")
                                        _exfil_outcome = await run_union_exfiltration(
                                            scan_mode=req.mode,
                                            target=req.target,
                                            manifest=req.owned_lab_manifest,
                                            url=_sqli_url,
                                            param=_ex_param,
                                            scope_filter=scope_filter,
                                            max_attempts=40,
                                        )
                                        _exfil = _exfil_outcome.value if _exfil_outcome.admitted else None
                                        if not _exfil_outcome.admitted:
                                            session.log(
                                                f"[exfil] active proof refused: "
                                                f"{_exfil_outcome.reason}"
                                            )
                                    except Exception as _ex_exc:
                                        logger.warning("[scan] exfiltration failed: %s", _ex_exc)
                                        _exfil = None
                                    if _exfil:
                                        session.log(f"[exfil] dumped {_exfil.row_count} credential row(s) from {_exfil.table}")
                                        session.findings.bulk_add([{
                                            "type": "Data Exfiltration (active verification)",
                                            "severity": "CRITICAL", "tool": "exfiltration", "target": _sqli_url,
                                            "message": (f"Extracted {_exfil.row_count} credential rows from "
                                                        f"{_exfil.table} via UNION-based SQL injection"),
                                            "tags": ["verified", "data_exfiltration", "sqli", "critical"],
                                            "families": ["confirmed_vuln"],
                                            "metadata": {"vuln_class": "data_exfiltration",
                                                         "proof": _exfil.to_proof()},
                                        }], persist=True)
                                session.log(
                                    f"[chain_hunt] iterations={_hunt.iterations} "
                                    f"verified={len(_hunt.verified)} "
                                    f"escalation_unlocked={len(_hunt.findings_added)} "
                                    f"top_goal={_hunt.top_goal!r}; probes={_cv_probes['n']}"
                                )
                        except Exception as _cv_exc:
                            logger.error(
                                f"[scan] chain verification failed (nothing promoted): "
                                f"{type(_cv_exc).__name__}: {_cv_exc}",
                                exc_info=True,
                            )

                        # ── Business-logic probe (the UNDEFENDED class) ──────
                        # WAFs/signatures/token-allowlists key off payloads;
                        # business-logic flaws have none — a well-formed authed
                        # request that violates an invariant the server should
                        # enforce but instead trusts from the client. Register a
                        # LOW-priv account (so BFLA findings are real, not "admin
                        # can"), learn write-collection schemas, create throwaway
                        # objects we own, confirm invariant violations, clean up.
                        # Best-effort; never kills the scan.
                        try:
                            import os as _bl_os
                            from core.net.adapter import SentinelHTTPClient as _ScopedHTTPClient
                            from core.net.http_factory import create_async_client as _create_http_client
                            from core.wraith.logic_probe import (
                                acquire_low_priv_session, probe_business_logic,
                                probe_registration_mass_assignment,
                            )
                            from core.wraith.bola_probe import probe_bola, probe_bola_scale
                            from core.cortex.kill_chain import compose_chains
                            from core.wraith.candidate_discovery import _mine_js_endpoints
                            _bl_p = _urlparse(req.target if "://" in req.target else "https://" + req.target)
                            _bl_origin = f"{_bl_p.scheme}://{_bl_p.netloc}"
                            # Bounty-safe execution policy: gate EVERY active request
                            # for this phase behind ONE shared policy + proof budget.
                            # In explicit owned-lab mode the executor is a transparent
                            # pass-through. Every other request mode is constrained.
                            from core.cortex.execution_policy import (
                                ExecutionPolicy as CortexExecutionPolicy,
                                PolicyExecutor,
                            )
                            from core.safety.ownership_registry import OwnershipRegistry
                            _bl_mode = _resolve_business_logic_proof_mode(
                                req,
                                environment_limit=_bl_os.getenv("SENTINEL_PROOF_MODE"),
                            )
                            _bl_follow = False

                            _bl_hdrs = {"User-Agent": "SentinelForge-Logic"}
                            _bl_bb = _bl_os.getenv("SENTINEL_GHOST_BB_VALUE", "").strip()
                            if _bl_bb:
                                _bl_hdrs[_bl_os.getenv("SENTINEL_GHOST_BB_HEADER", "X-Bug-Bounty").strip()] = _bl_bb
                            if _bl_mode != ProofMode.LAB:
                                # Canary identity — make the traffic obviously researcher-created.
                                _bl_hdrs["User-Agent"] = (
                                    f"SentinelForge (authorized security test; "
                                    f"researcher={_bl_os.getenv('SENTINEL_RESEARCHER_HANDLE') or 'n/a'}; "
                                    f"program={_bl_os.getenv('SENTINEL_PROGRAM') or 'n/a'})")

                            async def _bl_http_request(
                                method,
                                url,
                                *,
                                body=None,
                                headers=None,
                                cookies=None,
                            ):
                                async with _create_http_client(
                                    timeout=10.0,
                                    follow_redirects=False,
                                    cookies=cookies or None,
                                ) as _underlying:
                                    _client = _ScopedHTTPClient(
                                        context=scope_context,
                                        underlying_client=_underlying,
                                    )
                                    return await _client.request(
                                        method,
                                        url,
                                        json=body,
                                        headers=headers or {},
                                        follow_redirects=_bl_follow,
                                    )

                            async def _bl_send_raw(method, url, body=None, _auth=None):
                                if scope_filter is not None and not scope_filter(url):
                                    return 599, {}
                                _h = dict(_bl_hdrs)
                                if _auth:
                                    _h["Authorization"] = f"Bearer {_auth}"
                                _r = await _bl_http_request(
                                    method,
                                    url,
                                    body=body,
                                    headers=_h,
                                )
                                try:
                                    _j = _r.json()
                                except Exception:
                                    _j = {}
                                return _r.status_code, _j

                            # Proof-backed ownership: a CROSS_OBJECT_READ in bounty_safe is
                            # only allowed against an object a researcher persona provably
                            # CREATED this session (populated at the seam from OWNED_CREATE
                            # responses). Harmless in lab (the ownership guard is skipped there).
                            _bl_policy = CortexExecutionPolicy(
                                _bl_mode,
                                scope_filter=scope_filter,
                                ownership_registry=OwnershipRegistry(),
                            )
                            _bl_send = PolicyExecutor(_bl_send_raw, _bl_policy).send

                            # Blunt routing: only an explicit owned-lab request may
                            # self-register or enumerate. Bounty-safe uses the owned
                            # two-persona proof; passive performs no active setup.
                            _bl_sess = (
                                await acquire_low_priv_session(_bl_origin, _bl_send)
                                if _bl_mode == ProofMode.LAB
                                and req.authorization_envelope_id is None
                                else None
                            )
                            if _bl_sess:
                                _bl_token, _bl_ctx = _bl_sess

                                async def _bl_authed(method, url, body=None):
                                    return await _bl_send(method, url, body, _auth=_bl_token)

                                _bl_colls = sorted({
                                    "/api/" + u.split("/api/", 1)[1].split("/")[0].split("?")[0]
                                    for u in _mine_js_endpoints(req.target, scope_filter) if "/api/" in u
                                })
                                _bl_findings = await probe_business_logic(
                                    req.target, _bl_authed, _bl_colls, context=_bl_ctx,
                                )
                                if _bl_findings:
                                    session.findings.bulk_add(_bl_findings, persist=True)

                                # Mass assignment on registration — privilege fields
                                # (admin/role/isVerified/…) the client must not set.
                                # Reuses the proven register shape; confirmed
                                # differentially via a directory read-back. The most
                                # universal undefended class — travels across targets
                                # where Juice-Shop-specific invariants do not.
                                _bl_reg = _bl_ctx.get("_register")
                                _bl_ma = []
                                if _bl_reg:
                                    _bl_ma = await probe_registration_mass_assignment(
                                        _bl_origin, _bl_send, _bl_reg, max_fields=10,
                                    )
                                    if _bl_ma:
                                        session.findings.bulk_add(_bl_ma, persist=True)

                                # Cross-principal BOLA / IDOR (OWASP API #1). Acquires
                                # its OWN two distinct principals; confirmed only when
                                # attacker B reads victim A's private data (a marker B
                                # could not have supplied). The undefended frontier and
                                # the single largest real-world API bounty class.
                                def _bl_authed_for(_tok):
                                    async def _s(method, url, body=None):
                                        return await _bl_send(method, url, body, _auth=_tok)
                                    return _s

                                _bl_bola = await probe_bola(
                                    req.target, register_post=_bl_send,
                                    authed_send=_bl_authed_for,
                                )
                                if _bl_bola:
                                    session.findings.bulk_add(_bl_bola, persist=True)

                                # Object-graph BOLA at scale: one low-priv principal
                                # walks object id spaces and reads the whole
                                # population's private data — confirmed by a distinct-
                                # owner differential (systemic, not a single read).
                                _bl_bscale = await probe_bola_scale(
                                    req.target, register_post=_bl_send,
                                    authed_send=_bl_authed_for, js_collections=_bl_colls,
                                )
                                if _bl_bscale:
                                    session.findings.bulk_add(_bl_bscale, persist=True)

                                # Kill-chain composer: ACTIVELY verify the confirmed
                                # primitives compose into real exploit chains —
                                # privilege escalation (mass assignment → admin-only op,
                                # each hop executed: normal denied, escalated allowed)
                                # mass data exposure (a fresh anonymous account →
                                # systemic BOLA, re-verified end-to-end); and
                                # escalation-amplified BOLA (low-priv denied an object,
                                # self-escalates via profile mass assignment, then reads
                                # it). Emits VERIFIED exploit chains, not isolated findings.
                                _bl_priv = next(
                                    (f for f in _bl_ma
                                     if (f.get("metadata") or {}).get("klass") == "privilege"),
                                    None,
                                )
                                # Object URLs the scan surfaced — the amplification engine
                                # filters these to the ones the baseline is denied.
                                _bl_amp_refs = [f["target"] for f in (_bl_bola or [])
                                                if isinstance(f, dict) and f.get("target")]
                                _bl_chains = []
                                if _bl_reg and _bl_ctx.get("_login") and (_bl_priv or _bl_bscale or _bl_amp_refs):
                                    _bl_kc = await compose_chains(
                                        req.target,
                                        register=_bl_reg, login=_bl_ctx["_login"],
                                        post=_bl_send, authed_send=_bl_authed_for,
                                        mass_assign_finding=_bl_priv, scale_findings=_bl_bscale,
                                        baseline_send=_bl_authed, candidate_refs=_bl_amp_refs,
                                    )
                                    _bl_chains = [c.to_finding() for c in _bl_kc]
                                    if _bl_chains:
                                        session.findings.bulk_add(_bl_chains, persist=True)
                                session.log(
                                    f"[logic] low-priv session acquired; "
                                    f"{len(_bl_findings)} business-logic flaw(s) across "
                                    f"{len(_bl_colls)} collection(s); "
                                    f"{len(_bl_ma)} mass-assignment flaw(s); "
                                    f"{len(_bl_bola)} BOLA flaw(s); "
                                    f"{len(_bl_bscale)} systemic-BOLA flaw(s); "
                                    f"{len(_bl_chains)} VERIFIED kill chain(s)"
                                )

                            # Persona-based escalation-amplified BOLA (ENUMERATION —
                            # explicit owned-lab mode only). Reaches login-only /
                            # opaque-id targets;
                            # autonomously enumerates object refs then verifies escalation
                            # expands access. All constrained modes skip this enumeration.
                            if req.personas and _bl_mode == ProofMode.LAB:
                                try:
                                    from core.wraith.persona_auth import authenticate_persona
                                    from core.cortex.escalation_amplification import discover_candidate_refs
                                    from core.cortex.kill_chain import compose_amplified_bola_chain
                                    _amp_h, _amp_c = await authenticate_persona(
                                        req.personas[0],
                                        scope_filter=scope_filter,
                                    )
                                    if _amp_h or _amp_c:
                                        async def _amp_send_raw(method, url, body=None):
                                            if scope_filter is not None and not scope_filter(url):
                                                return 599, {}
                                            _h = dict(_bl_hdrs)
                                            _h.update(_amp_h)
                                            _r = await _bl_http_request(
                                                method,
                                                url,
                                                body=body,
                                                headers=_h,
                                                cookies=_amp_c,
                                            )
                                            try:
                                                _j = _r.json()
                                            except Exception:
                                                _j = {}
                                            return _r.status_code, _j

                                        # Gate through the SAME shared policy/budget.
                                        _amp_send = PolicyExecutor(_amp_send_raw, _bl_policy).send
                                        _amp_refs = await discover_candidate_refs(_bl_origin, _amp_send)
                                        _amp_chain = await compose_amplified_bola_chain(
                                            req.target, baseline_send=_amp_send, candidate_refs=_amp_refs,
                                        )
                                        if _amp_chain:
                                            session.findings.bulk_add([_amp_chain.to_finding()], persist=True)
                                            session.log(
                                                f"[logic] escalation-amplified BOLA verified "
                                                f"({len(_amp_refs)} refs enumerated): {_amp_chain.goal}"
                                            )
                                except Exception as _amp_exc:
                                    logger.error(
                                        f"[scan] amplification probe failed: "
                                        f"{type(_amp_exc).__name__}: {_amp_exc}",
                                        exc_info=True,
                                    )

                            # ── Bounty-safe path: owned two-persona BOLA proof ──
                            # Confirm a cross-object read with TWO researcher-owned test
                            # personas and ONE object — no enumeration, no self-signup
                            # (real programs gate it with email verify / CAPTCHA / anti-
                            # abuse). Requires two personas supplied.
                            if _bl_mode == ProofMode.BOUNTY_SAFE:
                                if len(req.personas or []) >= 2:
                                    try:
                                        from core.wraith.persona_auth import authenticate_persona
                                        from core.wraith.owned_proof import prove_owned_cross_read, with_restraint
                                        from core.wraith.self_escalation import prove_self_escalation
                                        from core.cortex.minimal_amplification import (
                                            prove_minimal_escalation_amplified_bola)
                                        from core.safety.provenance import ProvenanceSink

                                        # ONE conduct trail (Merkle chain over the existing
                                        # replay substrate) shared by both personas — the
                                        # executor seam is the last common checkpoint before
                                        # any proof request, so nothing can be recorded that
                                        # wasn't actually attempted.
                                        _prov = ProvenanceSink()
                                        _prov.record_context(target=req.target, proof_mode=str(_bl_mode),
                                                             policy_digest=_bl_policy.digest())

                                        import hashlib as _hashlib
                                        import os as _os
                                        from pathlib import Path as _Path
                                        _cap_dir = _Path(_os.getenv("SENTINEL_DATA_DIR",
                                                         str(_Path.home() / ".sentinelforge"))) / "capsules"

                                        def _mk_persona_executor(_ph, _pc):
                                            async def _raw(method, url, body=None):
                                                if scope_filter is not None and not scope_filter(url):
                                                    return 599, {}
                                                _hh = dict(_bl_hdrs)
                                                _hh.update(_ph)
                                                _r = await _bl_http_request(
                                                    method,
                                                    url,
                                                    body=body,
                                                    headers=_hh,
                                                    cookies=_pc,
                                                )
                                                try:
                                                    _j = _r.json()
                                                except Exception:
                                                    _j = {}
                                                return _r.status_code, _j
                                            # Share the ONE policy/budget AND conduct trail.
                                            return PolicyExecutor(_raw, _bl_policy, provenance=_prov)

                                        _pa_h, _pa_c = await authenticate_persona(
                                            req.personas[0], scope_filter=scope_filter,
                                        )  # accessor A
                                        _pb_h, _pb_c = await authenticate_persona(
                                            req.personas[1], scope_filter=scope_filter,
                                        )  # owner B
                                        _exA = _mk_persona_executor(_pa_h, _pa_c)
                                        _exB = _mk_persona_executor(_pb_h, _pb_c)

                                        # The proof is a handful of requests but runs at
                                        # the tail of the scan; shield proof+persist so a
                                        # walk-away/teardown can't cancel it mid-read and
                                        # lose the finding.
                                        async def _relogin_A():
                                            _h2, _c2 = await authenticate_persona(
                                                req.personas[0], scope_filter=scope_filter,
                                            )
                                            return (_mk_persona_executor(_h2, _c2).send
                                                    if (_h2 or _c2) else None)

                                        # Optional per-scan tuning for the composed proof
                                        # (which sensitive object types are safe to create
                                        # as owned test objects, and which roles to try).
                                        _amp_objects = session.knowledge.get("bounty_object_types")
                                        _amp_roles = session.knowledge.get("bounty_escalation_roles")

                                        def _cite_provenance(_finding):
                                            # Attach the conduct trail's verifiable head to the
                                            # finding BEFORE persist (so it travels into the DB).
                                            # sentinel_provenance_root is DISTINCT from any
                                            # target-observed ledger_root a submitter later stamps.
                                            _md = _finding.setdefault("metadata", {})
                                            _root = _prov.root()
                                            _md["provenance_kind"] = "sentinel_scan_capsule"
                                            _md["sentinel_provenance_root"] = _root
                                            _md["provenance_event_range"] = _prov.event_range()
                                            _summary = _prov.summary()
                                            # Persist the full conduct trail as a downloadable .capsule
                                            # artifact (named by root, so file ⇄ finding stay consistent).
                                            # The report references it by id/sha — it never inlines it.
                                            if _root:
                                                try:
                                                    _cap_id = f"scan_{session.id}_{_root[:12]}"
                                                    _cap_path = _cap_dir / f"{_cap_id}.capsule"
                                                    _prov.export_capsule(
                                                        _cap_path, capsule_id=_cap_id,
                                                        config={"target": req.target, "proof_mode": str(_bl_mode)},
                                                        policy_digest=_bl_policy.digest())
                                                    _cap_sha = "sha256:" + _hashlib.sha256(
                                                        _cap_path.read_bytes()).hexdigest()
                                                    _summary.update({"capsule_id": _cap_id, "capsule_sha256": _cap_sha,
                                                                     "capsule_path": str(_cap_path)})
                                                    _md["capsule_id"] = _cap_id
                                                    _md["capsule_sha256"] = _cap_sha
                                                except Exception as _cap_exc:
                                                    logger.warning("[bounty] capsule export failed: %s: %s",
                                                                   type(_cap_exc).__name__, _cap_exc)
                                                    _summary["capsule_export_available"] = False
                                            _md["sentinel_provenance"] = _summary
                                            return _finding

                                        async def _run_bounty_proofs():
                                            # 0. PREFERRED: the composed, submission-grade proof —
                                            #    an authorization state-transition (the SAME object
                                            #    denied before a self-role change, allowed after).
                                            #    If it lands it supersedes the two fragment proofs
                                            #    (and has spent the single cross-read budget), so stop.
                                            _amp = await prove_minimal_escalation_amplified_bola(
                                                req.target, owner_send=_exB.send, accessor_send=_exA.send,
                                                owner_persona=(req.personas[1].get("name") or "B"),
                                                accessor_persona=(req.personas[0].get("name") or "A"),
                                                object_types=_amp_objects, escalation_values=_amp_roles,
                                            )
                                            if _amp:
                                                _ampf = _cite_provenance(with_restraint(
                                                    _amp.to_finding(), executors=[_exA, _exB]))
                                                session.findings.bulk_add([_ampf], persist=True)
                                                _d = _ampf["metadata"]["authorization_matrix_delta"]
                                                session.log(
                                                    f"[bounty] escalation-amplified BOLA (composed) "
                                                    f"confirmed: {_amp.object_ref} "
                                                    f"delta={_d['principal_before']}→{_d['principal_after']} "
                                                    f"{_d['resource']}/{_d['scope']} {_d['expected']}→{_d['actual']}"
                                                )
                                                return
                                            # 1. Owned two-persona BOLA (one object, one read).
                                            _owned = await prove_owned_cross_read(
                                                req.target, owner_send=_exB.send, accessor_send=_exA.send,
                                                owner_persona=(req.personas[1].get("name") or "B"),
                                                accessor_persona=(req.personas[0].get("name") or "A"),
                                            )
                                            if _owned:
                                                _of = _cite_provenance(with_restraint(
                                                    _owned.to_finding(), executors=[_exA, _exB]))
                                                session.findings.bulk_add([_of], persist=True)
                                                session.log(
                                                    f"[bounty] owned two-persona BOLA confirmed: "
                                                    f"{_owned.read_endpoint} "
                                                    f"(restraint={_of['metadata']['restraint']})"
                                                )
                                            # 2. Least-spicy self-escalation on persona A's OWN
                                            #    account — confirm the privilege field sticks by
                                            #    reflection (never wield it); report confidence.
                                            _se = await prove_self_escalation(
                                                req.target, send=_exA.send, relogin=_relogin_A)
                                            if _se:
                                                _sef = _cite_provenance(with_restraint(
                                                    _se.to_finding(), executors=[_exA, _exB]))
                                                session.findings.bulk_add([_sef], persist=True)
                                                session.log(
                                                    f"[bounty] self-escalation confirmed "
                                                    f"({_se.confidence}): {_se.baseline_value}"
                                                    f"→{_se.escalated_value}"
                                                )

                                        await asyncio.shield(_run_bounty_proofs())
                                    except Exception as _op_exc:
                                        logger.error(
                                            f"[scan] owned-proof failed: "
                                            f"{type(_op_exc).__name__}: {_op_exc}",
                                            exc_info=True,
                                        )
                                else:
                                    session.log("[bounty] owned proof skipped: "
                                                "requires_two_researcher_owned_personas")

                            # Restraint record — what the proof budget spent and what
                            # the policy refused (surfaces in logs; feeds report later).
                            if _bl_mode != ProofMode.LAB:
                                session.log(
                                    f"[policy] proof_mode={_bl_mode}; "
                                    f"spent={_bl_policy.budget.snapshot()}"
                                )
                        except Exception as _bl_exc:
                            logger.error(
                                f"[scan] business-logic probe failed: "
                                f"{type(_bl_exc).__name__}: {_bl_exc}",
                                exc_info=True,
                            )
                    except Exception as _vp_exc:
                        # Verification-phase failures must NEVER kill the scan
                        # — recon results stand on their own. Log and move on.
                        logger.error(
                            f"[scan] verify phase failed: "
                            f"{type(_vp_exc).__name__}: {_vp_exc}",
                            exc_info=True,
                        )

                # ── Finding verification gate ───────────────────────────────
                # Before results are surfaced, re-test passive issues against
                # the live target and dedup. An issue the target itself
                # disproves (header actually present, verb blocked, cookie
                # secure, admin behind auth) is hidden rather than presented as
                # fact; dedup duplicates collapse to one. This is what stops
                # Sentinel emitting generic-scanner noise (a real run collapsed
                # 629 HIGH/MED issues to 1).
                #
                # /results reads from the DB, and an issue's primary key is a
                # content hash, so we can't mutate rows in place — instead we
                # compute which rows SURVIVE the gate (keep_ids) and flip the
                # non-destructive `suppressed` flag on every other row for this
                # session. Suppressed rows are preserved (recoverable), just
                # hidden. Active modes only (the gate issues live requests); a
                # gate failure never kills a scan and never suppresses anything.
                if (
                    req.mode in ("standard", "bug_bounty", "bounty")
                    and not behavioral_phase_only
                ):
                    if session.issues.get_all():
                        await _recheck_h1_active_phase("finding_verification")
                    try:
                        from core.toolkit.finding_verifier import (
                            gate as _verify_gate,
                            finding_id as _finding_id,
                        )
                        # `db` is assigned later in _runner(), making it function-
                        # local; fetch the singleton here to avoid UnboundLocalError.
                        db = Database.instance()
                        _issues_before = session.issues.get_all()
                        if _issues_before:
                            from core.net.egress import scope_context_authorizer

                            _rep = await _verify_gate(
                                _issues_before,
                                drop_refuted=True,
                                scope_filter=scope_context_authorizer(scope_context),
                            )
                            _keep = _rep["keep_ids"]
                            # Suppress every original row whose id didn't survive
                            # (refuted findings + dedup-collapsed duplicates).
                            _suppress_ids = [
                                _id for _id in map(_finding_id, _issues_before)
                                if _id not in _keep
                            ]
                            _n = await db.suppress_issues(
                                session.id, _suppress_ids,
                                reason="verification-gate refuted/deduped",
                            )
                            # Keep the in-memory store consistent with what the
                            # operator now sees. persist=False: the DB is already
                            # authoritative here, and re-saving annotated dicts
                            # would mint new content-hash rows.
                            session.issues.replace_all(_rep["kept"], persist=False)
                            _c = _rep["counts"]
                            session.log(
                                f"[verify_gate] issues {_rep['input_count']} -> "
                                f"{_rep['kept_count']} surfaced; suppressed {_n} "
                                f"(deduped {_c.get('deduped')}, refuted {_c.get('refuted')}, "
                                f"confirmed {_c.get('confirmed')}, "
                                f"unverifiable {_c.get('unverifiable')})"
                            )
                    except Exception as _vg_exc:
                        logger.error(
                            f"[scan] verify gate failed (issues left unchanged): "
                            f"{type(_vg_exc).__name__}: {_vg_exc}",
                            exc_info=True,
                        )

                if (account_flow_plan is not None
                        and getattr(account_flow_plan.profile, "recorded_research", None) is not None):
                    from core.server.h1_recorded_research import run_recorded_research

                    # Initial research consumes a completed immutable witness.
                    # Keep outward scan status running until its continuation
                    # ends, and preserve this row if later actions fail.
                    session.status = "completed"
                    session.end_time = time.time()
                    db = Database.instance()
                    await db.init()
                    await db.blackbox.enqueue(db._save_session_impl, session.to_dict())
                    await db.blackbox.flush()
                    original_witness_persisted = True
                    state.scan_state["account_flow"]["recorded_research"] = {"status": "running"}
                    try:
                        result = await run_recorded_research(
                            plan=account_flow_plan, session=session,
                            scope_filter=_behavioral_scan_scope_authorizer(session),
                            cancel_requested=state.cancel_requested,
                        )
                    except BaseException as exc:
                        reason = getattr(exc, "detail", str(exc))
                        if not isinstance(reason, str) or not re.fullmatch(r"[a-z0-9_]{1,160}", reason):
                            reason = "recorded_research_incomplete"
                        state.scan_state["account_flow"]["recorded_research"] = {
                            "status": "cancelled" if isinstance(exc, asyncio.CancelledError) else "incomplete",
                            "reason": reason, "source_scan_id": session.id,
                        }
                        raise
                    state.scan_state["account_flow"]["recorded_research"] = result

                state.scan_state["status"] = "completed"
                state.scan_state["finished_at"] = datetime.now(timezone.utc).isoformat()

                # Mirror engine-state into the ScanSession object so to_dict()
                # serializes the terminal state. Without this, session.status
                # stays "Created" and end_time stays None — see Bug #4.
                session.status = "completed"
                session.end_time = time.time()

                duration = time.time() - start_time
                event_bus.emit_scan_completed("completed", len(session.findings.get_all()), duration, scan_id=session.id)

                # Close per-scan log file
                session.close_log_file()

                # Persist final session state including logs
                db = Database.instance()
                await db.init()
                await db.blackbox.enqueue(db._save_session_impl, session.to_dict())
                await db.blackbox.flush()

            except asyncio.CancelledError:
                state.scan_state["status"] = "cancelled"
                if not original_witness_persisted:
                    session.status = "cancelled"
                    session.end_time = time.time()
                duration = time.time() - start_time
                event_bus.emit_scan_completed("cancelled", len(session.findings.get_all()), duration, scan_id=session.id)

                # Close per-scan log file
                session.close_log_file()

                # Persist final session state including logs
                db = Database.instance()
                await db.init()
                await db.blackbox.enqueue(db._save_session_impl, session.to_dict())
                await db.blackbox.flush()

            except Exception as e:
                state.scan_state["status"] = "error"
                if not original_witness_persisted:
                    session.status = "error"
                    session.end_time = time.time()
                logger.error(f"Scan error: {e}", exc_info=True)
                payload = {"error": str(e), "target": req.target, "scan_id": session.id}
                if isinstance(e, SentinelError):
                    payload["error_code"] = e.code.value
                    payload["error_details"] = e.details
                event_bus.emit(
                    GraphEvent(
                        type=GraphEventType.SCAN_FAILED,
                        payload=payload,
                        scan_id=session.id,
                    )
                )

                # Close per-scan log file
                session.close_log_file()

                # Persist final session state including logs
                db = Database.instance()
                await db.init()
                await db.blackbox.enqueue(db._save_session_impl, session.to_dict())
                await db.blackbox.flush()

            finally:
                # Disconnect ActionDispatcher subscriber so stale closures
                # don't fire on the next scan's session.
                try:
                    _action_dispatcher.action_approved.disconnect(_on_action_approved)
                    logger.info("[ActionBridge] Disconnected action_approved for session %s", session.id)
                except Exception:
                    pass
                # Clear the dispatch_tool reference
                if state.scan_state.get("_dispatch_tool"):
                    state.scan_state["_dispatch_tool"] = None

        state.active_scan_task = asyncio.create_task(_runner())
        return session.id

@router.post("/start", dependencies=[Depends(verify_sensitive_token)], status_code=202)
async def start_scan(req: ScanRequest):
    logger.info(f"Scan start request received for target: {req.target}")
    session_id = await begin_scan_logic(req)
    return {"session_id": session_id, "status": "started"}

@router.post("/cancel", dependencies=[Depends(verify_sensitive_token)])
async def cancel_scan():
    from fastapi.responses import Response

    state = get_state()
    async with state.scan_lock:
        if not state.active_scan_task or state.active_scan_task.done():
            return Response(status_code=409)

        state.cancel_requested.set()
        state.active_scan_task.cancel()
        return Response(status_code=202)

@router.get("/status", dependencies=[Depends(verify_token)])
async def get_scan_status():
    return get_state().scan_state

@router.get("/sessions/{session_id}/findings", dependencies=[Depends(verify_token)])
async def get_session_findings(session_id: str):
    """
    Retrieve all findings for a specific session.
    Fallback endpoint when WebSocket connection is lost.
    """
    from core.epistemic.ledger import load_canonical_session_read_model

    findings = load_canonical_session_read_model(session_id).finding_views()
    return {"session_id": session_id, "findings": findings, "count": len(findings)}

@router.get("/sessions/{session_id}/evidence", dependencies=[Depends(verify_token)])
async def get_session_evidence(session_id: str):
    """
    Retrieve all evidence for a specific session.
    """
    from core.epistemic.ledger import load_canonical_session_read_model

    evidence = load_canonical_session_read_model(session_id).evidence_views()
    return {"session_id": session_id, "evidence": evidence, "count": len(evidence)}

@router.get("/sessions/{session_id}/issues", dependencies=[Depends(verify_token)])
async def get_session_issues(session_id: str):
    """
    Retrieve all issues for a specific session.
    """
    db = Database.instance()
    from core.epistemic.ledger import load_canonical_session_read_model

    read_model = load_canonical_session_read_model(session_id)
    issues = read_model.filter_cited_issues(await db.get_issues(session_id))
    return {"session_id": session_id, "issues": issues, "count": len(issues)}

def _lift_sentinel_provenance(surfaced: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Pick the richest conduct-provenance block carried by the surfaced findings.
    The scan-scoped ProvenanceSink is gone by report time, but its root travels with
    the DB-backed finding (metadata.sentinel_provenance), so the report reconstructs
    the conduct summary from there."""
    best: Optional[Dict[str, Any]] = None
    for f in surfaced:
        p = (f.get("metadata") or {}).get("sentinel_provenance")
        if p and p.get("root") and (best is None or p.get("events", 0) >= best.get("events", 0)):
            best = p
    return best


async def _verified_h1_scan_evidence(session_id: str):
    """Admit historical effects and child assessments through the scan lead."""

    from core.base.scope import canonical_origin
    from core.behavior.native_scan_lead_store import (
        H1NativeScanLeadDenied, load_h1_scan_lead_manifest_optional,
    )
    from core.behavior.normalize import stable_hash
    from core.bounty.h1_scan_assessment_link import (
        H1ScanAssessmentLinkDenied, H1ScanAssessmentLinkStore,
    )

    saved = await Database.instance().get_session(session_id)
    if not isinstance(saved, dict):
        return None, ()
    summary = saved.get("behavioral_one_click") if isinstance(saved, dict) else None
    lineage = summary.get("native_artifact_lineage") if isinstance(summary, dict) else None
    try:
        manifest = load_h1_scan_lead_manifest_optional(session_id)
        if manifest is None:
            if isinstance(lineage, dict) and "lead_manifest_digest" in lineage:
                raise H1NativeScanLeadDenied("h1_scan_report_manifest_missing")
            return None, ()
        review = saved.get("h1_report_review")
        target = saved.get("target")
        origin = canonical_origin(target) if isinstance(target, str) else None
        public_candidates = lineage.get("candidates") if isinstance(lineage, dict) else None
        if (
            manifest.scan_target_ref != stable_hash("h1_scan_target", target)
            or origin is None
            or not manifest.leads
            or any(lead.target_origin != origin.as_url() for lead in manifest.leads)
            or not isinstance(review, dict)
            or review.get("source") != "h1_active_scope"
            or review.get("review_digest") != manifest.leads[0].review_digest
        ):
            raise H1NativeScanLeadDenied("h1_scan_report_lead_changed")
        if (
            isinstance(summary, dict)
            and "native_artifact_lineage" in summary
            and not isinstance(lineage, dict)
        ):
            raise H1NativeScanLeadDenied("h1_scan_report_summary_changed")
        if getattr(manifest, "schema_version", 1) == 2:
            from core.behavior.native_scan_lead_store import h1_zero_lineage_digest

            if (
                saved.get("status") != "completed"
                or not isinstance(summary, dict)
                or summary.get("status") != "completed_no_finding"
                or summary.get("receipt_state") != "completed"
                or summary.get("receipt_reused") is not False
                or summary.get("receipt_id") != manifest.original_witness_receipt_id
                or not isinstance(lineage, dict)
                or lineage.get("capture_ref") != manifest.original_capture_ref
                or "lead_manifest_digest" in lineage
                or h1_zero_lineage_digest(lineage) != manifest.original_lineage_digest
            ):
                raise H1NativeScanLeadDenied("h1_scan_report_original_summary_changed")
        elif isinstance(lineage, dict) and (
            lineage.get("status") != "analyzed"
            or lineage.get("capture_ref") != manifest.capture_ref
            or (
                "lead_manifest_digest" in lineage
                and lineage["lead_manifest_digest"] != manifest.lead_manifest_digest
            )
            or not isinstance(public_candidates, list)
            or lineage.get("candidate_count") != len(manifest.leads)
            or [
                (item.get("candidate_id"), item.get("shape_ref"))
                for item in public_candidates if isinstance(item, dict)
            ] != [(lead.candidate_id, lead.shape_ref) for lead in manifest.leads]
            or len(public_candidates) != len(manifest.leads)
        ):
            raise H1NativeScanLeadDenied("h1_scan_report_summary_changed")
        links = await H1ScanAssessmentLinkStore().list_verified(
            session_id,
            admitted_manifest_digests={manifest.lead_manifest_digest},
        )
        admitted_candidates = {lead.candidate_id for lead in manifest.leads}
        linked_candidates = [link.original_candidate_id for link in links]
        if (
            len(linked_candidates) != len(set(linked_candidates))
            or any(candidate_id not in admitted_candidates for candidate_id in linked_candidates)
        ):
            raise H1ScanAssessmentLinkDenied("h1_scan_assessment_candidate_changed")
        return manifest, links
    except (H1NativeScanLeadDenied, H1ScanAssessmentLinkDenied, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=409, detail="Linked assessment proof could not be verified.",
        ) from exc


async def _h1_initial_scan_cleanup(session_id: str, manifest: Any):
    """Read the durable initial-resource reminder without performing cleanup."""

    from core.data.h1_owned_cleanup_obligations import (
        H1OwnedCleanupObligationDenied, H1_OWNED_CLEANUP_OBLIGATIONS,
    )

    if manifest is not None and getattr(manifest, "schema_version", 1) != 2:
        return None
    try:
        row = await H1_OWNED_CLEANUP_OBLIGATIONS.get_for_source_scan(session_id)
        if manifest is not None:
            lead = manifest.leads[0]
            expected = {
                "source_scan_id": session_id,
                "capture_role": "initial_scan_lead",
                "obligation_ref": manifest.cleanup_obligation_ref,
                "capture_ref": lead.capture_ref,
                "candidate_id": lead.candidate_id,
                "h1_program_handle": lead.program_handle,
                "h1_review_digest": lead.review_digest,
                "target_origin": lead.target_origin,
                "owner_persona_id": lead.source_persona_id,
                "member_persona_id": lead.peer_persona_id,
                "envelope_id": lead.envelope_id,
            }
            if row is None or any(row.get(key) != value for key, value in expected.items()):
                raise H1OwnedCleanupObligationDenied("h1_initial_cleanup_binding_changed")
        if row is None:
            return None
        result = {key: row.get(key) for key in (
            "obligation_ref", "source_scan_id", "state", "capture_ref", "candidate_id",
            "retirement_receipt_id", "verified_receipt_id",
        )}
        if row.get("state") == "verified":
            if manifest is None:
                raise H1OwnedCleanupObligationDenied("h1_initial_cleanup_manifest_required")
            proof = await H1_OWNED_CLEANUP_OBLIGATIONS.verified_initial_cleanup_proof(
                source_scan_id=session_id, manifest_digest=manifest.lead_manifest_digest,
            )
            if proof is None:
                raise H1OwnedCleanupObligationDenied("h1_initial_cleanup_verification_required")
            result["verification"] = proof
        return result
    except H1OwnedCleanupObligationDenied as exc:
        raise HTTPException(status_code=409, detail="Initial owned cleanup could not be verified.") from exc


@router.get("/sessions/{session_id}/h1-guided-leads", dependencies=[Depends(verify_token)])
async def get_session_h1_guided_leads(session_id: str):
    """Expose content-free guided leads separately from the original scan result."""

    if not isinstance(await Database.instance().get_session(session_id), dict):
        raise HTTPException(status_code=404, detail="Scan session not found.")
    manifest, _ = await _verified_h1_scan_evidence(session_id)
    cleanup = await _h1_initial_scan_cleanup(session_id, manifest)
    leads = [] if manifest is None else [{
        "scan_id": lead.scan_id,
        "capture_ref": lead.capture_ref,
        "candidate_id": lead.candidate_id,
        "shape_ref": lead.shape_ref,
        "lead_manifest_digest": lead.lead_manifest_digest,
        "witness_receipt_id": lead.witness_receipt_id,
        "cleanup_obligation_ref": getattr(lead, "cleanup_obligation_ref", None),
    } for lead in manifest.leads]
    return {
        "session_id": session_id,
        "status": "lead_retained" if leads else "cleanup_pending" if cleanup else "no_guided_lead",
        "finding_authority": False,
        "promotion_authority": False,
        "leads": leads,
        "cleanup_obligation": cleanup,
        "cleanup_verification": cleanup.get("verification") if cleanup else None,
    }


@router.get("/sessions/{session_id}/bounty-report", dependencies=[Depends(verify_token)])
async def get_session_bounty_report(
    session_id: str,
    min_severity: str = "LOW",
    format: str = "markdown",
    platform: str = "hackerone",
):
    """Render receipt-bound candidates, including verified H1 scan descendants."""

    from core.behavior.receipts import ReceiptStoreError
    from core.epistemic.ledger import load_canonical_session_read_model
    from core.reporting.submission_candidate import (
        candidate_report_payload,
        render_submission_candidate,
        resolve_submission_candidate,
    )
    from core.verify.workbench import CandidateWorkbenchStore

    severity_order = {
        "INFO": 0,
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4,
    }
    minimum = min_severity.upper()
    if minimum not in severity_order:
        raise HTTPException(status_code=400, detail="Unsupported minimum severity")
    report_format = format.lower()
    if report_format not in {"markdown", "json"}:
        raise HTTPException(status_code=400, detail="Unsupported report format")
    if platform not in {"hackerone", "bugcrowd", "intigriti"}:
        raise HTTPException(status_code=400, detail="Unsupported report platform")
    manifest, linked = (
        await _verified_h1_scan_evidence(session_id)
        if platform == "hackerone" else (None, ())
    )
    initial_cleanup = (
        await _h1_initial_scan_cleanup(session_id, manifest)
        if manifest is not None and getattr(manifest, "schema_version", 1) == 2 else None
    )
    scan_effect_outcomes: list[dict[str, Any]] = []
    if manifest is not None:
        from core.behavior.h1_scan_effect_outcome_store import (
            H1ScanEffectOutcomeDenied, load_h1_scan_effect_outcome,
        )

        try:
            for lead in manifest.leads:
                outcome = load_h1_scan_effect_outcome(lead=lead)
                if outcome is not None:
                    scan_effect_outcomes.append({
                        "outcome_ref": outcome.outcome_ref,
                        "original_candidate_id": outcome.parent_candidate_id,
                        "effect_receipt_id": outcome.effect_receipt_id,
                        "verdict": outcome.verdict,
                        "cleanup_verified": outcome.cleanup_verified,
                        "cleanup_evidence_ref": outcome.cleanup_evidence_ref,
                    })
        except H1ScanEffectOutcomeDenied as exc:
            raise HTTPException(
                status_code=409,
                detail="Scan effect outcome could not be verified.",
            ) from exc
    try:
        read_model = load_canonical_session_read_model(session_id)
    except (ValueError, TypeError, KeyError, ReceiptStoreError, OSError):
        raise HTTPException(
            status_code=409,
            detail="Candidate unavailable: active proof could not be verified.",
        ) from None
    session = await get_state().get_session(session_id)
    report_review = getattr(session, "h1_report_review", None)
    saved_session = await Database.instance().get_session(session_id)
    if report_review is None:
        report_review = (
            saved_session.get("h1_report_review")
            if isinstance(saved_session, dict) else None
        )
    # Child assessments are also directly addressable. Resolve their immutable
    # parent relation before rendering so a direct URL cannot skip cleanup.
    parent_id = saved_session.get("h1_parent_scan_id") if isinstance(saved_session, dict) else None
    descendant_cleanup = None
    if parent_id is not None:
        parent_manifest, parent_links = await _verified_h1_scan_evidence(parent_id)
        if parent_manifest is None or not any(
            link.child_assessment_session_id == session_id for link in parent_links
        ):
            raise HTTPException(status_code=409, detail="Parent assessment proof could not be verified.")
        descendant_cleanup = await _h1_initial_scan_cleanup(parent_id, parent_manifest)
    from core.bounty.h1_report_review import has_h1_category_review

    if (
        isinstance(report_review, dict)
        and report_review.get("report_hold") is not False
        and not has_h1_category_review(session_id)
    ):
        reason = "HackerOne report prohibitions require review before drafting."
        return {
            "session_id": session_id,
            "canonical_revision": read_model.revision,
            "target": getattr(session, "target", "") or (
                saved_session.get("target", "")
                if isinstance(saved_session, dict) else ""
            ),
            "count": 0,
            "format": report_format,
            "platform": platform,
            "candidate_digests": [],
            "markdown": f"# Submission candidates: held\n\n{reason}\n",
            "reports": [],
            "scan_effect_outcomes": scan_effect_outcomes,
            "linked_assessments": [
                {
                    "link_ref": link.link_ref,
                    "assessment_session_id": link.child_assessment_session_id,
                    "finding_id": link.canonical_finding_id,
                    "report_state": "held_for_parent_review",
                }
                for link in linked
            ],
            "triage": {
                "route": "submission_candidate",
                "surface": 0,
                "hold": len(read_model.findings),
                "filtered_by_severity": 0,
                "held_for_review": [
                    {"finding_id": finding.id, "reason": reason}
                    for finding in read_model.findings
                ],
                "h1_review_digest": report_review.get("review_digest"),
            },
        }
    store = CandidateWorkbenchStore()
    report_dicts: List[Dict[str, Any]] = []
    held: List[Dict[str, str]] = []
    filtered = 0
    for finding in sorted(read_model.findings, key=lambda item: item.id):
        if descendant_cleanup is not None and descendant_cleanup["state"] != "verified":
            held.append({
                "finding_id": finding.id,
                "reason": "The original guided-discovery resource still needs independently verified cleanup.",
            })
            continue
        try:
            candidate = resolve_submission_candidate(
                read_model,
                finding_id=finding.id,
                workbench_store=store,
            )
            rendered = render_submission_candidate(candidate)
            payload = candidate_report_payload(candidate, rendered=rendered)
            payload["source_revision"] = read_model.revision
        except (ValueError, TypeError, KeyError, ReceiptStoreError, OSError):
            held.append({
                "finding_id": finding.id,
                "reason": "Candidate unavailable: active proof could not be verified.",
            })
            continue
        if severity_order.get(candidate.severity.upper(), -1) < severity_order[minimum]:
            filtered += 1
            continue
        report_dicts.append(payload)

    linked_assessments = []
    for link in linked:
        if initial_cleanup is not None and initial_cleanup["state"] != "verified":
            held.append({
                "finding_id": link.canonical_finding_id,
                "reason": "The original guided-discovery resource still needs independently verified cleanup.",
            })
            linked_assessments.append({
                "link_ref": link.link_ref,
                "assessment_session_id": link.child_assessment_session_id,
                "finding_id": link.canonical_finding_id,
                "report_state": "held_for_initial_cleanup",
            })
            continue
        child = await get_session_bounty_report(
            link.child_assessment_session_id,
            min_severity=min_severity, format=format, platform=platform,
        )
        matched = [
            item for item in child["reports"]
            if item.get("finding_id") == link.canonical_finding_id
        ]
        if len(matched) > 1:
            raise HTTPException(
                status_code=409, detail="Linked assessment report is ambiguous.",
            )
        report_dicts.extend(matched)
        child_holds = child.get("triage", {}).get("held_for_review", [])
        held_match = next((
            item for item in child_holds
            if item.get("finding_id") == link.canonical_finding_id
        ), None)
        if held_match is not None:
            held.append(held_match)
        linked_assessments.append({
            "link_ref": link.link_ref,
            "assessment_session_id": link.child_assessment_session_id,
            "finding_id": link.canonical_finding_id,
            "report_state": (
                "eligible" if matched else
                "held_for_review" if held_match is not None else
                "below_min_severity"
            ),
        })

    if report_dicts:
        markdown = "\n\n---\n\n".join(
            item["markdown"].rstrip() for item in report_dicts
        ) + "\n"
    else:
        markdown = (
            "# Submission candidates: none\n\n"
            "No canonical finding currently has an eligible receipt-bound "
            "recipe or evidence attestation.\n"
        )
        secure_effects = sum(
            item["verdict"] == "secure_revocation_honored"
            for item in scan_effect_outcomes
        )
        if secure_effects:
            markdown += (
                f"\n{secure_effects} bounded derived-artifact experiment(s) "
                "honored revocation with a completed cleanup-verified receipt; "
                "those experiments produced no finding.\n"
            )
    triage_summary = {
        "route": "submission_candidate",
        "surface": len(report_dicts),
        "hold": len(held),
        "filtered_by_severity": filtered,
        "held_for_review": held,
    }
    return {
        "session_id": session_id,
        "canonical_revision": read_model.revision,
        "target": report_dicts[0]["target"] if report_dicts else "",
        "count": len(report_dicts),
        "format": report_format,
        "platform": platform,
        "candidate_digests": [item["candidate_digest"] for item in report_dicts],
        "markdown": markdown,
        "reports": report_dicts,
        "scan_effect_outcomes": scan_effect_outcomes,
        "linked_assessments": linked_assessments,
        "initial_cleanup_obligation": initial_cleanup,
        "parent_initial_cleanup_obligation": descendant_cleanup,
        "triage": triage_summary,
    }


@router.get("/bounty-report", dependencies=[Depends(verify_token)])
async def get_bounty_report(
    min_severity: str = "LOW",
    format: str = "markdown",
    platform: str = "hackerone",
):
    """
    Generate a HackerOne-ready bug bounty report for the active or most recent scan.

    Identical to /sessions/{session_id}/bounty-report but resolves the session
    automatically (same behaviour as /results).
    """
    state = get_state()
    scan_state = state.scan_state
    db = Database.instance()

    session_id = scan_state.get("session_id") if scan_state else None

    if not session_id:
        recent = await db.fetch_all(
            "SELECT id FROM sessions ORDER BY start_time DESC LIMIT 1", ()
        )
        if not recent:
            from fastapi.responses import Response
            return Response(status_code=204)
        session_id = recent[0][0]

    # Delegate to the per-session endpoint handler
    return await get_session_bounty_report(
        session_id=session_id,
        min_severity=min_severity,
        format=format,
        platform=platform,
    )


@router.get("/results", dependencies=[Depends(verify_token)])
async def get_scan_results():
    """
    Get complete scan results for the active or most recent scan session.
    This is the primary endpoint used by the Swift UI.
    Returns findings, issues, evidence, and scan metadata.
    """
    state = get_state()
    scan_state = state.scan_state
    db = Database.instance()

    # Get session_id from active scan, or fall back to most recent session
    session_id = scan_state.get("session_id") if scan_state else None

    if not session_id:
        # No active scan - try to get the most recent session from database
        # IMPORTANT: Query sessions table which persists beyond in-memory session destruction
        recent_sessions = await db.fetch_all(
            "SELECT id, target, status, start_time FROM sessions ORDER BY start_time DESC LIMIT 1",
            ()
        )
        if not recent_sessions or len(recent_sessions) == 0:
            from fastapi.responses import Response
            return Response(status_code=204)

        row = recent_sessions[0]
        session_id = row[0]
        # Build scan_state from database
        scan_state = {
            "target": row[1],
            "status": row[2],
            "started_at": row[3],
            "finished_at": None,
            "modules": []
        }
        logger.info(f"[Results] Using most recent session from DB: {session_id}")

    # Fetch from database
    logger.info(f"[Results] Fetching results for session_id={session_id}")
    from core.epistemic.ledger import load_canonical_session_read_model

    read_model = load_canonical_session_read_model(session_id)
    findings = read_model.finding_views()
    issues = read_model.filter_cited_issues(await db.get_issues(session_id))
    evidence = read_model.evidence_views()
    logger.info(
        "[Results] Retrieved canonical revision %s: %d findings, %d issues, "
        "%d evidence",
        read_model.revision,
        len(findings),
        len(issues),
        len(evidence),
    )
    
    # Fetch logs from session record
    session_data = await db.get_session(session_id)
    logs = []
    if session_data and session_data.get("logs"):
        import json
        try:
            logs = json.loads(session_data["logs"])
        except Exception:
            logs = []

    # Build response matching Swift SentinelResults structure
    from core.cortex.canonical_graph import build_causal_graph_snapshot

    graph_snapshot = build_causal_graph_snapshot(read_model, issues=issues)
    graph_dto = graph_snapshot.graph_dto
    graph_attack_paths = _extract_graph_attack_paths_from_graph_dto(graph_dto)
    attack_path_contract = graph_snapshot.attack_path_contract

    # Multi-proposer chain ensemble (docs/CHAIN_ARBITER.md): cortex (observed)
    # + omega/NEXUS (hypothesized goal-synthesis), merged + ranked into one
    # canonical set. Additive and best-effort — any failure leaves the existing
    # cortex attack paths completely untouched. omega chains are labelled
    # `hypothesized` and never counted as confirmed; the closed loop promotes
    # them only after verification.
    arbitrated_chains: List[Dict[str, Any]] = []
    try:
        from core.cortex.chain_arbiter import ChainArbiter, ChainContext
        _chain_ctx = ChainContext(
            target=scan_state.get("target") or "",
            findings=findings,
            issues=issues,
            graph_dto=graph_dto,
            session_id=session_id,
        )
        arbitrated_chains = [
            c.to_dict() for c in await ChainArbiter.default().arbitrate(_chain_ctx)
        ]
    except Exception as _ca_exc:
        logger.warning(
            f"[Results] chain arbiter skipped (cortex paths unchanged): "
            f"{type(_ca_exc).__name__}: {_ca_exc}"
        )

    result = {
        "canonical_revision": read_model.revision,
        "scan": {
            "target": scan_state.get("target"),
            "modules": scan_state.get("modules") or [],
            "status": scan_state.get("status"),
            "started_at": scan_state.get("started_at"),
            "finished_at": scan_state.get("finished_at"),
            "session_id": session_id,
        },
        "summary": {
            "counts": {
                "findings": len(findings),
                "issues": len(issues),
                "killchain_edges": graph_dto.get("count", {}).get("edges", 0),
                "logs": len(logs),
                "phase_results": {},
            }
        },
        "findings": findings,
        "issues": issues,
        "evidence": evidence,
        # Map the graph DTO to the 'killchain' field expected by UI
        # Note: UI expects 'edges' and 'attackPaths' in Killchain struct
        "killchain": {
            "edges": graph_dto.get("edges", []),
            # Canonical: graph-validated chains rendered as list-of-steps.
            "graph_attack_paths": graph_attack_paths,
            # Backward-compat alias (deprecated): use graph_attack_paths.
            "attack_paths": graph_attack_paths,
            # Multi-proposer ensemble: each entry carries source/method/epistemic
            # so observed (cortex) and hypothesized (omega) chains stay distinct.
            "arbitrated_chains": arbitrated_chains,
            "degraded_paths": [],
            "recommended_phases": [],
            "attack_path_contract": attack_path_contract,
        },
        "phase_results": {},
        "behavioral_one_click": (
            scan_state.get("behavioral_one_click")
            or (session_data or {}).get("behavioral_one_click")
        ),
        "cross_principal_election": scan_state.get("cross_principal_election"),
        "logs": logs
    }

    return result
