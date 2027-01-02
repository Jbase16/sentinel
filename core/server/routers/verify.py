"""
core/server/routers/verify.py — Verify Console HTTP surface (VC1).

Stage 4 Candidate Workbench endpoints:
  POST /v1/verify/sessions             open exact session/finding workbench
  GET  /v1/verify/sessions             list
  GET  /v1/verify/sessions/{id}        full state
  POST /v1/verify/sessions/{id}/scope  add an origin to the allowlist
  POST /v1/verify/sessions/{id}/persona  bind/swap persona auth

All endpoints gated by the sensitive token (operator-only).
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from core.server.routers.auth import verify_sensitive_token

logger = logging.getLogger(__name__)

router = APIRouter(tags=["verify"])


# ──────────────────────── Pydantic models ────────────────────────


class CreateSessionRequest(BaseModel):
    """Open one exact canonical session/finding Candidate Workbench."""
    canonical_session_id: Optional[str] = None
    finding_id: Optional[str] = None
    # Retained in the wire schema for a clear migration error. Production no
    # longer permits finding-less/global target workspaces.
    target_url: Optional[str] = None
    note: Optional[str] = Field(
        default=None,
        description="Optional free-text label, e.g. 'manual repro check'.",
    )


class CreateSessionResponse(BaseModel):
    session_id: str
    canonical_session_id: str
    source_revision: str
    workbench_id: str
    finding_id: Optional[str]
    target_url: str
    allowed_origins: List[str]
    has_persona_auth: bool


class AddScopeRequest(BaseModel):
    url_or_origin: str = Field(
        ...,
        description=(
            "Full URL or just scheme://netloc. The origin will be "
            "extracted and added to the session's allowlist."
        ),
    )


class AddScopeResponse(BaseModel):
    added: bool
    allowed_origins: List[str]


class BindPersonaRequest(BaseModel):
    """Bind persona auth to a session.

    Two modes:
      1. Provide `persona_spec` with login_url etc. → call
         persona_auth.authenticate_persona() to obtain headers + cookies.
      2. Provide `headers` and/or `cookies` directly → use as-is.

    persona_name is operator-facing only (shown in UI + audit).
    """
    persona_name: str = Field(..., min_length=1)
    persona_spec: Optional[Dict[str, Any]] = None
    headers: Dict[str, str] = Field(default_factory=dict)
    cookies: Dict[str, str] = Field(default_factory=dict)
    identity_binding: Optional[Dict[str, Any]] = Field(
        default=None,
        description=(
            "Exact persona/actor/tenant/world/credential coordinates. "
            "persona_name remains display-only."
        ),
    )


class BindPersonaResponse(BaseModel):
    persona_name: str
    has_headers: bool
    has_cookies: bool


# ──────────────────────────── endpoints ────────────────────────────


@router.post("/sessions", response_model=CreateSessionResponse)
async def create_session(
    req: CreateSessionRequest,
    _: bool = Depends(verify_sensitive_token),
) -> CreateSessionResponse:
    """Create a new VerificationSession.

    Both canonical_session_id and finding_id are mandatory. The former
    target-only/global fallback is intentionally refused."""
    from core.behavior.receipts import ReceiptStoreError
    from core.epistemic.ledger import load_canonical_session_read_model
    from core.verify.console import create_session_from_workbench
    from core.verify.workbench import CandidateWorkbenchStore

    if req.target_url or not req.canonical_session_id or not req.finding_id:
        raise HTTPException(
            status_code=400,
            detail=(
                "Verify requires canonical_session_id plus finding_id; "
                "target-only/global workspaces are not permitted."
            ),
        )

    try:
        read_model = load_canonical_session_read_model(req.canonical_session_id)
        store = CandidateWorkbenchStore()
        workbench = store.open(read_model, finding_id=req.finding_id)
        finding = next(item for item in read_model.findings if item.id == req.finding_id)
        cited_ids = {item.observation_id for item in finding.citations}
        observation = next(
            item for item in read_model.observations if item.id in cited_ids
        )
        finding_value = finding.to_dict()
        finding_value["target"] = observation.target
        session = create_session_from_workbench(
            workbench,
            target_url=observation.target,
            original_finding=finding_value,
        )
        session.candidate_workbench_store = store
        from core.identity import AssessmentIdentityContext, IdentityAuthorityBinding

        if isinstance(getattr(observation, "identity", None), AssessmentIdentityContext):
            session.identity_authority = IdentityAuthorityBinding.from_identity(
                observation.identity
            )
    except (ValueError, TypeError, KeyError, ReceiptStoreError, OSError):
        raise HTTPException(
            status_code=400,
            detail="Candidate Workbench requires a finding in the exact session with verifiable canonical proof.",
        ) from None

    return CreateSessionResponse(
        session_id=session.session_id,
        canonical_session_id=workbench.canonical_session_id,
        source_revision=read_model.revision,
        workbench_id=workbench.workbench_id,
        finding_id=session.finding_id,
        target_url=session.target_url,
        allowed_origins=sorted(session.allowed_origins),
        has_persona_auth=bool(session.persona_headers or session.persona_cookies),
    )


@router.get("/sessions")
async def list_verify_sessions(
    _: bool = Depends(verify_sensitive_token),
):
    """List one-line summaries of every live VerificationSession.

    For full state including transcript, call /sessions/{id}."""
    from core.verify.console import list_sessions

    out = []
    for s in list_sessions():
        out.append({
            "session_id": s.session_id,
            "canonical_session_id": s.canonical_session_id,
            "workbench_id": s.workbench_id,
            "finding_id": s.finding_id,
            "target_url": s.target_url,
            "allowed_origins": sorted(s.allowed_origins),
            "persona_name": s.persona_name,
            "has_persona_auth": bool(s.persona_headers or s.persona_cookies),
            "transcript_length": len(s.transcript),
            "created_at": s.created_at,
            "last_activity_at": s.last_activity_at,
        })
    return out


@router.get("/sessions/{session_id}")
async def get_verify_session(
    session_id: str,
    _: bool = Depends(verify_sensitive_token),
):
    """Return the full state of one VerificationSession, including the
    transcript of captured exchanges (each as a FlowStep dict)."""
    from core.verify.console import get_session

    sess = get_session(session_id)
    if sess is None:
        raise HTTPException(status_code=404, detail=f"session {session_id!r} not found")
    return sess.to_dict()


@router.post("/sessions/{session_id}/scope", response_model=AddScopeResponse)
async def add_to_scope(
    session_id: str,
    req: AddScopeRequest,
    _: bool = Depends(verify_sensitive_token),
) -> AddScopeResponse:
    """Add an origin to the session's scope allowlist.

    This is the ONLY way scope can grow. The new origin is extracted
    from req.url_or_origin (a full URL or bare scheme://netloc both
    work)."""
    from core.verify.console import get_session

    sess = get_session(session_id)
    if sess is None:
        raise HTTPException(status_code=404, detail=f"session {session_id!r} not found")
    added = sess.add_origin_to_scope(req.url_or_origin)
    return AddScopeResponse(
        added=added,
        allowed_origins=sorted(sess.allowed_origins),
    )


@router.post("/sessions/{session_id}/persona", response_model=BindPersonaResponse)
async def bind_persona(
    session_id: str,
    req: BindPersonaRequest,
    _: bool = Depends(verify_sensitive_token),
) -> BindPersonaResponse:
    """Bind (or replace) persona auth on the session.

    persona_spec path runs persona_auth.authenticate_persona() to
    obtain headers + cookies. headers/cookies fields are merged in
    afterward (allow operator to layer static creds on top of dynamic
    ones, same as Phase 3)."""
    from core.verify.console import get_session

    sess = get_session(session_id)
    if sess is None:
        raise HTTPException(status_code=404, detail=f"session {session_id!r} not found")

    from core.identity import CredentialFreshness, PrincipalIdentityBinding

    try:
        identity_binding = (
            PrincipalIdentityBinding.from_mapping(req.identity_binding)
            if req.identity_binding is not None
            else None
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if identity_binding is not None:
        if sess.identity_authority is None:
            raise HTTPException(
                status_code=409,
                detail="exact identity binding requires a canonical finding authority",
            )
        if identity_binding.credential_freshness is not CredentialFreshness.FRESH:
            raise HTTPException(
                status_code=409,
                detail="stale or unknown credentials cannot be bound as a live principal",
            )

    resolved_headers: Dict[str, str] = {}
    resolved_cookies: Dict[str, str] = {}

    if req.persona_spec and req.persona_spec.get("login_url"):
        from core.wraith.persona_auth import authenticate_persona
        try:
            h, c = await authenticate_persona(
                req.persona_spec,
                scope_filter=sess.is_in_scope,
            )
            resolved_headers.update(h)
            resolved_cookies.update(c)
        except Exception as e:
            if identity_binding is not None:
                raise HTTPException(
                    status_code=409,
                    detail=(
                        "persona authentication failed; exact identity was not bound"
                    ),
                ) from e
            logger.warning(
                f"[verify] persona_auth failed for session {session_id[:8]}: "
                f"{type(e).__name__}: {e}; falling back to explicit creds"
            )

    # Operator-supplied headers/cookies take precedence (they're the
    # most-explicit signal).
    resolved_headers.update(req.headers)
    resolved_cookies.update(req.cookies)

    sess.persona_name = req.persona_name
    sess.persona_headers = resolved_headers
    sess.persona_cookies = resolved_cookies
    sess.identity_binding = identity_binding
    if identity_binding is not None:
        from core.identity.credential_material import credential_material_commitment

        effective_headers = dict(resolved_headers)
        if resolved_cookies:
            effective_headers["cookie"] = "; ".join(
                f"{name}={value}" for name, value in resolved_cookies.items()
            )
        sess.persona_credential_commitment = credential_material_commitment(
            headers=effective_headers,
            cookies={},
        )
    else:
        sess.persona_credential_commitment = None
    sess.last_activity_at = max(sess.last_activity_at, sess.created_at)

    return BindPersonaResponse(
        persona_name=req.persona_name,
        has_headers=bool(resolved_headers),
        has_cookies=bool(resolved_cookies),
    )


# ──────────────────────── VC2: structured request console ────────────────────────


class ExchangeRequest(BaseModel):
    """POST /v1/verify/sessions/{id}/exchange body.

    The structured equivalent of "type curl into a shell." The handler
    routes this through the session's scope gate before any network I/O.
    Out-of-scope URLs raise structurally — they CANNOT be sent. That's
    the constraint-inversion: the scanner makes scope violations
    physically unreachable.
    """
    method: str = Field(
        ...,
        description="HTTP method (GET, POST, PUT, PATCH, DELETE, …).",
    )
    url: str = Field(..., description="Full target URL.")
    headers: Dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Per-request headers. Merged ON TOP of the session's bound "
            "persona headers — request-level headers win on collision "
            "so the operator can override Authorization etc. when they "
            "explicitly want to."
        ),
    )
    body: Optional[str] = Field(
        default=None,
        description="Request body (raw string). Empty/None for GET/HEAD.",
    )
    timeout_s: float = Field(
        default=10.0, ge=0.5, le=60.0,
        description="Per-request timeout. Capped at 60s.",
    )
    follow_redirects: bool = Field(
        default=False,
        description=(
            "If True, httpx will follow redirects. The CAPTURED step "
            "records the final URL, not the intermediate hops — for "
            "fine-grained capture leave this off."
        ),
    )


class ExchangeResponse(BaseModel):
    """Result of one verify exchange.

    The captured exchange (as a FlowStep dict) is included so the
    UI can render the full request + response without a follow-up
    /sessions/{id} fetch."""
    captured_step: Dict[str, Any]
    transcript_length_after: int
    duration_ms: float
    in_scope: bool  # always True for a captured exchange — out-of-scope
                    # paths raise 403 before reaching here. Surfaced for
                    # UI symmetry.
    canonical_observation_id: Optional[str] = None


class ScopeViolationError(HTTPException):
    """Operator tried to send a request to an URL not in the session's
    scope allowlist. Surfaced as HTTP 403 — different from 404 (session
    not found) and 400 (malformed input) to disambiguate UI handling.

    The body INCLUDES the rejected URL + the current allowlist so the
    operator can decide whether to (a) fix their request or (b)
    explicitly expand scope via /scope.
    """
    def __init__(self, url: str, allowed_origins: List[str]):
        super().__init__(
            status_code=403,
            detail={
                "code": "out_of_scope",
                "message": (
                    f"URL {url!r} is not in this session's scope. "
                    f"Add the origin via POST /sessions/{{id}}/scope "
                    f"if you intend to verify there."
                ),
                "rejected_url": url,
                "allowed_origins": allowed_origins,
            },
        )


@router.post("/sessions/{session_id}/exchange", response_model=ExchangeResponse)
async def send_exchange(
    session_id: str,
    req: ExchangeRequest,
    _: bool = Depends(verify_sensitive_token),
) -> ExchangeResponse:
    """Send one structured HTTP request through the session's scope gate.

    Order of operations (critical):
      1. Session must exist           → 404 if not
      2. URL must be in session scope → 403 with rejection details
      3. Persona auth + per-request headers merged
      4. THEN AND ONLY THEN network I/O happens
      5. Response captured as FlowStep, appended to transcript

    Out-of-scope requests never reach the wire. That's the property
    that makes Verify Console safe to use during manual bounty
    verification.
    """
    import time as _t
    import httpx
    from core.base.exceptions import ScopePolicyViolationError
    from core.ghost.flow import FlowStep, MAX_BODY_BYTES
    from core.net.egress import EgressBroker
    from core.net.http_factory import create_async_client
    from core.verify.console import get_session

    sess = get_session(session_id)
    if sess is None:
        raise HTTPException(
            status_code=404, detail=f"session {session_id!r} not found"
        )

    # ── Step 2 — STRUCTURAL scope gate. Out-of-scope = cannot send. ──
    if not sess.is_in_scope(req.url):
        logger.warning(
            f"[verify] BLOCKED out-of-scope request "
            f"{req.method} {req.url} in session {session_id[:8]}"
        )
        raise ScopeViolationError(
            url=req.url, allowed_origins=sorted(sess.allowed_origins)
        )

    # ── Step 3 — merge headers. Session persona is the base; per-
    # request headers (from req.headers) override on collision.
    merged_headers: Dict[str, str] = {}
    # Persona headers go first (they're already lowercased).
    for k, v in (sess.persona_headers or {}).items():
        merged_headers[str(k).lower()] = str(v)
    # Cookie jar from persona — encoded as Cookie header. If the
    # operator's per-request headers already specify a Cookie, that
    # wins (typical case: they're testing a custom session token).
    if sess.persona_cookies and "cookie" not in {k.lower() for k in req.headers}:
        merged_headers["cookie"] = "; ".join(
            f"{k}={v}" for k, v in sess.persona_cookies.items()
        )
    for k, v in req.headers.items():
        merged_headers[str(k).lower()] = str(v)

    # Exact attribution is preflighted before any I/O. Per-request credential
    # substitution cannot silently retain the session's principal label.
    if sess.identity_binding is not None:
        from core.base.scope import canonical_origin
        from core.identity import CredentialFreshness
        from core.identity.credential_material import credential_material_commitment

        if sess.identity_authority is None:
            raise HTTPException(
                status_code=409,
                detail="Verify identity authority is unavailable",
            )
        request_origin = canonical_origin(req.url)
        if (
            request_origin is None
            or request_origin.as_url() != sess.identity_authority.target_origin
        ):
            raise HTTPException(
                status_code=409,
                detail="exact identity binding does not authorize cross-origin attribution",
            )
        if req.follow_redirects:
            raise HTTPException(
                status_code=409,
                detail=(
                    "exact identity attribution requires explicit redirect-hop capture"
                ),
            )
        if (
            sess.identity_binding.credential_freshness
            is not CredentialFreshness.FRESH
        ):
            raise HTTPException(
                status_code=409,
                detail="stale or unknown credentials cannot act as a live principal",
            )
        effective_commitment = credential_material_commitment(
            headers=merged_headers,
            cookies={},
        )
        if effective_commitment != sess.persona_credential_commitment:
            raise HTTPException(
                status_code=409,
                detail=(
                    "request credential material differs from the exact bound principal; "
                    "bind the replacement identity before sending"
                ),
            )

    # ── Step 4 — network I/O.
    started = _t.time()
    try:
        async with create_async_client(
            timeout=httpx.Timeout(req.timeout_s),
            follow_redirects=False,
        ) as client:
            broker = EgressBroker(client, sess.is_in_scope)
            resp = await broker.request(
                method=req.method,
                url=req.url,
                headers=merged_headers,
                content=(req.body.encode("utf-8") if req.body else None),
                follow_redirects=req.follow_redirects,
            )
        status = int(resp.status_code)
        body_bytes = resp.content or b""
        truncated = len(body_bytes) > MAX_BODY_BYTES
        if truncated:
            body_bytes = body_bytes[:MAX_BODY_BYTES]
        body_str = body_bytes.decode("utf-8", errors="replace")
        response_headers = {k: v for k, v in resp.headers.items()}
        # The URL the response actually came from (post-redirect if any).
        final_url = str(resp.url)
        content_type = response_headers.get("content-type")
    except ScopePolicyViolationError as e:
        raise ScopeViolationError(
            url=str(getattr(e, "target_url", req.url)),
            allowed_origins=sorted(sess.allowed_origins),
        ) from e
    except httpx.TimeoutException as e:
        # Capture the timeout as a step with status=0 (matches the
        # Phase 4 replay-engine convention for failed exchanges).
        status = 0
        body_str = f"<verify-error: timeout after {req.timeout_s}s: {e}>"
        response_headers = {}
        final_url = req.url
        content_type = None
        truncated = False
    except Exception as e:
        status = 0
        body_str = f"<verify-error: {type(e).__name__}: {e}>"
        response_headers = {}
        final_url = req.url
        content_type = None
        truncated = False

    elapsed_ms = (_t.time() - started) * 1000.0

    # ── Step 5 — capture as FlowStep, append to transcript.
    step = FlowStep(
        method=req.method,
        url=final_url,
        params={},  # we record headers + body; query params encoded in URL
        headers=merged_headers,
        request_body=req.body or "",
        request_content_type=merged_headers.get("content-type"),
    )
    # Tag the exchange with whichever persona was bound at capture
    # time. VC3's repro prose uses this to say "as `admin`" / "as `jim`"
    # so successive requests to the same URL are visually distinct
    # in the bounty report. None when no persona bound (= anonymous).
    step.persona_at_capture = sess.persona_name
    step.set_response(
        status=status,
        headers=response_headers,
        body=body_str,
        body_truncated=truncated,
        content_type=content_type,
        elapsed_ms=elapsed_ms,
        cookies_after_step={},  # verify console doesn't carry jar
                                # across exchanges by design (each
                                # exchange is hermetic; persona is the
                                # source of identity)
    )
    canonical_observation_id = None
    if sess.identity_binding is not None:
        from core.epistemic.ledger import EvidenceLedger
        from core.verify.canonical_evidence import VerifyCanonicalEvidenceAdapter

        ledger = sess.canonical_evidence_ledger or EvidenceLedger()
        sess.canonical_evidence_ledger = ledger
        observation = VerifyCanonicalEvidenceAdapter(ledger).record_exchange(
            sess,
            step,
            authority=sess.identity_authority,
            binding=sess.identity_binding,
        )
        canonical_observation_id = observation.id
    sess.append_exchange(step)

    return ExchangeResponse(
        captured_step=step.to_dict(),
        transcript_length_after=len(sess.transcript),
        duration_ms=elapsed_ms,
        in_scope=True,
        canonical_observation_id=canonical_observation_id,
    )


# ──────────────────────── VC3: promote to repro ────────────────────────


class EvidenceBindingRequest(BaseModel):
    exchange_index: int = Field(..., ge=0)
    observation_id: str
    receipt_id: str


class PromoteRequest(BaseModel):
    """POST /v1/verify/sessions/{id}/promote body.

    Empty `exchange_indices` means "promote the whole transcript."
    Most operators select a subset — the one or two requests that
    cleanly demonstrate the bug, not every exploratory probe."""
    exchange_indices: Optional[List[int]] = Field(
        default=None,
        description=(
            "Zero-based indices into session.transcript. None or "
            "omitted means include every captured exchange."
        ),
    )
    evidence_bindings: List[EvidenceBindingRequest] = Field(default_factory=list)
    sanitize: bool = Field(
        default=True,
        description=(
            "Must remain true. Candidate Workbench persistence never "
            "accepts raw authentication material."
        ),
    )


class PromoteResponse(BaseModel):
    """Deterministic draft rendered from the canonical SubmissionCandidate."""
    candidate_digest: str
    render_digest: str
    source_session_id: str
    source_revision: str
    workbench_id: str
    finding_id: Optional[str]
    target_url: str
    reproduction_kind: str
    replayable: bool
    lineage_digest: str
    attestation: Optional[Dict[str, Any]]
    entry_count: int
    # The List[str] shape BountyReport expects directly.
    steps_to_reproduce: List[str]
    # Operator-readable expansion of every placeholder, so the report
    # template can render "Substitute before running: $TOKEN = …".
    placeholder_legend: Dict[str, str]
    # Structured per-entry view for UI consumers.
    entries: List[Dict[str, Any]]
    submission_markdown: str


class DiscardCandidateResponse(BaseModel):
    status: Literal["removed", "absent", "failed"]
    orphaned_owned_state_possible: bool


def _render_candidate_response(sess, read_model) -> PromoteResponse:
    from core.reporting.submission_candidate import (
        build_submission_candidate,
        candidate_report_payload,
        render_submission_candidate,
    )

    workbench = sess.candidate_workbench
    store = sess.candidate_workbench_store
    if workbench is None or store is None:
        raise ValueError("Verify session has no Candidate Workbench")
    candidate = build_submission_candidate(
        read_model,
        workbench_id=workbench.workbench_id,
        workbench_store=store,
    )
    rendered = render_submission_candidate(candidate)
    payload = candidate_report_payload(candidate, rendered=rendered)
    return PromoteResponse(
        candidate_digest=candidate.candidate_digest,
        render_digest=rendered.render_digest,
        source_session_id=read_model.session_id,
        source_revision=read_model.revision,
        workbench_id=sess.session_id,
        finding_id=candidate.finding_id,
        target_url=candidate.target_url,
        reproduction_kind=payload["reproduction_kind"],
        replayable=payload["replayable"],
        lineage_digest=payload["lineage_digest"],
        attestation=payload["attestation"],
        entry_count=len(rendered.steps),
        steps_to_reproduce=list(rendered.steps_to_reproduce),
        placeholder_legend=dict(rendered.placeholder_legend),
        entries=[item.to_dict() for item in rendered.steps],
        submission_markdown=rendered.markdown,
    )


@router.get("/sessions/{session_id}/candidate", response_model=PromoteResponse)
async def get_submission_candidate(
    session_id: str,
    _: bool = Depends(verify_sensitive_token),
) -> PromoteResponse:
    """Render the persisted draft without replaying any target traffic."""

    from core.epistemic.ledger import load_canonical_session_read_model
    from core.behavior.receipts import ReceiptStoreError
    from core.verify.console import get_session

    sess = get_session(session_id)
    if sess is None:
        raise HTTPException(
            status_code=404,
            detail="Verify session not found",
        )
    if not sess.canonical_session_id:
        raise HTTPException(
            status_code=400,
            detail="Legacy/global Verify sessions have no SubmissionCandidate.",
        )
    try:
        read_model = load_canonical_session_read_model(sess.canonical_session_id)
        return _render_candidate_response(sess, read_model)
    except (ValueError, TypeError, KeyError, ReceiptStoreError, OSError):
        raise HTTPException(
            status_code=400,
            detail="Candidate unavailable: active proof could not be verified.",
        ) from None


@router.delete("/sessions/{session_id}/candidate", response_model=DiscardCandidateResponse)
async def discard_submission_candidate(
    session_id: str,
    _: bool = Depends(verify_sensitive_token),
) -> DiscardCandidateResponse:
    """Remove only the session's owned disposable draft, retaining source proof."""
    from core.behavior.receipts import ReceiptStoreError
    from core.verify.console import get_session

    sess = get_session(session_id)
    if sess is None:
        raise HTTPException(status_code=404, detail="Verify session not found")
    workbench = sess.candidate_workbench
    store = sess.candidate_workbench_store
    if workbench is None or store is None:
        raise HTTPException(
            status_code=400,
            detail="Verify session has no owned candidate draft.",
        )
    try:
        return DiscardCandidateResponse(**store.discard(workbench.workbench_id))
    except (ValueError, TypeError, KeyError, ReceiptStoreError, OSError):
        return DiscardCandidateResponse(
            status="failed",
            orphaned_owned_state_possible=True,
        )


@router.post("/sessions/{session_id}/promote", response_model=PromoteResponse)
async def promote_to_repro(
    session_id: str,
    req: PromoteRequest,
    _: bool = Depends(verify_sensitive_token),
) -> PromoteResponse:
    """Replace the active selection set and render its deterministic draft.

    Selection persistence always replaces raw auth values with placeholders.
    The secret-bearing exploratory transcript remains memory-only, and this
    endpoint has no platform submission capability.
    """
    from core.epistemic.ledger import load_canonical_session_read_model
    from core.behavior.receipts import ReceiptStoreError
    from core.verify.console import get_session

    sess = get_session(session_id)
    if sess is None:
        raise HTTPException(
            status_code=404, detail="Verify session not found"
        )

    if not req.sanitize:
        raise HTTPException(
            status_code=400,
            detail="Candidate Workbench persistence always requires sanitization.",
        )
    workbench = sess.candidate_workbench
    store = sess.candidate_workbench_store
    if not sess.transcript:
        if (
            workbench is not None
            and store is not None
            and sess.canonical_session_id
            and not req.exchange_indices
            and not req.evidence_bindings
        ):
            try:
                read_model = load_canonical_session_read_model(sess.canonical_session_id)
                response = _render_candidate_response(sess, read_model)
                if response.reproduction_kind == "evidence_attestation":
                    return response
            except (ValueError, TypeError, KeyError, ReceiptStoreError, OSError):
                pass
        raise HTTPException(
            status_code=400,
            detail="Session transcript is empty and no eligible evidence attestation is available.",
        )
    if workbench is None or store is None or not sess.canonical_session_id:
        raise HTTPException(
            status_code=400,
            detail="Legacy/global Verify sessions cannot produce candidate evidence.",
        )

    indices = (
        list(range(len(sess.transcript)))
        if req.exchange_indices is None
        else list(req.exchange_indices)
    )
    if (
        not indices
        or len(set(indices)) != len(indices)
        or any(index < 0 or index >= len(sess.transcript) for index in indices)
    ):
        raise HTTPException(status_code=400, detail="Exchange selection is invalid.")
    bindings = {item.exchange_index: item for item in req.evidence_bindings}
    if set(bindings) != set(indices) or len(bindings) != len(req.evidence_bindings):
        raise HTTPException(
            status_code=400,
            detail="Every selected exchange requires one exact observation/receipt binding.",
        )

    try:
        read_model = load_canonical_session_read_model(sess.canonical_session_id)
        workbench = store.select_exchanges(
            workbench,
            exchanges=tuple(
                (
                    index,
                    sess.transcript[index],
                    bindings[index].observation_id,
                    bindings[index].receipt_id,
                )
                for index in indices
            ),
            read_model=read_model,
            replace_existing=True,
            capture_steps=tuple(sess.transcript),
            sensitive_values=(
                tuple(sess.persona_headers.values())
                + tuple(sess.persona_cookies.values())
            ),
        )
    except (ValueError, TypeError, KeyError, ReceiptStoreError, OSError):
        raise HTTPException(
            status_code=400,
            detail="Candidate unavailable: selected evidence could not be verified.",
        ) from None
    sess.candidate_workbench = workbench
    try:
        return _render_candidate_response(sess, read_model)
    except (ValueError, TypeError, KeyError, ReceiptStoreError, OSError):
        raise HTTPException(
            status_code=400,
            detail="Candidate unavailable: active proof could not be verified.",
        ) from None
