"""
core/server/routers/foundry.py — Phase 7-PF6: the Foundry HTTP surface.

Makes the Persona Foundry operable + completes the challenge-handoff
loop over HTTP. The crucial pair is:

  GET  /v1/foundry/challenges            — the human polls this to see
                                           "Sentinel needs me" handoffs
  POST /v1/foundry/challenges/{id}/resolve — the 1-click resolution

Those two close the cross-context loop: the replay engine awaits a
resolution future inside one async task; the human's resolve POST (in
another request task, same process, same event loop, same singleton
ChallengeBus) completes it.

Other endpoints:
  POST /v1/foundry/plan                  — account topology for a test
  GET/POST /v1/foundry/personas          — vault personas
  GET/POST /v1/foundry/recipes           — recipe store
  GET  /v1/foundry/recipes/{id}          — one recipe's detail

All gated by the sensitive token (operator-only). Persona POST bodies
carry real PII + passwords; they're never logged.

NOT here (yet): the /signup orchestration endpoint, which needs a real
browser Driver. The handoff plumbing is built and tested so /signup
drops in cleanly once a Driver exists.
"""
from __future__ import annotations

import json
import logging
import re
import time
from typing import Any, Callable, Dict, List, Mapping, Optional
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, PrivateAttr, model_validator

from core.behavior.normalize import stable_hash
from core.server.routers.auth import verify_sensitive_token, verify_token

logger = logging.getLogger(__name__)

router = APIRouter(tags=["foundry"])

FAMILY_A_COVERAGE_ENV = "SENTINELFORGE_FAMILY_A_COVERAGE"
R6_DERIVATION_BINDING_ENV = "SENTINELFORGE_R6_DERIVATION_BINDING"
_ORDINARY_CLICK_ORCHESTRATION_ENV = (
    "SENTINELFORGE_ORDINARY_CLICK_ORCHESTRATION"
)
_TRUE_ENV_VALUES = frozenset({"1", "true", "yes", "on"})


def _family_a_coverage_enabled(environment: Mapping[str, str]) -> bool:
    return all(
        str(environment.get(name, "")).strip().lower() in _TRUE_ENV_VALUES
        for name in (
            _ORDINARY_CLICK_ORCHESTRATION_ENV,
            FAMILY_A_COVERAGE_ENV,
        )
    )


def _r6_derivation_binding_enabled(environment: Mapping[str, str]) -> bool:
    return _family_a_coverage_enabled(environment) and (
        str(environment.get(R6_DERIVATION_BINDING_ENV, "")).strip().lower()
        in _TRUE_ENV_VALUES
    )


def _read_exact_behavioral_receipt_json(
    receipt_store: Any,
    receipt_id: str,
) -> str:
    """Read the validated receipt's persisted bytes without re-serializing it."""

    import os

    from core.behavior.receipts import BehavioralReceiptStore

    prefix = "behavioral-"
    if not isinstance(receipt_store, BehavioralReceiptStore):
        raise TypeError("Family-A coverage requires the behavioral receipt store")
    if (
        not isinstance(receipt_id, str)
        or not receipt_id.startswith(prefix)
        or len(receipt_id) != len(prefix) + 64
        or any(
            character not in "0123456789abcdef"
            for character in receipt_id[len(prefix) :]
        )
    ):
        raise ValueError("Family-A coverage receipt identity is invalid")
    fingerprint = receipt_id[len(prefix) :]
    receipt = receipt_store.load(fingerprint)
    if receipt is None or receipt.receipt_id != receipt_id:
        raise ValueError("Family-A coverage receipt is unavailable")

    root_descriptor = -1
    descriptor = -1
    try:
        root_descriptor = receipt_store._open_root(create=False)
        descriptor = os.open(
            receipt_store._filename(fingerprint),
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=root_descriptor,
        )
        receipt_store._validate_file_info(os.fstat(descriptor))
        handle = os.fdopen(descriptor, "r", encoding="utf-8")
        descriptor = -1
        with handle:
            return handle.read()
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        if root_descriptor >= 0:
            os.close(root_descriptor)


def _family_a_search_budget(manifest: Any, requests_sent: int) -> Any:
    from core.behavior.experiment_sdk import (
        ExperimentActionClass,
        ProofExperimentManifest,
    )
    from core.behavior.normalize import stable_hash
    from core.behavior.search_stopping import SearchBudget

    if type(manifest) is not ProofExperimentManifest:
        raise TypeError("Family-A coverage requires a proof manifest")
    manifest.__post_init__()
    claims = manifest.budget.claims
    total = manifest.budget.total_request_units
    if type(requests_sent) is not int or not 0 <= requests_sent <= total:
        raise ValueError("Family-A coverage request accounting is invalid")

    def counts(values: Any) -> tuple[int, int, int]:
        return (
            sum(
                item.action_class is ExperimentActionClass.CROSS_OBJECT_READ
                for item in values
            ),
            sum(
                item.action_class is ExperimentActionClass.PRIVILEGE_MUTATION
                for item in values
            ),
            sum(
                item.action_class is ExperimentActionClass.OWNED_CREATE
                for item in values
            ),
        )

    endpoint_limits: dict[str, int] = {}
    for claim in claims:
        endpoint_limits[claim.endpoint_ref] = (
            endpoint_limits.get(claim.endpoint_ref, 0) + claim.request_units
        )
    endpoint_consumed: dict[str, int] = {}
    for claim in claims[:requests_sent]:
        endpoint_consumed[claim.endpoint_ref] = (
            endpoint_consumed.get(claim.endpoint_ref, 0) + claim.request_units
        )
    return SearchBudget(
        limits=(
            total,
            max(endpoint_limits.values()),
            *counts(claims),
        ),
        consumed=(requests_sent, *counts(claims[:requests_sent])),
        reserved=(0, 0, 0, 0),
        endpoints=tuple(
            sorted(
                (
                    stable_hash("experiment_endpoint_key", endpoint_ref),
                    count,
                    0,
                )
                for endpoint_ref, count in endpoint_consumed.items()
            )
        ),
        permissions=(False, False),
    )


def _family_a_coverage_certificate(
    *,
    payout_plan: Any,
    catalog: Any,
    manifest: Any,
    receipt_json: str,
    derivation_binding: bool = False,
) -> Any:
    from core.behavior.constraints import ConstraintLedgerBuilder
    from core.behavior.payout_goals import SecurityProperty
    from core.behavior.search_stopping import (
        HighValueSinkLedger,
        MarginalValueScheduler,
        RecordedSearchExecution,
    )

    ledger = HighValueSinkLedger(payout_plan=payout_plan, catalog=catalog)
    if type(derivation_binding) is not bool:
        raise TypeError("R6 derivation binding flag must be a bool")
    candidate = (
        ledger._derive_frontier_candidate(manifest)
        if derivation_binding
        else ledger.require_candidate(manifest.candidate_id)
    )
    if candidate.goal.security_property is not SecurityProperty.OBJECT_AUTHORIZATION:
        raise ValueError("Family-A coverage executed a non-Family-A candidate")
    if any(
        item.goal.security_property is not SecurityProperty.OBJECT_AUTHORIZATION
        for item in ledger.candidates
    ):
        raise ValueError("Family-A coverage frontier contains another family")
    recorded = RecordedSearchExecution(
        manifest=manifest,
        receipt_json=receipt_json,
        accepted_kinds=frozenset(
            {
                "proof_experiment_authorization",
                "proof_experiment_generalized_authorization",
            }
        ),
    )
    plan = MarginalValueScheduler().plan(
        ledger=ledger,
        constraints=ConstraintLedgerBuilder().build(),
        budget=_family_a_search_budget(
            manifest,
            recorded.outcome["requests_sent"],
        ),
        enabled=True,
        executions=(recorded,),
        derivation_binding=derivation_binding,
    )
    return plan.certificate()


def _family_a_coverage_projection(
    *,
    payout_plan: Any,
    catalog: Any,
    manifest: Any,
    receipt_json: str,
    derivation_binding: bool = False,
) -> Dict[str, Any]:
    certificate = _family_a_coverage_certificate(
        payout_plan=payout_plan,
        catalog=catalog,
        manifest=manifest,
        receipt_json=receipt_json,
        derivation_binding=derivation_binding,
    )
    payload = certificate.to_dict()
    explored = sum(
        item.get("reason", "").startswith("recorded_oracle_")
        for item in payload["entries"]
    )
    if explored != 1:
        raise ValueError("Family-A coverage must describe one native execution")
    return {
        "certificate_id": certificate.certificate_id,
        "stop_reason": payload["stop_reason"],
        "admitted_candidate_count": len(payload["admitted_candidate_ids"]),
        "explored_candidate_count": explored,
        "execution_authority": payload["execution_authority"],
        "finding_authority": payload["finding_authority"],
    }


def _maybe_add_family_a_coverage(
    *,
    response: Dict[str, Any],
    shadow_run: Any,
    one_click_run: Any,
    receipt_store: Any,
    enabled: bool,
    derivation_binding: bool = False,
) -> None:
    if (
        not enabled
        or one_click_run is None
        or not one_click_run.dispatched
        or one_click_run.manifest is None
        or one_click_run.execution is None
    ):
        return
    try:
        receipt_json = _read_exact_behavioral_receipt_json(
            receipt_store,
            one_click_run.execution.receipt_id,
        )
        projection = _family_a_coverage_projection(
            payout_plan=shadow_run.payout_goal_plan,
            catalog=shadow_run.semantic_catalog,
            manifest=one_click_run.manifest,
            receipt_json=receipt_json,
            derivation_binding=derivation_binding,
        )
    except Exception:
        logger.warning(
            "Family-A coverage measurement was unavailable",
            exc_info=True,
        )
        return
    response["family_a_coverage"] = projection


# ─────────────────────────── models ───────────────────────────


class PlanRequest(BaseModel):
    target_handle: str
    vuln_classes: List[str] = Field(
        ...,
        description="Vuln classes to test, e.g. ['idor_cross_principal', "
                    "'privilege_escalation'].",
    )


class AddPersonaRequest(BaseModel):
    label: str = Field(..., min_length=1)
    email: str = Field(..., min_length=3)
    password: str = ""
    first_name: str = ""
    last_name: str = ""
    phone: str = ""
    date_of_birth: str = ""
    verification: Dict[str, str] = Field(default_factory=dict)
    extra: Dict[str, Any] = Field(default_factory=dict)
    notes: str = ""


class AddRecipeRequest(BaseModel):
    """Store a recipe by passing its full to_dict() shape."""
    recipe: Dict[str, Any]


class ResolveChallengeRequest(BaseModel):
    resolved: bool = True
    extracted_value: Optional[str] = None
    note: str = ""


class StartSignupRequest(BaseModel):
    recipe_id: str
    persona_id: str
    envelope_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")


class KrispStageRecaptchaProbeRequest(BaseModel):
    envelope_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    site_key: str = Field(..., pattern=r"^[A-Za-z0-9_-]{40}$")


class RecordRecipeRequest(BaseModel):
    service_handle: str
    name: str
    origin: str
    envelope_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    persona_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    visual_variant: str = Field(..., min_length=1, max_length=64)


class CreateEnvelopeRequest(BaseModel):
    """The researcher's up-front judgment, declared explicitly."""
    researcher_identity: str = Field(..., min_length=1)
    target_handle: str = Field(..., min_length=1)
    authorized_origins: List[str] = Field(..., min_length=1)
    authorization_basis: str = Field(
        ..., min_length=1,
        description="WHY this is authorized — the disclosed authorization "
                    "reference (program policy, scope statement).",
    )
    allowed_workflows: List[str] = Field(..., min_length=1)
    provisioned_persona_ids_by_origin: Dict[str, List[str]] = Field(default_factory=dict)
    signup_persona_ids_by_origin: Dict[str, List[str]] = Field(default_factory=dict)
    signup_recipe_ids_by_origin: Dict[str, str] = Field(default_factory=dict)
    signup_recipe_ids_by_origin_and_persona: Dict[str, Dict[str, str]] = Field(
        default_factory=dict
    )
    h1_capture_urls_by_origin_and_persona: Dict[str, Dict[str, str]] = Field(
        default_factory=dict
    )
    disclosure_attestation: bool = Field(
        default=False,
        description="The researcher attests they operate under disclosed, "
                    "legitimate authorization. Must be true for the "
                    "envelope to reach an APPROVED context.",
    )
    max_accounts_per_service: int = 3
    legal_posture: str = ""
    ttl_days: int = 30

    @model_validator(mode="after")
    def validate_persona_recipe_bindings(self) -> "CreateEnvelopeRequest":
        bindings = self.signup_recipe_ids_by_origin_and_persona
        if not bindings:
            return self
        if (
            self.signup_recipe_ids_by_origin
            or set(bindings) != set(self.signup_persona_ids_by_origin)
            or not set(bindings) <= set(self.authorized_origins)
        ):
            raise ValueError("ambiguous or off-scope signup recipe bindings")
        for origin, recipes in bindings.items():
            signup_ids = self.signup_persona_ids_by_origin[origin]
            provisioned_ids = self.provisioned_persona_ids_by_origin.get(origin, [])
            if (
                not signup_ids
                or len(set(signup_ids)) != len(signup_ids)
                or set(signup_ids) & set(provisioned_ids)
                or len(signup_ids) + len(provisioned_ids)
                > self.max_accounts_per_service
                or set(recipes) != set(signup_ids)
                or any(
                    re.fullmatch(r"[0-9a-f]{32}", persona_id) is None
                    or re.fullmatch(r"[0-9a-f]{32}", recipe_id) is None
                    for persona_id, recipe_id in recipes.items()
                )
            ):
                raise ValueError("signup recipes must bind exact signed personas")
        return self

    @model_validator(mode="after")
    def validate_h1_capture_url_bindings(self) -> "CreateEnvelopeRequest":
        bindings = self.h1_capture_urls_by_origin_and_persona
        if not bindings:
            return self
        if len(self.authorized_origins) != 1 or set(bindings) != set(self.authorized_origins):
            raise ValueError("H1 capture URL bindings require one signed origin")
        origin = self.authorized_origins[0]
        personas = set(self.provisioned_persona_ids_by_origin.get(origin, [])) | set(
            self.signup_persona_ids_by_origin.get(origin, [])
        )
        urls = bindings[origin]
        if (
            len(urls) != 2
            or set(urls) != personas
            or any(re.fullmatch(r"[0-9a-f]{32}", persona_id) is None
                   for persona_id in urls)
            or any(
                not isinstance(url, str)
                or len(url) > 4096
                or any(character.isspace() or ord(character) < 32 for character in url)
                or urlsplit(url).query
                or urlsplit(url).fragment
                or urlsplit(url).username is not None
                or urlsplit(url).password is not None
                or f"{urlsplit(url).scheme}://{urlsplit(url).netloc}" != origin
                for url in urls.values()
            )
        ):
            raise ValueError("H1 capture URLs must bind both signed personas")
        return self


class RunBehavioralAuthorizationRequest(BaseModel):
    """One autonomous paired-world behavioral authorization run."""

    target_origin: str = Field(..., min_length=8, max_length=4096)
    envelope_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    source_persona_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    peer_persona_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    source_records: List[Dict[str, Any]] = Field(..., min_length=1, max_length=20_000)
    peer_records: List[Dict[str, Any]] = Field(..., min_length=1, max_length=20_000)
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
    script_urls: List[str] = Field(default_factory=list, max_length=64)
    source_controls: List[Dict[str, Any]] = Field(
        default_factory=list,
        max_length=256,
    )
    peer_controls: List[Dict[str, Any]] = Field(
        default_factory=list,
        max_length=256,
    )
    interaction_page_url: Optional[str] = Field(
        default=None,
        min_length=8,
        max_length=4096,
    )
    role_monotonicity: Optional[Dict[str, Any]] = None
    capability_effect: Optional[Dict[str, Any]] = None
    workflow_effect: Optional[Dict[str, Any]] = None
    concurrency_effect: Optional[Dict[str, Any]] = None
    _assessment_session_id: Optional[str] = PrivateAttr(default=None)
    _capability_intake_id: Optional[str] = PrivateAttr(default=None)
    _scan_scope_filter: Callable[[str], bool] | None = PrivateAttr(default=None)
    _require_independent_witness: bool = PrivateAttr(default=False)
    _native_session_ids: Optional[Dict[str, str]] = PrivateAttr(default=None)

    @model_validator(mode="after")
    def validate_prior_capture_pair(self) -> "RunBehavioralAuthorizationRequest":
        if (self.prior_source_records is None) != (
            self.prior_peer_records is None
        ):
            raise ValueError("prior behavioral capture requires both personas")
        return self


class RunBehavioralAuthorizationFromURLRequest(BaseModel):
    """Capture two owned worlds from one URL, then run the primary planner."""

    target_url: str = Field(..., min_length=8, max_length=4096)
    envelope_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    source_persona_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    peer_persona_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    peer_target_url: Optional[str] = Field(default=None, min_length=8, max_length=4096)
    witness_only: bool = False
    h1_program_handle: Optional[str] = Field(
        default=None, min_length=1, max_length=128,
        pattern=r"^[a-z0-9][a-z0-9_-]*$",
    )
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
    _assessment_session_id: Optional[str] = PrivateAttr(default=None)
    _use_retained_peer_url: bool = PrivateAttr(default=False)
    _lab_correlation_id: Optional[str] = PrivateAttr(default=None)
    _scan_attempt_id: Optional[str] = PrivateAttr(default=None)
    _scan_scope_filter: Callable[[str], bool] | None = PrivateAttr(default=None)
    _expected_native_session_ids: dict[str, str] | None = PrivateAttr(default=None)

    @model_validator(mode="after")
    def validate_prior_capture_pair(
        self,
    ) -> "RunBehavioralAuthorizationFromURLRequest":
        if (self.prior_source_records is None) != (
            self.prior_peer_records is None
        ):
            raise ValueError("prior behavioral capture requires both personas")
        if self.witness_only and any(
            value is not None
            for value in (
                self.prior_source_records,
                self.role_monotonicity,
                self.capability_effect,
                self.workflow_effect,
                self.concurrency_effect,
            )
        ):
            raise ValueError("witness-only capture forbids active or prior profiles")
        if self.h1_program_handle is not None and not self.witness_only:
            raise ValueError("H1 native capture requires witness-only mode")
        if self.peer_target_url is not None and self.h1_program_handle is None:
            raise ValueError("peer target URL requires H1 native capture")
        return self


class RunOwnedReadProofRequest(BaseModel):
    """One explicit, same-persona, read-only proof with durable replay."""

    proof_url: str = Field(..., min_length=8, max_length=4096)
    envelope_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    persona_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")


class DraftDerivedArtifactOpenAPIRequest(BaseModel):
    """Select a captured OpenAPI document and exact native artifact lead."""

    target_origin: str = Field(..., min_length=8, max_length=4096)
    envelope_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    source_persona_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    peer_persona_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    capture_ref: str = Field(..., pattern=r"^native_ordered_capture:[0-9a-f]{64}$")
    candidate_id: str = Field(..., pattern=r"^artifact_lineage_candidate:[0-9a-f]{64}$")
    document_source_ref: str = Field(..., pattern=r"^source_ref:[0-9a-f]{64}$")
    creation_source_ref: Optional[str] = Field(
        default=None, pattern=r"^source_ref:[0-9a-f]{64}$"
    )
    selected_operation_ids: Dict[str, str] = Field(default_factory=dict, max_length=3)


class RunOwnedStateTransitionProofRequest(BaseModel):
    """One declared, reversible owned-object lifecycle omission proof."""

    collection_url: str = Field(..., min_length=8, max_length=4096)
    envelope_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    persona_id: str = Field(..., pattern=r"^[0-9a-f]{32}$")
    initial_state: str = Field(..., pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    prerequisite_action: str = Field(..., pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    prerequisite_state: str = Field(..., pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    terminal_action: str = Field(..., pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    terminal_state: str = Field(..., pattern=r"^[a-z][a-z0-9_-]{0,63}$")
    cleanup_action: str = Field(..., pattern=r"^[a-z][a-z0-9_-]{0,63}$")


# ─────────────────────────── plan ───────────────────────────


@router.post("/plan")
async def plan_accounts_endpoint(
    req: PlanRequest,
    _: bool = Depends(verify_sensitive_token),
):
    """Compute the minimal account topology to test the given vuln
    classes. Pure analysis — no accounts created, nothing persisted."""
    from core.foundry.planner import plan_accounts

    if not req.vuln_classes:
        raise HTTPException(status_code=400, detail="vuln_classes must not be empty")
    plan = plan_accounts(req.target_handle, req.vuln_classes)
    return plan.to_dict()


# ─────────────────────────── personas ───────────────────────────


@router.get("/personas")
async def list_personas_endpoint(_: bool = Depends(verify_sensitive_token)):
    """List vault personas. Secrets (password) are EXCLUDED from the
    listing — the replay engine reads them from the vault directly, the
    API never returns them."""
    from core.foundry.vault import PersonaVault

    vault = PersonaVault()
    out = []
    for p in vault.list_personas():
        d = p.to_dict(include_secrets=False)
        d["has_password"] = bool(p.password)
        out.append(d)
    return out


@router.post("/personas")
async def add_persona_endpoint(
    req: AddPersonaRequest,
    _: bool = Depends(verify_sensitive_token),
):
    """Add a research persona to the vault. The password (if provided)
    is stored 0600 and never echoed back."""
    from core.foundry.vault import PersonaVault

    vault = PersonaVault()
    persona = vault.add_persona(
        label=req.label,
        email=req.email,
        password=req.password,
        first_name=req.first_name,
        last_name=req.last_name,
        phone=req.phone,
        date_of_birth=req.date_of_birth,
        verification=req.verification,
        extra=req.extra,
        notes=req.notes,
    )
    # Return WITHOUT the password.
    d = persona.to_dict(include_secrets=False)
    d["has_password"] = bool(persona.password)
    return d


@router.get("/personas/{persona_id}/audit")
async def persona_audit_endpoint(
    persona_id: str,
    _: bool = Depends(verify_sensitive_token),
):
    """The account-creation audit trail for one persona — every account
    it created, where, when, with what outcome."""
    from core.foundry.vault import PersonaVault

    vault = PersonaVault()
    records = vault.audit_records(persona_id=persona_id)
    return [r.to_dict() for r in records]


# ─────────────────────────── recipes ───────────────────────────


@router.get("/recipes")
async def list_recipes_endpoint(
    service_handle: Optional[str] = None,
    _: bool = Depends(verify_sensitive_token),
):
    """List stored recipes, optionally filtered by service."""
    from core.foundry.recipe_store import list_recipes

    return [
        {
            "recipe_id": r.recipe_id,
            "service_handle": r.service_handle,
            "name": r.name,
            "origin": r.origin,
            "version": r.version,
            "step_count": len(r.steps),
            "challenge_count": len(r.challenge_steps()),
            "required_persona_fields": r.required_persona_fields,
            "source": r.source,
            "visual_variant": r.visual_variant,
            "secret_audit_status": r.secret_audit.get("status", "not_run"),
            "h1_reviewable": (
                "h1_review_marker" in r.provenance
            ),
        }
        for r in list_recipes(service_handle)
    ]


@router.post("/recipes")
async def add_recipe_endpoint(
    req: AddRecipeRequest,
    _: bool = Depends(verify_sensitive_token),
):
    """Store a recipe. The body is the recipe's to_dict() shape (from
    the recorder or hand-authored). Validation happens in save_recipe;
    a malformed recipe is rejected with 400."""
    from core.foundry.recipe import SignupRecipe
    from core.foundry.recipe_store import save_recipe

    try:
        recipe = SignupRecipe.from_dict(req.recipe)
        save_recipe(recipe)
    except (ValueError, KeyError) as e:
        raise HTTPException(status_code=400, detail=f"invalid recipe: {e}")
    return {
        "recipe_id": recipe.recipe_id,
        "service_handle": recipe.service_handle,
        "step_count": len(recipe.steps),
        "required_persona_fields": recipe.required_persona_fields,
    }


@router.get("/recipes/{recipe_id}")
async def get_recipe_endpoint(
    recipe_id: str,
    _: bool = Depends(verify_sensitive_token),
):
    from core.foundry.recipe_store import load_recipe

    recipe = load_recipe(recipe_id)
    if recipe is None:
        raise HTTPException(status_code=404, detail=f"recipe {recipe_id!r} not found")
    return recipe.to_dict()


@router.delete("/recipes/{recipe_id}")
async def delete_recipe_endpoint(
    recipe_id: str,
    _: bool = Depends(verify_sensitive_token),
):
    from core.foundry.recipe_store import delete_recipe
    deleted = delete_recipe(recipe_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Recipe not found")
    return {"status": "ok"}


@router.post("/record")
async def record_recipe_endpoint(
    req: RecordRecipeRequest,
    _: bool = Depends(verify_sensitive_token),
):
    """Record one human-driven non-H1 signup under prevalidated authority.

    Every authorization, persona, and rate-limit check happens before the
    native window is launched. A refused request therefore produces no target
    traffic. H1 signup must use a reviewed recipe and counted native execution;
    this legacy recorder cannot safely retain and verify a submitted account.
    """
    from core.foundry.authorization import AuthorizationDenied, get_envelope
    from core.foundry.driver_native import GhostNativeDriver
    from core.foundry.h1_staged_signup import requires_h1_signup_review
    from core.foundry.recorder import (
        RecordedAction,
        record_to_recipe,
        recording_rejection_reason,
    )
    from core.foundry.recipe_store import save_recipe
    from core.foundry.vault import PersonaVault, RateLimitExceeded
    from core.server.routers.driver import node_manager

    envelope = get_envelope(req.envelope_id)
    if envelope is None:
        raise HTTPException(status_code=403, detail="authorization envelope not found")
    try:
        envelope.authorize_action(
            target_origin=req.origin,
            workflow=req.service_handle,
        )
    except AuthorizationDenied as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    if (
        requires_h1_signup_review(None, envelope)
        or any(
            token.startswith(("h1_scope_sha256:", "h1_review_sha256:"))
            for token in envelope.authorization_basis.split()
        )
    ):
        raise HTTPException(
            status_code=409,
            detail="h1_signup_recording_requires_reviewed_recipe",
        )

    vault = PersonaVault(
        max_accounts_per_service=envelope.max_accounts_per_service,
        window_seconds=envelope.rate_limit_window_days * 24 * 3600,
    )
    if vault.get_persona(req.persona_id) is None:
        raise HTTPException(status_code=404, detail="recording persona not found")
    try:
        vault.check_rate_limit(req.persona_id, req.service_handle)
    except RateLimitExceeded as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    actions: List[RecordedAction] = []
    started_at = time.time()

    def on_event(event_type, data):
        if (
            event_type == "recorded_action"
            and data.get("session_id") == driver.session_id
        ):
            try:
                actions.append(RecordedAction.from_dict(data.get("action", {})))
            except Exception as e:
                logger.warning("[recorder] invalid action payload: %s", e)

    try:
        driver = await GhostNativeDriver.launch(headless=False)
        node_manager.event_handlers.append(on_event)

        await driver.restrict_to_origins(envelope.authorized_origins)
        # Native recording logic: Swift injects the listener and bridges the events
        await driver.start_recording()
        await driver.navigate(req.origin)

        # Wait for user to close the Native window
        await driver.wait_for_close()

        authorization_proof = envelope.authorization_proof(
            audit_reference=f"record:{req.service_handle}:{req.persona_id}"
        )
        if authorization_proof is None:
            raise AuthorizationDenied("authorization became invalid during recording")
        for action in actions:
            if action.action == "navigate" and action.url:
                envelope.authorize_action(
                    target_origin=action.url,
                    workflow=req.service_handle,
                )
        rejection_reason = recording_rejection_reason(actions)
        if rejection_reason is not None:
            vault.record_account_creation(
                persona_id=req.persona_id,
                service_handle=req.service_handle,
                outcome="abandoned",
                detail=f"recording rejected: {rejection_reason}",
            )
            raise HTTPException(
                status_code=422,
                detail=(
                    f"recording was not saved: {rejection_reason}. "
                    "Complete the workflow successfully, then close the recording window."
                ),
            )
        recipe = record_to_recipe(
            service_handle=req.service_handle,
            origin=req.origin,
            name=req.name,
            actions=actions,
            visual_variant=req.visual_variant,
            provenance={
                "recording_mode": "human_visible_native",
                "recorded_at": started_at,
                "persona_id": req.persona_id,
                "authorization": {
                    "envelope_id": envelope.envelope_id,
                    "attestation_signature": envelope.attestation_signature,
                    "authorized_origin": req.origin,
                    "workflow": req.service_handle,
                },
            },
        )
        save_recipe(recipe)

        completed = any(
            action.action == "navigate"
            and urlsplit(action.url or "").path.rstrip("/") == "/app"
            for action in actions
        )
        vault.record_account_creation(
            persona_id=req.persona_id,
            service_handle=req.service_handle,
            recipe_id=recipe.recipe_id,
            outcome="success" if completed else "abandoned",
            detail="human-visible recipe recording",
        )
        return {
            "recipe_id": recipe.recipe_id,
            "service_handle": recipe.service_handle,
            "name": recipe.name,
            "step_count": len(recipe.steps),
            "challenge_count": len(recipe.challenge_steps()),
            "required_persona_fields": recipe.required_persona_fields,
            "source": recipe.source,
            "origin": recipe.origin,
        }
    except AuthorizationDenied as exc:
        logger.warning("[recorder] authorization failed closed: %s", exc)
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception as e:
        logger.error("[recorder] recording failed: %s", e)
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        if on_event in node_manager.event_handlers:
            node_manager.event_handlers.remove(on_event)
        if 'driver' in locals():
            await driver.close()


# ─────────────────────── challenges (the handoff loop) ───────────────────────


@router.get("/challenges")
async def list_challenges_endpoint(_: bool = Depends(verify_sensitive_token)):
    """The pending anti-bot challenges awaiting a human. The UI polls
    this; each entry is a 'Sentinel needs you' handoff with the kind,
    prompt, page URL, and a screenshot for context."""
    from core.foundry.challenges import get_challenge_bus

    bus = get_challenge_bus()
    return [c.to_dict() for c in bus.pending_challenges()]


@router.post("/challenges/{challenge_id}/resolve")
async def resolve_challenge_endpoint(
    challenge_id: str,
    req: ResolveChallengeRequest,
    _: bool = Depends(verify_sensitive_token),
):
    """The 1-click handoff resolution. The human solved the CAPTCHA /
    clicked the email link / read the SMS code; this completes the
    awaiting replay's future and the automation resumes.

    For verification challenges, `extracted_value` carries the artifact
    (the link or code) the human supplied.
    """
    from core.foundry.challenges import get_challenge_bus

    bus = get_challenge_bus()
    # The challenge must still be pending (not timed out / already done).
    pending = bus.get_pending(challenge_id)
    if pending is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"challenge {challenge_id!r} is not pending — it may have "
                f"timed out, already been resolved, or never existed."
            ),
        )
    extracted_value = req.extracted_value
    if req.resolved and pending.needs_value_for:
        extracted_value = str(extracted_value or "").strip()
        if not extracted_value:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"challenge {challenge_id!r} requires a non-empty "
                    "operator value and remains pending."
                ),
            )
    ok = bus.resolve(
        challenge_id,
        resolved=req.resolved,
        extracted_value=extracted_value,
        note=req.note,
    )
    if not ok:
        raise HTTPException(
            status_code=409,
            detail=f"challenge {challenge_id!r} could not be resolved "
                   f"(already settled).",
        )
    return {"challenge_id": challenge_id, "resolved": req.resolved}


# ─────────────────────── signup orchestration ───────────────────────


@router.post("/envelopes")
async def create_envelope_endpoint(
    req: CreateEnvelopeRequest,
    _: bool = Depends(verify_sensitive_token),
):
    """Declare an authorization envelope — the researcher's up-front
    judgment (identity, target, scope, basis, allowed workflows, legal
    posture). Account creation runs strictly within it. The Foundry
    automates execution; the human makes THIS decision."""
    from core.foundry.authorization import create_envelope

    env = create_envelope(
        researcher_identity=req.researcher_identity,
        target_handle=req.target_handle,
        authorized_origins=req.authorized_origins,
        authorization_basis=req.authorization_basis,
        allowed_workflows=req.allowed_workflows,
        provisioned_persona_ids_by_origin=req.provisioned_persona_ids_by_origin,
        signup_persona_ids_by_origin=req.signup_persona_ids_by_origin,
        signup_recipe_ids_by_origin=req.signup_recipe_ids_by_origin,
        signup_recipe_ids_by_origin_and_persona=(
            req.signup_recipe_ids_by_origin_and_persona
        ),
        h1_capture_urls_by_origin_and_persona=(
            req.h1_capture_urls_by_origin_and_persona
        ),
        disclosure_attestation=req.disclosure_attestation,
        max_accounts_per_service=req.max_accounts_per_service,
        legal_posture=req.legal_posture,
        ttl_days=req.ttl_days,
    )
    return env.to_dict()


@router.get("/envelopes")
async def list_envelopes_endpoint(
    target_handle: Optional[str] = None,
    _: bool = Depends(verify_sensitive_token),
):
    """List authorization envelopes (with their approved/unapproved
    context), optionally filtered by target."""
    from core.foundry.authorization import list_envelopes

    return [e.to_dict() for e in list_envelopes(target_handle)]


@router.get("/envelopes/{envelope_id}/proof")
async def envelope_proof_endpoint(
    envelope_id: str,
    _: bool = Depends(verify_sensitive_token),
):
    """Emit the authorization proof for an APPROVED envelope — the
    disclosed-authorization + auditability + enforceable-controls
    artifact that SHOULD replace CAPTCHA for an authorized researcher-
    agent. 409 if the envelope is in an UNAPPROVED context (no proof to
    offer; the human checkpoint stands)."""
    from core.foundry.authorization import get_envelope

    env = get_envelope(envelope_id)
    if env is None:
        raise HTTPException(status_code=404, detail=f"envelope {envelope_id!r} not found")
    proof = env.authorization_proof(audit_reference=f"envelope:{envelope_id}")
    if proof is None:
        raise HTTPException(
            status_code=409,
            detail=(
                "envelope is in an UNAPPROVED context — no authorization "
                "proof. Attest disclosure + ensure scope/basis/expiry are "
                "set to reach an APPROVED context."
            ),
        )
    return proof


# ───────────────── behavioral primary planner ─────────────────


_MAX_BEHAVIORAL_CAPTURE_BYTES = 16 * 1024 * 1024
_MAX_BEHAVIORAL_CONTROL_BYTES = 2 * 1024 * 1024
_MAX_BEHAVIORAL_RESPONSE_CHARS = 2 * 1024 * 1024


def _behavioral_scope_filter(target_origin: str):
    parsed_target = urlsplit(target_origin)
    if parsed_target.scheme not in {"http", "https"} or not parsed_target.netloc:
        raise ValueError("target_origin must be an absolute HTTP(S) origin")
    origin = f"{parsed_target.scheme}://{parsed_target.netloc}"

    def in_scope(url: str) -> bool:
        parsed = urlsplit(str(url or ""))
        if not parsed.scheme and not parsed.netloc:
            return str(url or "").startswith("/")
        return (
            parsed.scheme in {"http", "https"}
            and f"{parsed.scheme}://{parsed.netloc}" == origin
        )

    return origin, in_scope


def _bounded_in_scope_records(
    records: List[Dict[str, Any]], scope_filter
) -> List[Dict[str, Any]]:
    return [dict(record) for record in records if scope_filter(str(record.get("url") or ""))]


def _behavioral_capture_bytes(*record_sets: List[Dict[str, Any]]) -> int:
    return sum(
        len(
            json.dumps(
                record,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        )
        for records in record_sets
        for record in records
    )


def _behavioral_control_bytes(*control_sets: List[Dict[str, Any]]) -> int:
    return sum(
        len(
            json.dumps(
                control,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        )
        for controls in control_sets
        for control in controls
    )


def _bounded_script_urls(script_urls: List[str], scope_filter) -> List[str]:
    normalized = [str(url).strip() for url in script_urls]
    if any(len(url) > 16 * 1024 for url in normalized):
        raise ValueError("script URL exceeds the 16 KiB execution limit")
    in_scope = {url for url in normalized if url and scope_filter(url)}
    return sorted(in_scope)[:16]


def _graph_bound_capture_selection_descriptor(run) -> Dict[str, Any]:
    """Return the value-instance-independent graph selection shape."""

    payout_plan = run.payout_goal_plan
    selected = payout_plan.selected
    selected_value = None
    if selected is not None:
        goal = selected.goal.to_dict()
        selected_value = {
            "status": selected.status,
            "backend": selected.backend,
            "blockers": list(selected.blockers),
            "goal": {
                key: goal.get(key)
                for key in (
                    "security_property",
                    "sink",
                    "terminal_operation_id",
                    "witness_requirements",
                )
            },
            "world_requirement": selected.world_requirement.to_dict(),
        }
    plans = [
        {
            "family": plan.family,
            "baseline_operation_ids": list(plan.baseline_operation_ids),
            "treatment_operation_ids": list(plan.treatment_operation_ids),
            "remaining_execution_blockers": list(
                plan.remaining_execution_blockers
            ),
        }
        for plan in run.prerequisite_requests.plans
    ]
    plans.sort(key=lambda value: json.dumps(value, sort_keys=True))
    return {
        "payout_status": payout_plan.status,
        "selected": selected_value,
        "plans": plans,
    }


def _capability_effect_receipt_projection(
    response: Mapping[str, Any],
    *,
    retain_authoritative_evidence: bool = False,
) -> Mapping[str, Any]:
    """Keep evidence only on the authoritative inner execution receipt."""

    if response.get("kind") != "capability_effect_one_click":
        return response
    if retain_authoritative_evidence and "capability_effect_evidence" in response:
        return response
    promotion = response.get("capability_effect_promotion")
    source_receipt = response.get("receipt")
    if (
        isinstance(promotion, Mapping)
        and isinstance(source_receipt, Mapping)
        and isinstance(promotion.get("assessment_session_id"), str)
        and isinstance(source_receipt.get("receipt_id"), str)
    ):
        return {
            "kind": "capability_effect_orchestration",
            "status": "completed",
            "source_receipt_id": source_receipt["receipt_id"],
            "assessment_session_id": promotion["assessment_session_id"],
        }
    projected = {
        "status": "no_executable_candidate",
        "plan": {"selected_proposal_id": None},
        "execution": None,
        "finding": None,
        "finding_confirmed": False,
        "graphql_resolution": response.get("graphql_resolution"),
    }
    for field_name in ("read_exploration", "interaction_acquisition"):
        if field_name in response:
            projected[field_name] = response[field_name]
    return projected


def _workflow_effect_receipt_projection(
    response: Mapping[str, Any],
    *,
    retain_authoritative_evidence: bool = False,
) -> Mapping[str, Any]:
    """Retain typed workflow evidence only for a completed outer source."""

    if response.get("kind") != "workflow_invariant_effect_one_click":
        return response
    if retain_authoritative_evidence and "workflow_effect_evidence" in response:
        return response
    projected = {
        "status": "no_executable_candidate",
        "plan": {"selected_proposal_id": None},
        "execution": None,
        "finding": None,
        "finding_confirmed": False,
        "graphql_resolution": response.get("graphql_resolution"),
    }
    for field_name in ("read_exploration", "interaction_acquisition"):
        if field_name in response:
            projected[field_name] = response[field_name]
    return projected


def _concurrency_effect_receipt_projection(
    response: Mapping[str, Any],
) -> Mapping[str, Any]:
    """Persist only a generic root status until concurrency receipts exist."""

    if response.get("kind") != "concurrency_invariant_effect_one_click":
        return response
    projected = {
        "status": "no_executable_candidate",
        "plan": {"selected_proposal_id": None},
        "execution": None,
        "finding": None,
        "finding_confirmed": False,
        "graphql_resolution": response.get("graphql_resolution"),
    }
    for field_name in ("read_exploration", "interaction_acquisition"):
        if field_name in response:
            projected[field_name] = response[field_name]
    return projected


def _capability_execution_policy_snapshot(policy_digest: str) -> Mapping[str, Any]:
    """Seal the already-admitted execution boundary without adding authority."""

    from core.behavior.capability_effect_evidence import (
        CapabilityEffectExecutionPolicySnapshot,
    )

    if isinstance(policy_digest, str) and policy_digest.startswith("sha256:"):
        policy_digest = policy_digest.removeprefix("sha256:")
    if (
        not isinstance(policy_digest, str)
        or len(policy_digest) != 64
        or any(character not in "0123456789abcdef" for character in policy_digest)
    ):
        raise ValueError("capability execution policy digest is invalid")
    return CapabilityEffectExecutionPolicySnapshot.build(
        policy_ref=f"capability_effect_execution_policy:{policy_digest}",
        primary_execution_gate_enabled=True,
        capability_effect_execution_gate_enabled=True,
        authorization_admitted=True,
        persona_admitted=True,
        ownership_admitted=True,
        origin_admitted=True,
        policy_admitted=True,
        budget_admitted=True,
        receipt_admitted=True,
        cleanup_required=True,
    ).to_dict()


@router.get("/capability-effect/executions/{execution_id}")
async def get_capability_effect_execution_endpoint(
    execution_id: str,
    _: bool = Depends(verify_token),
):
    """Read one retained execution/promotion state without target access."""

    from core.behavior.capability_effect_promotion import (
        CapabilityEffectPromotionError,
        CapabilityEffectPromotionService,
    )

    try:
        status = CapabilityEffectPromotionService().status(execution_id)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        if isinstance(exc, CapabilityEffectPromotionError):
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        raise HTTPException(
            status_code=503,
            detail="capability evidence store unavailable",
        ) from exc
    if status.reason_code == "execution_not_found":
        raise HTTPException(status_code=404, detail=status.to_dict())
    return status.to_dict()


@router.post("/capability-effect/executions/{execution_id}/promote")
async def promote_capability_effect_execution_endpoint(
    execution_id: str,
    _: bool = Depends(verify_sensitive_token),
):
    """Retry one existing source locally; replacement evidence is not accepted."""

    from core.behavior.capability_effect_promotion import (
        CapabilityEffectPromotionError,
        CapabilityEffectPromotionService,
    )

    try:
        status = CapabilityEffectPromotionService().promote(execution_id)
    except (OSError, RuntimeError, TypeError, ValueError) as exc:
        if isinstance(exc, CapabilityEffectPromotionError):
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        raise HTTPException(
            status_code=503,
            detail="capability evidence store unavailable",
        ) from exc
    if status.reason_code == "execution_not_found":
        raise HTTPException(status_code=404, detail=status.to_dict())
    return status.to_dict()


@router.post("/behavioral-authorization")
async def run_behavioral_authorization_endpoint(
    req: RunBehavioralAuthorizationRequest,
    _: bool = Depends(verify_sensitive_token),
):
    """Resolve one frontier obligation and, when enabled, execute it once.

    ``SENTINELFORGE_BEHAVIOR_PRIMARY`` defaults off. In that state this endpoint
    returns the behavioral plan but cannot reach the SND replay transport.
    """
    import asyncio
    import os

    from core.behavior.active import (
        BoundedResponseText,
        CONTROLLED_WORKFLOW,
        ControlledAuthorizationExecutor,
        ControlledExecutionDenied,
    )
    from core.behavior.scheduler import (
        BehavioralPrimaryScheduler,
        PrimaryPlannerConfig,
    )
    from core.behavior.resolver import (
        ClosedLoopResolverRun,
        ClosedLoopResolverConfig,
        ClosedLoopResolverDenied,
        SingleStepObligationResolver,
    )
    from core.behavior.boundary import (
        FreshOwnedBoundaryConfig,
        FreshOwnedBoundaryDenied,
        FreshOwnedBoundaryExecutor,
    )
    from core.behavior.omission_confirmation import (
        FRESH_OMISSION_CONFIRMATION_WORKFLOW,
        FreshOmissionConfirmationAdmission,
        FreshOmissionConfirmationConfig,
        FreshOmissionConfirmationExecutor,
    )
    from core.behavior.omission_boundary import (
        FRESH_OMISSION_WORKFLOW,
        FreshOmissionDenied,
    )
    from core.behavior.factory import (
        OwnedExperimentFactory,
        OwnedExperimentFactoryDenied,
    )
    from core.behavior.runtime import (
        CONTROLLED_SEQUENCE_WORKFLOW,
        ControlledSequenceDenied,
    )
    from core.behavior.continuation import (
        BoundedContinuationConfig,
        BoundedContinuationController,
        BoundedContinuationDenied,
        ContinuationRound,
    )
    from core.behavior.explorer import BehavioralReadExplorer
    from core.behavior.graphql_catalog import PersistedOperationCatalog
    from core.behavior.receipts import (
        ABORTED,
        COMPLETED,
        BehavioralReceiptStore,
        ReceiptStoreError,
        redacted_behavioral_execution_denial_response,
        redacted_outcome,
        redacted_receipt_context,
        request_fingerprint,
    )
    from core.behavior.orchestrator import (
        BehavioralShadowOrchestrator,
        OwnedExperimentShadowContext,
    )
    from core.behavior.interactions import InteractionIntentMiner
    from core.behavior.interaction_boundary import (
        INTERACTION_ACQUISITION_MODE,
        INTERACTION_ACQUISITION_WORKFLOW,
        InteractionAcquisitionConfig,
        InteractionAcquisitionDenied,
        InteractionReadAcquisitionAdmission,
        InteractionReadAcquisitionBoundary,
    )
    from core.behavior.interaction_state import (
        BROWSER_STATE_EXPLORER_MODE,
        BrowserStateLimits,
        build_acquisition_transition,
        build_chained_acquisition_transition,
    )
    from core.behavior.interaction_render import (
        INTERACTION_RENDER_MODE,
        INTERACTION_RENDER_WORKFLOW,
        InteractionRenderConfig,
        InteractionRenderDenied,
        InteractionRenderObservationBoundary,
    )
    from core.behavior.interaction_second_transition import (
        INTERACTION_SECOND_TRANSITION_MODE,
        INTERACTION_SECOND_TRANSITION_WORKFLOW,
        InteractionSecondReadAdmission,
        InteractionSecondReadBoundary,
        InteractionSecondTransitionConfig,
        InteractionSecondTransitionDenied,
    )
    from core.behavior.interaction_adaptive import (
        INTERACTION_ADAPTIVE_MODE,
        INTERACTION_ADAPTIVE_WORKFLOW,
        InteractionAdaptiveConfig,
        InteractionAdaptiveController,
        InteractionAdaptiveDenied,
        InteractionAdaptiveDerivation,
    )
    from core.behavior.interaction_cross_proof import (
        CROSS_PERSONA_PROOF_MODE,
        InteractionCrossPersonaProofBoundary,
        InteractionCrossPersonaProofDenied,
    )
    from core.behavior.adaptive_proof import (
        AdaptiveProofHandoff,
        AdaptiveProofHandoffDenied,
    )
    from core.behavior.feedback import ReceiptDispositionAdapter
    from core.behavior.experiment_admission import (
        ProofExperimentAdmissionConfig,
        experiment_persona_ref,
    )
    from core.behavior.experiment_generalized_authorization import (
        GeneralizedAuthorizationExecutionConfig,
    )
    from core.behavior.generalized_authorization_one_click import (
        GeneralizedAuthorizationOneClickDenied,
        GeneralizedAuthorizationOneClickDispatcher,
    )
    from core.behavior.prerequisite_admission import (
        GRAPH_BOUND_PREREQUISITE_WORKFLOW,
        GraphBoundManifestAdmissionDenied,
    )
    from core.behavior.prerequisite_capture_freshness import (
        GraphBoundCaptureFreshnessBinding,
        GraphBoundCaptureFreshnessDenied,
    )
    from core.behavior.prerequisite_execution import (
        GRAPH_BOUND_PREREQUISITE_EXECUTION_ENV,
        GraphBoundPrerequisiteExecutionConfig,
        GraphBoundPrerequisiteExecutionDenied,
    )
    from core.behavior.prerequisite_execution_claim import (
        GRAPH_BOUND_EXECUTION_CLAIM_ENV,
        GraphBoundExecutionClaimConfig,
        GraphBoundExecutionClaimDenied,
    )
    from core.behavior.prerequisite_one_click import (
        GraphBoundPrerequisiteOneClickDenied,
        GraphBoundPrerequisiteOneClickDispatcher,
    )
    from core.behavior.prerequisite_provisioning import (
        GRAPH_BOUND_FRESH_WORLD_PROVISIONING_ENV,
    )
    from core.behavior.prerequisite_request_binding import (
        GraphBoundRequestBindingDenied,
    )
    from core.behavior.role_effect_evaluation import (
        RoleProtectedEffectExecutionConfig,
        RoleProtectedEffectExecutionDenied,
    )
    from core.behavior.role_execution_claim import (
        RoleMonotonicityExecutionClaimConfig,
        RoleMonotonicityExecutionClaimDenied,
    )
    from core.behavior.role_membership_lifecycle import (
        RoleMembershipLifecycleConfig,
        make_native_role_session_executor,
    )
    from core.behavior.role_monotonicity import (
        ROLE_MONOTONICITY_WORKFLOW,
        RoleMonotonicityExperimentDenied,
    )
    from core.behavior.role_monotonicity_one_click import (
        RoleMonotonicityOneClickConfig,
        RoleMonotonicityOneClickDenied,
        RoleMonotonicityOneClickDispatcher,
        RoleMonotonicityOneClickInternalError,
        RoleMonotonicityOneClickSpecification,
    )
    from core.behavior.role_request_binding import (
        RoleMonotonicityRequestBindingDenied,
    )
    from core.behavior.capability_effect_one_click import (
        CapabilityEffectExecutionConfig,
        CapabilityEffectExecutionDenied,
        CapabilityEffectOneClickDenied,
        CapabilityEffectOneClickDispatcher,
        CapabilityEffectOneClickRun,
        CapabilityEffectOneClickSpecification,
    )
    from core.behavior.workflow_invariant_effect_one_click import (
        WorkflowEffectExecutionConfig,
        WorkflowEffectOneClickDenied,
        WorkflowEffectOneClickDispatcher,
        WorkflowEffectOneClickRun,
        WorkflowEffectOneClickSpecification,
    )
    from core.behavior.concurrency_invariant_effect_one_click import (
        ConcurrencyEffectExecutionConfig,
        ConcurrencyEffectOneClickDenied,
        ConcurrencyEffectOneClickDispatcher,
        ConcurrencyEffectOneClickRun,
        ConcurrencyEffectOneClickSpecification,
        build_concurrency_effect_specification,
        parse_concurrency_effect_thin_body,
    )
    from core.behavior.capability_effect_evidence import (
        build_capability_effect_evidence,
    )
    from core.behavior.workflow_effect_evidence import (
        WorkflowEffectEvidence,
        bind_to_run as bind_workflow_effect_to_run,
        workflow_effect_producer_build_identity,
        workflow_runtime_evidence_classification,
    )
    from core.behavior.capability_effect_promotion import (
        CapabilityEffectPromotionService,
        runtime_evidence_classification,
    )
    from core.behavior.workflow_effect_promotion import (
        WorkflowEffectPromotionService,
    )
    from core.behavior.affordances import ClientArtifact
    from core.cortex.execution_policy import (
        DENIED_STATUS,
        ExecutionPolicy,
        PolicyExecutor,
    )
    from core.foundry.authorization import get_envelope
    from core.foundry.identity_adapter import (
        authorization_envelope_binding,
        stable_identity_source_ref,
    )
    from core.foundry.vault import PersonaVault
    from core.safety.provenance import ProvenanceSink
    from core.safety.proof_budget import ProofBudget
    from core.safety.ownership_registry import OwnershipRegistry
    from core.safety.action_classifier import SAFE_READ
    from core.wraith.bola_replay import ReplayRequest, SNDReplayTransport
    from core.server.routers.driver import (
        inspect_interaction_response,
        resolve_interaction_navigation,
        resolve_interaction_response_navigation,
    )

    try:
        target_origin, scope_filter = _behavioral_scope_filter(req.target_origin)
        if req._scan_scope_filter is not None:
            from core.base.exceptions import ScopePolicyViolationError
            from core.net.egress import admit_egress

            origin_filter = scope_filter
            scan_filter = req._scan_scope_filter
            def scope_filter(url: str) -> bool:
                return origin_filter(url) and scan_filter(url)
            try:
                admit_egress(target_origin, scope_filter)
            except ScopePolicyViolationError as exc:
                raise HTTPException(
                    status_code=409, detail="scan_scope_denied_behavioral_replay"
                ) from exc
        if (
            _behavioral_capture_bytes(req.source_records, req.peer_records)
            > _MAX_BEHAVIORAL_CAPTURE_BYTES
        ):
            raise ValueError("paired capture exceeds the 16 MiB execution limit")
        if (
            _behavioral_control_bytes(
                req.source_controls,
                req.peer_controls,
            )
            > _MAX_BEHAVIORAL_CONTROL_BYTES
        ):
            raise ValueError(
                "paired interaction controls exceed the 2 MiB analysis limit"
            )
        source_records = _bounded_in_scope_records(req.source_records, scope_filter)
        peer_records = _bounded_in_scope_records(req.peer_records, scope_filter)
        prior_source_records = None
        prior_peer_records = None
        if req.prior_source_records is not None:
            if (
                _behavioral_capture_bytes(
                    req.prior_source_records,
                    req.prior_peer_records or [],
                )
                > _MAX_BEHAVIORAL_CAPTURE_BYTES
            ):
                raise ValueError(
                    "prior paired capture exceeds the 16 MiB execution limit"
                )
            prior_source_records = _bounded_in_scope_records(
                req.prior_source_records,
                scope_filter,
            )
            prior_peer_records = _bounded_in_scope_records(
                req.prior_peer_records or [],
                scope_filter,
            )
        script_urls = _bounded_script_urls(req.script_urls, scope_filter)
        if req.interaction_page_url and not scope_filter(req.interaction_page_url):
            raise ValueError("interaction page is outside the target origin")
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not source_records or not peer_records:
        raise HTTPException(status_code=400, detail="paired captures have no in-scope records")
    if req.prior_source_records is not None and (
        not prior_source_records or not prior_peer_records
    ):
        raise HTTPException(
            status_code=400,
            detail="prior paired captures have no in-scope records",
        )
    workflow_effect_records = tuple(source_records)
    concurrency_effect_records = tuple(source_records)
    role_specification = None
    if req.role_monotonicity is not None:
        try:
            role_specification = (
                RoleMonotonicityOneClickSpecification.from_mapping(
                    req.role_monotonicity,
                    target_origin=target_origin,
                )
            )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    role_profile_selected = role_specification is not None
    capability_effect_specification = None
    if req.capability_effect is not None:
        try:
            capability_effect_specification = (
                CapabilityEffectOneClickSpecification.from_mapping(
                    req.capability_effect,
                    target_origin=target_origin,
                )
            )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    capability_effect_profile_selected = (
        capability_effect_specification is not None
    )
    workflow_effect_specification = None
    if req.workflow_effect is not None:
        try:
            workflow_effect_specification = WorkflowEffectOneClickSpecification.from_mapping(
                req.workflow_effect, target_origin=target_origin
            )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    workflow_effect_profile_selected = workflow_effect_specification is not None
    concurrency_effect_specification = None
    concurrency_effect_thin_body = None
    if req.concurrency_effect is not None:
        try:
            if "binding" in req.concurrency_effect:
                concurrency_effect_specification = (
                    ConcurrencyEffectOneClickSpecification.from_mapping(
                        req.concurrency_effect, target_origin=target_origin
                    )
                )
            else:
                concurrency_effect_thin_body = parse_concurrency_effect_thin_body(
                    req.concurrency_effect, target_origin=target_origin
                )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    concurrency_effect_profile_selected = req.concurrency_effect is not None
    if role_profile_selected and capability_effect_profile_selected:
        raise HTTPException(
            status_code=409,
            detail=(
                "role monotonicity and capability effect profiles are mutually "
                "exclusive"
            ),
        )
    if workflow_effect_profile_selected and (
        role_profile_selected or capability_effect_profile_selected
    ):
        raise HTTPException(
            status_code=409,
            detail="active behavioral profiles are mutually exclusive",
        )
    if concurrency_effect_profile_selected and (
        role_profile_selected
        or capability_effect_profile_selected
        or workflow_effect_profile_selected
    ):
        raise HTTPException(
            status_code=409,
            detail="active behavioral profiles are mutually exclusive",
        )
    exclusive_profile_selected = (
        role_profile_selected
        or capability_effect_profile_selected
        or workflow_effect_profile_selected
        or concurrency_effect_profile_selected
    )
    source_controls = tuple(req.source_controls)
    peer_controls = tuple(req.peer_controls)
    try:
        interaction_preview = InteractionIntentMiner().mine(
            source_controls,
            target_origin=target_origin,
            world_id=req.source_persona_id,
            peer_controls=peer_controls,
            peer_world_id=req.peer_persona_id,
            page_url=req.interaction_page_url,
        )
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    vault = PersonaVault()
    source_persona = vault.get_persona(req.source_persona_id)
    peer_persona = vault.get_persona(req.peer_persona_id)
    if source_persona is None or peer_persona is None:
        raise HTTPException(status_code=404, detail="one or both research personas were not found")
    if req._require_independent_witness:
        sessions = req._native_session_ids
        if (
            not isinstance(sessions, dict)
            or set(sessions) != {
                source_persona.persona_id, peer_persona.persona_id
            }
            or any(
                not isinstance(value, str)
                or not value
                or len(value) > 512
                or any(ord(character) < 32 for character in value)
                for value in sessions.values()
            )
            or len(set(sessions.values())) != 2
        ):
            raise HTTPException(
                status_code=409, detail="native proof session binding is unavailable"
            )
    envelope = get_envelope(req.envelope_id)
    if envelope is None:
        raise HTTPException(status_code=404, detail=f"envelope {req.envelope_id!r} not found")
    if CONTROLLED_WORKFLOW not in envelope.allowed_workflows:
        # Surface the missing up-front permission even while runtime activation
        # is disabled; otherwise enabling later would change a plan into a 403.
        raise HTTPException(
            status_code=409,
            detail=f"authorization envelope does not permit {CONTROLLED_WORKFLOW!r}",
        )
    if concurrency_effect_thin_body is not None:
        try:
            concurrency_effect_specification = build_concurrency_effect_specification(
                target_origin=target_origin,
                source_persona_id=req.source_persona_id,
                peer_persona_id=req.peer_persona_id,
                authorization=envelope,
                source_evidence_records=concurrency_effect_records,
                peer_evidence_records=peer_records,
                thin_body=concurrency_effect_thin_body,
            )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    resolver_config = ClosedLoopResolverConfig.from_environment()
    capability_effect_config = CapabilityEffectExecutionConfig.from_environment()
    workflow_effect_config = WorkflowEffectExecutionConfig.from_environment()
    concurrency_effect_config = ConcurrencyEffectExecutionConfig.from_environment()
    if concurrency_effect_thin_body is not None:
        concurrency_effect_config = ConcurrencyEffectExecutionConfig(
            enabled=all(
                (
                    concurrency_effect_config.enabled,
                    resolver_config.enabled,
                    ProofExperimentAdmissionConfig.from_environment().enabled,
                    GeneralizedAuthorizationExecutionConfig.from_environment().enabled,
                )
            )
        )
    if concurrency_effect_profile_selected and concurrency_effect_config.enabled:
        selected_actors = concurrency_effect_specification.binding.capture.actor_refs
        if selected_actors != (
            experiment_persona_ref(req.source_persona_id),
            experiment_persona_ref(req.peer_persona_id),
        ):
            raise HTTPException(
                status_code=409, detail="concurrency_effect_owned_persona_mismatch"
            )
    if (
        capability_effect_profile_selected
        and capability_effect_config.enabled
        and not resolver_config.enabled
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "capability effect execution requires "
                "SENTINELFORGE_BEHAVIOR_PRIMARY=1"
            ),
        )
    if (
        workflow_effect_profile_selected
        and workflow_effect_config.enabled
        and not resolver_config.enabled
    ):
        raise HTTPException(
            status_code=409,
            detail="workflow effect execution requires SENTINELFORGE_BEHAVIOR_PRIMARY=1",
        )
    if (
        concurrency_effect_profile_selected
        and concurrency_effect_config.enabled
        and not resolver_config.enabled
    ):
        raise HTTPException(
            status_code=409,
            detail="concurrency effect execution requires SENTINELFORGE_BEHAVIOR_PRIMARY=1",
        )
    # The inner boundary owns this profile selection too, so direct callers
    # cannot re-enable unrelated interaction authorities alongside the stricter
    # role-session contract.
    interaction_acquisition_config = (
        InteractionAcquisitionConfig()
        if exclusive_profile_selected
        else InteractionAcquisitionConfig.from_environment()
    )
    interaction_render_config = (
        InteractionRenderConfig()
        if exclusive_profile_selected
        else InteractionRenderConfig.from_environment()
    )
    interaction_second_config = (
        InteractionSecondTransitionConfig()
        if exclusive_profile_selected
        else InteractionSecondTransitionConfig.from_environment()
    )
    interaction_adaptive_config = (
        InteractionAdaptiveConfig()
        if exclusive_profile_selected
        else InteractionAdaptiveConfig.from_environment()
    )
    if interaction_acquisition_config.enabled and not resolver_config.enabled:
        raise HTTPException(
            status_code=409,
            detail=(
                "interaction acquisition requires "
                "SENTINELFORGE_BEHAVIOR_PRIMARY=1"
            ),
        )
    if (
        interaction_render_config.enabled
        and not interaction_acquisition_config.enabled
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "interaction response observation requires "
                "SENTINELFORGE_BEHAVIOR_INTERACTION_ACQUISITION=1"
            ),
        )
    if interaction_second_config.enabled and not interaction_render_config.enabled:
        raise HTTPException(
            status_code=409,
            detail=(
                "interaction second transition requires "
                "SENTINELFORGE_BEHAVIOR_INTERACTION_RENDER=1"
            ),
        )
    if (
        interaction_adaptive_config.enabled
        and not interaction_render_config.enabled
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "adaptive interaction requires "
                "SENTINELFORGE_BEHAVIOR_INTERACTION_RENDER=1"
            ),
        )
    if (
        interaction_adaptive_config.enabled
        and interaction_second_config.enabled
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "adaptive and fixed second interaction modes are mutually "
                "exclusive"
            ),
        )
    if (
        interaction_acquisition_config.enabled
        and INTERACTION_ACQUISITION_WORKFLOW not in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "authorization envelope does not permit "
                f"{INTERACTION_ACQUISITION_WORKFLOW!r}"
            ),
        )
    if (
        interaction_render_config.enabled
        and INTERACTION_RENDER_WORKFLOW not in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "authorization envelope does not permit "
                f"{INTERACTION_RENDER_WORKFLOW!r}"
            ),
        )
    if (
        interaction_second_config.enabled
        and INTERACTION_SECOND_TRANSITION_WORKFLOW
        not in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "authorization envelope does not permit "
                f"{INTERACTION_SECOND_TRANSITION_WORKFLOW!r}"
            ),
        )
    if (
        interaction_adaptive_config.enabled
        and INTERACTION_ADAPTIVE_WORKFLOW not in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "authorization envelope does not permit "
                f"{INTERACTION_ADAPTIVE_WORKFLOW!r}"
            ),
        )
    # Exact role and capability-effect requests each select a mutually exclusive
    # active profile. Keep passive reconstruction available, but do not let
    # ambient process configuration add prerequisites, selection candidates, or
    # dispatch authority to either request.
    continuation_config = (
        BoundedContinuationConfig()
        if exclusive_profile_selected
        else BoundedContinuationConfig.from_environment()
    )
    try:
        continuation_config.authorize(envelope, target_origin=target_origin)
    except BoundedContinuationDenied as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    fresh_boundary_config = (
        FreshOwnedBoundaryConfig()
        if exclusive_profile_selected
        else FreshOwnedBoundaryConfig.from_environment()
    )
    omission_confirmation_config = (
        FreshOmissionConfirmationConfig()
        if exclusive_profile_selected
        else FreshOmissionConfirmationConfig.from_environment()
    )
    proof_experiment_admission_config = (
        ProofExperimentAdmissionConfig()
        if exclusive_profile_selected
        else ProofExperimentAdmissionConfig.from_environment()
    )
    generalized_authorization_execution_config = (
        GeneralizedAuthorizationExecutionConfig()
        if exclusive_profile_selected
        else GeneralizedAuthorizationExecutionConfig.from_environment()
    )
    graph_bound_claim_config = (
        GraphBoundExecutionClaimConfig()
        if exclusive_profile_selected
        else GraphBoundExecutionClaimConfig.from_environment()
    )
    graph_bound_execution_config = (
        GraphBoundPrerequisiteExecutionConfig()
        if exclusive_profile_selected
        else GraphBoundPrerequisiteExecutionConfig.from_environment()
    )
    graph_bound_claim_gate_enabled = (
        False
        if exclusive_profile_selected
        else os.environ.get(GRAPH_BOUND_EXECUTION_CLAIM_ENV, "").strip().lower()
        in {"1", "true", "yes", "on"}
    )
    graph_bound_provisioning_gate_enabled = (
        False
        if exclusive_profile_selected
        else os.environ.get(GRAPH_BOUND_FRESH_WORLD_PROVISIONING_ENV, "")
        .strip()
        .lower()
        in {"1", "true", "yes", "on"}
    )
    graph_bound_execution_gate_enabled = (
        False
        if exclusive_profile_selected
        else os.environ.get(GRAPH_BOUND_PREREQUISITE_EXECUTION_ENV, "")
        .strip()
        .lower()
        in {"1", "true", "yes", "on"}
    )
    role_one_click_config = RoleMonotonicityOneClickConfig.from_environment()
    role_claim_config = RoleMonotonicityExecutionClaimConfig.from_environment()
    role_lifecycle_config = RoleMembershipLifecycleConfig.from_environment()
    role_execution_config = RoleProtectedEffectExecutionConfig.from_environment()
    role_execution_active = all(
        (
            role_one_click_config.enabled,
            role_claim_config.enabled,
            role_lifecycle_config.enabled,
            role_execution_config.enabled,
        )
    )
    capture_freshness = None
    if (
        continuation_config.enabled
        and GRAPH_BOUND_PREREQUISITE_WORKFLOW in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "bounded continuation and graph-bound prerequisite execution "
                "are mutually exclusive"
            ),
        )
    if (
        graph_bound_claim_config.enabled
        and graph_bound_execution_config.enabled
        and GRAPH_BOUND_PREREQUISITE_WORKFLOW
        not in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "graph-bound prerequisite authorization denied; missing "
                f"signed workflow: {GRAPH_BOUND_PREREQUISITE_WORKFLOW}"
            ),
        )
    if (
        role_specification is not None
        and continuation_config.enabled
        and ROLE_MONOTONICITY_WORKFLOW in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "bounded continuation and role monotonicity execution are "
                "mutually exclusive"
            ),
        )
    if (
        role_specification is not None
        and role_execution_active
        and ROLE_MONOTONICITY_WORKFLOW not in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "role monotonicity authorization denied; missing signed "
                f"workflow: {ROLE_MONOTONICITY_WORKFLOW}"
            ),
        )
    if (
        graph_bound_claim_gate_enabled
        and graph_bound_provisioning_gate_enabled
        and graph_bound_execution_gate_enabled
    ):
        if prior_source_records is None or prior_peer_records is None:
            raise HTTPException(
                status_code=409,
                detail=(
                    "graph-bound prerequisite execution requires an explicit "
                    "prior paired capture"
                ),
            )
        try:
            capture_freshness = GraphBoundCaptureFreshnessBinding.build(
                prior_source_records=prior_source_records,
                prior_peer_records=prior_peer_records,
                current_source_records=source_records,
                current_peer_records=peer_records,
                target_origin=target_origin,
                source_world_id=source_persona.persona_id,
                peer_world_id=peer_persona.persona_id,
            )
        except GraphBoundCaptureFreshnessDenied as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    if omission_confirmation_config.enabled:
        missing_workflows = sorted(
            {
                CONTROLLED_SEQUENCE_WORKFLOW,
                FRESH_OMISSION_WORKFLOW,
                FRESH_OMISSION_CONFIRMATION_WORKFLOW,
            }
            - set(envelope.allowed_workflows)
        )
        if missing_workflows:
            raise HTTPException(
                status_code=409,
                detail=(
                    "omission confirmation authorization denied; "
                    f"missing signed workflows: {', '.join(missing_workflows)}"
                ),
            )
    config = PrimaryPlannerConfig(enabled=resolver_config.enabled)
    scheduler = BehavioralPrimaryScheduler(config)
    obligation_resolver = SingleStepObligationResolver(resolver_config)
    catalog = PersistedOperationCatalog()
    catalog.ingest_capture_records(source_records, source="source_capture")
    catalog.ingest_capture_records(peer_records, source="peer_capture")
    asset_resolution = {
        "attempted": 0,
        "fetched": 0,
        "failed": 0,
        "documents_added": 0,
    }
    shadow_artifacts = []
    controlled_executor = None
    generalized_authorization_executor = None
    graph_bound_prerequisite_executor = None
    role_monotonicity_executor = None
    capability_effect_executor = None
    workflow_effect_executor = None
    concurrency_effect_executor = None
    capability_effect_policy = None
    capability_effect_provenance = None
    capability_effect_policy_snapshot = None
    capability_effect_admission = None
    capability_effect_promotion_service = None
    capability_effect_runtime_classification = None
    workflow_effect_admission = None
    workflow_effect_promotion_service = None
    workflow_effect_runtime_classification = None
    workflow_effect_producer_identity = None
    fresh_boundary_executor = None
    omission_confirmation_admission = None
    executors = None
    boundary_executors = None
    receipt_store = None
    receipt_fingerprint = None
    receipt_reservation_token = None

    def abort_reserved_root_receipt(reason: str) -> None:
        if (
            receipt_store is None
            or receipt_fingerprint is None
            or receipt_reservation_token is None
        ):
            return
        try:
            receipt_store.abort(
                receipt_fingerprint,
                reservation_token=receipt_reservation_token,
                reason=reason,
            )
        except (OSError, ReceiptStoreError):
            logger.exception("failed to terminate reserved behavioral receipt")

    read_exploration = {
        "status": "disabled",
        "pairs_attempted": 0,
        "pairs_completed": 0,
        "requests_attempted": 0,
        "requests_sent": 0,
        "successful_responses": 0,
        "policy_denials": 0,
        "failed_requests": 0,
        "candidates_discovered": 0,
        "selected_after_pair": 0,
        "frontier_exhausted": False,
    }
    interaction_acquisition = {
        "schema_version": 1,
        "mode": INTERACTION_ACQUISITION_MODE,
        "status": (
            "not_needed"
            if interaction_acquisition_config.enabled
            else "disabled"
        ),
        "target_requests_sent": 0,
    }
    cross_persona_proof_run = None
    cross_persona_proof_shadow = None
    cross_persona_proof_records = None
    cross_persona_independent_proof = None
    if interaction_render_config.enabled:
        interaction_acquisition["render_observation"] = {
            "schema_version": 1,
            "mode": INTERACTION_RENDER_MODE,
            "status": "not_needed",
            "target_requests_sent": 0,
            "executable": False,
        }
    if interaction_second_config.enabled:
        interaction_acquisition["second_transition"] = {
            "schema_version": 1,
            "mode": INTERACTION_SECOND_TRANSITION_MODE,
            "status": "not_needed",
            "target_requests_sent": 0,
            "executable": False,
        }
    if interaction_adaptive_config.enabled:
        interaction_acquisition["adaptive_chain"] = {
            "schema_version": 1,
            "mode": INTERACTION_ADAPTIVE_MODE,
            "status": "not_needed",
            "target_requests_sent": 0,
            "executable": False,
        }
    if config.enabled:
        transport = SNDReplayTransport(scope_filter=scope_filter)
        policy = ExecutionPolicy(
            "bounty_safe",
            scope_filter=scope_filter,
            budget=ProofBudget(
                max_total_requests=40,
                max_requests_per_endpoint=5,
                max_cross_object_reads=(
                    2 if continuation_config.enabled else 1
                ),
                max_privilege_mutations=0,
                max_creates=0,
                allow_delete=False,
                allow_real_user_data_access=False,
            ),
        )
        provenance = ProvenanceSink()
        provenance.record_context(
            target=target_origin,
            proof_mode="bounty_safe",
            policy_digest=policy.digest(),
        )

        def make_executor(
            persona_id: str,
            execution_policy: ExecutionPolicy,
            execution_provenance: ProvenanceSink,
        ) -> PolicyExecutor:
            async def raw_send(method, url, body=None, **kwargs):
                headers = kwargs.get("headers") or {}
                response_cap = kwargs.get("_max_response_chars")
                redirect_mode = kwargs.get("_redirect_mode", "manual")
                if (
                    isinstance(response_cap, bool)
                    or not isinstance(response_cap, int)
                    or response_cap <= 0
                ):
                    response_cap = _MAX_BEHAVIORAL_RESPONSE_CHARS
                if redirect_mode not in {"follow", "manual"}:
                    raise ValueError("unsupported replay redirect mode")
                replay_request = ReplayRequest(
                    method=str(method),
                    url=str(url),
                    body=(body if isinstance(body, str) or body is None else json.dumps(body)),
                    headers={str(key): str(value) for key, value in headers.items()},
                    max_response_chars=response_cap,
                    redirect_mode=redirect_mode,
                )
                if req._native_session_ids is not None:
                    session_id = req._native_session_ids.get(persona_id)
                    if not isinstance(session_id, str) or not session_id:
                        raise ValueError("native proof session binding is unavailable")
                    bound = await transport.send_bound(
                        persona_id, session_id, replay_request
                    )
                    response = bound.response
                else:
                    response = await transport.send(persona_id, replay_request)
                return response.status, BoundedResponseText(
                    response.body,
                    body_truncated=response.body_truncated,
                )

            return PolicyExecutor(
                raw_send,
                execution_policy,
                provenance=execution_provenance,
            )

        executors = {
            source_persona.persona_id: make_executor(
                source_persona.persona_id,
                policy,
                provenance,
            ),
            peer_persona.persona_id: make_executor(
                peer_persona.persona_id,
                policy,
                provenance,
            ),
        }
        if capability_effect_profile_selected:
            capability_effect_policy = ExecutionPolicy(
                "bounty_safe",
                scope_filter=scope_filter,
                budget=ProofBudget(
                    max_total_requests=6,
                    max_requests_per_endpoint=5,
                    max_cross_object_reads=0,
                    max_privilege_mutations=0,
                    max_creates=0,
                    allow_delete=False,
                    allow_real_user_data_access=False,
                ),
            )
            capability_effect_provenance = ProvenanceSink()
            capability_effect_provenance.record_context(
                target=target_origin,
                proof_mode="bounty_safe_capability_effect",
                policy_digest=capability_effect_policy.digest(),
            )
            capability_effect_executor = make_executor(
                source_persona.persona_id,
                capability_effect_policy,
                capability_effect_provenance,
            )
        if workflow_effect_profile_selected and workflow_effect_config.enabled:
            workflow_request_limit = (
                len(workflow_effect_specification.transport_spec.operation_urls) + 1
            )
            workflow_effect_policy = ExecutionPolicy(
                "bounty_safe",
                scope_filter=scope_filter,
                budget=ProofBudget(
                    max_total_requests=workflow_request_limit,
                    max_requests_per_endpoint=workflow_request_limit,
                    max_cross_object_reads=0,
                    max_privilege_mutations=0,
                    max_creates=0,
                    allow_delete=False,
                    allow_real_user_data_access=False,
                ),
            )
            workflow_effect_provenance = ProvenanceSink()
            workflow_effect_provenance.record_context(
                target=target_origin,
                proof_mode="bounty_safe_workflow_effect",
                policy_digest=workflow_effect_policy.digest(),
            )
            workflow_effect_executor = make_executor(
                source_persona.persona_id,
                workflow_effect_policy,
                workflow_effect_provenance,
            )
        if concurrency_effect_profile_selected and concurrency_effect_config.enabled:
            concurrency_request_limit = (
                2 * len(concurrency_effect_specification.transport_spec.operation_urls) + 1
            )
            concurrency_effect_policy = ExecutionPolicy(
                "bounty_safe",
                scope_filter=scope_filter,
                budget=ProofBudget(
                    max_total_requests=concurrency_request_limit,
                    max_requests_per_endpoint=concurrency_request_limit,
                    max_cross_object_reads=0,
                    max_privilege_mutations=0,
                    max_creates=0,
                    allow_delete=False,
                    allow_real_user_data_access=False,
                ),
            )
            concurrency_effect_provenance = ProvenanceSink()
            concurrency_effect_provenance.record_context(
                target=target_origin,
                proof_mode="bounty_safe_concurrency_effect",
                policy_digest=concurrency_effect_policy.digest(),
            )
            concurrency_effect_executor = make_executor(
                source_persona.persona_id,
                concurrency_effect_policy,
                concurrency_effect_provenance,
            )
        boundary_policy = ExecutionPolicy(
            "bounty_safe",
            scope_filter=scope_filter,
            budget=ProofBudget(
                max_total_requests=7,
                max_requests_per_endpoint=5,
                max_cross_object_reads=1,
                max_privilege_mutations=0,
                max_creates=2,
                allow_delete=False,
                allow_real_user_data_access=False,
            ),
            ownership_registry=OwnershipRegistry(),
        )
        boundary_provenance = ProvenanceSink()
        boundary_provenance.record_context(
            target=target_origin,
            proof_mode="bounty_safe",
            policy_digest=boundary_policy.digest(),
        )
        boundary_executors = {
            source_persona.persona_id: make_executor(
                source_persona.persona_id,
                boundary_policy,
                boundary_provenance,
            ),
            peer_persona.persona_id: make_executor(
                peer_persona.persona_id,
                boundary_policy,
                boundary_provenance,
            ),
        }
        if not exclusive_profile_selected:
            graph_bound_policy = ExecutionPolicy(
                "bounty_safe",
                scope_filter=scope_filter,
                budget=ProofBudget(
                    max_total_requests=96,
                    max_requests_per_endpoint=24,
                    max_cross_object_reads=0,
                    max_privilege_mutations=0,
                    max_creates=3,
                    allow_delete=False,
                    allow_real_user_data_access=False,
                ),
                ownership_registry=OwnershipRegistry(),
            )
            graph_bound_provenance = ProvenanceSink()
            graph_bound_provenance.record_context(
                target=target_origin,
                proof_mode="bounty_safe_graph_bound_prerequisite",
                policy_digest=graph_bound_policy.digest(),
            )
            graph_bound_prerequisite_executor = make_executor(
                source_persona.persona_id,
                graph_bound_policy,
                graph_bound_provenance,
            )
        if role_profile_selected:
            role_policy = ExecutionPolicy(
                "bounty_safe",
                scope_filter=scope_filter,
                budget=ProofBudget(
                    max_total_requests=8,
                    max_requests_per_endpoint=8,
                    max_cross_object_reads=0,
                    max_privilege_mutations=2,
                    max_creates=0,
                    allow_delete=False,
                    allow_real_user_data_access=False,
                ),
                ownership_registry=OwnershipRegistry(),
            )
            role_provenance = ProvenanceSink()
            role_provenance.record_context(
                target=target_origin,
                proof_mode="bounty_safe_role_monotonicity",
                policy_digest=role_policy.digest(),
            )
            role_monotonicity_executor = make_native_role_session_executor(
                scope_filter=scope_filter,
                policy=role_policy,
                provenance=role_provenance,
            )
        controlled_executor = ControlledAuthorizationExecutor(
            target_origin=target_origin,
            authorization=envelope,
            source_persona=source_persona,
            peer_persona=peer_persona,
            executors=executors,
        )
        try:
            controlled_executor.validate_preflight()
        except ControlledExecutionDenied as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

        if (
            proof_experiment_admission_config.enabled
            and generalized_authorization_execution_config.enabled
        ):
            generalized_policy = ExecutionPolicy(
                "bounty_safe",
                scope_filter=scope_filter,
                budget=ProofBudget(
                    max_total_requests=4,
                    max_requests_per_endpoint=4,
                    max_cross_object_reads=1,
                    max_privilege_mutations=0,
                    max_creates=0,
                    allow_delete=False,
                    allow_real_user_data_access=False,
                ),
                ownership_registry=OwnershipRegistry(),
            )
            generalized_provenance = ProvenanceSink()
            generalized_provenance.record_context(
                target=target_origin,
                proof_mode="bounty_safe_generalized_authorization",
                policy_digest=generalized_policy.digest(),
            )
            generalized_executors = {
                source_persona.persona_id: make_executor(
                    source_persona.persona_id,
                    generalized_policy,
                    generalized_provenance,
                ),
                peer_persona.persona_id: make_executor(
                    peer_persona.persona_id,
                    generalized_policy,
                    generalized_provenance,
                ),
            }
            generalized_authorization_executor = (
                ControlledAuthorizationExecutor(
                    target_origin=target_origin,
                    authorization=envelope,
                    source_persona=source_persona,
                    peer_persona=peer_persona,
                    executors=generalized_executors,
                )
            )
            try:
                generalized_authorization_executor.validate_preflight()
            except ControlledExecutionDenied as exc:
                raise HTTPException(status_code=409, detail=str(exc)) from exc

        receipt_store = BehavioralReceiptStore()
        if capability_effect_profile_selected:
            try:
                capability_effect_promotion_service = (
                    CapabilityEffectPromotionService(
                        receipt_store=receipt_store,
                    )
                )
                capability_effect_runtime_classification = (
                    runtime_evidence_classification()
                )
                if capability_effect_policy is None:
                    raise ValueError("capability execution policy is unavailable")
                capability_effect_policy_snapshot = (
                    _capability_execution_policy_snapshot(
                        capability_effect_policy.digest()
                    )
                )
            except (OSError, RuntimeError, TypeError, ValueError) as exc:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "capability evidence persistence unavailable; "
                        "execution refused"
                    ),
                ) from exc
        if workflow_effect_profile_selected:
            try:
                workflow_effect_promotion_service = WorkflowEffectPromotionService(
                    receipt_store=receipt_store,
                )
                workflow_effect_runtime_classification = (
                    workflow_runtime_evidence_classification()
                )
                workflow_effect_producer_identity = (
                    workflow_effect_producer_build_identity()
                )
            except (OSError, RuntimeError, TypeError, ValueError) as exc:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "workflow evidence persistence unavailable; execution refused"
                    ),
                ) from exc
        try:
            receipt_fingerprint = request_fingerprint({
                "schema_version": 2,
                "execution_profile": {
                    "primary": resolver_config.enabled,
                    "interaction_acquisition": (
                        interaction_acquisition_config.enabled
                    ),
                    "interaction_render": interaction_render_config.enabled,
                    "interaction_second_transition": (
                        interaction_second_config.enabled
                    ),
                    "interaction_adaptive": (
                        interaction_adaptive_config.enabled
                    ),
                    "fresh_owned_boundary": fresh_boundary_config.enabled,
                    "fresh_omission_confirmation": (
                        omission_confirmation_config.enabled
                    ),
                    "bounded_continuation": continuation_config.enabled,
                    "proof_experiment_admission": (
                        proof_experiment_admission_config.enabled
                    ),
                    "generalized_authorization_execution": (
                        generalized_authorization_execution_config.enabled
                    ),
                    "graph_bound_execution_claim": (
                        graph_bound_claim_gate_enabled
                    ),
                    "graph_bound_fresh_world_provisioning": (
                        graph_bound_provisioning_gate_enabled
                    ),
                    "graph_bound_prerequisite_execution": (
                        graph_bound_execution_gate_enabled
                    ),
                    "role_monotonicity_one_click": (
                        role_one_click_config.enabled
                    ),
                    "role_monotonicity_execution_claim": (
                        role_claim_config.enabled
                    ),
                    "role_membership_lifecycle": (
                        role_lifecycle_config.enabled
                    ),
                    "role_protected_effect_execution": (
                        role_execution_config.enabled
                    ),
                    "capability_effect_execution": (
                        capability_effect_config.enabled
                    ),
                    "workflow_effect_execution": workflow_effect_config.enabled,
                    "concurrency_effect_execution": concurrency_effect_config.enabled,
                },
                "target_origin": target_origin,
                "envelope_id": req.envelope_id,
                "source_persona_id": source_persona.persona_id,
                "peer_persona_id": peer_persona.persona_id,
                "source_records": source_records,
                "peer_records": peer_records,
                "capture_freshness_ref": (
                    capture_freshness.binding_id
                    if capture_freshness is not None
                    else None
                ),
                "role_specification_id": (
                    role_specification.specification_id
                    if role_specification is not None
                    else None
                ),
                "capability_effect_specification_id": (
                    capability_effect_specification.specification_id
                    if capability_effect_specification is not None
                    else None
                ),
                "workflow_effect_specification_id": (
                    workflow_effect_specification.specification_id
                    if workflow_effect_specification is not None
                    else None
                ),
                "concurrency_effect_specification_id": (
                    concurrency_effect_specification.specification_id
                    if concurrency_effect_specification is not None
                    else None
                ),
                "script_urls": script_urls,
                "interaction_catalog_id": interaction_preview.catalog_id,
            })
        except (TypeError, ValueError) as exc:
            raise HTTPException(
                status_code=400,
                detail="behavioral request cannot be fingerprinted deterministically",
            ) from exc
        try:
            reservation = receipt_store.reserve(
                receipt_fingerprint,
                context=redacted_receipt_context(
                    target_origin=target_origin,
                    envelope_id=req.envelope_id,
                    source_persona_id=source_persona.persona_id,
                    peer_persona_id=peer_persona.persona_id,
                ),
            )
        except (OSError, ReceiptStoreError) as exc:
            raise HTTPException(
                status_code=503,
                detail="behavioral receipt store unavailable; execution refused",
            ) from exc
        receipt_reservation_token = reservation.reservation_token
        if capability_effect_profile_selected:
            try:
                if (
                    capability_effect_specification is None
                    or capability_effect_promotion_service is None
                    or capability_effect_policy_snapshot is None
                ):
                    raise ValueError("capability evidence admission is unavailable")
                envelope_id, envelope_ref = authorization_envelope_binding(
                    envelope,
                    target_origin=target_origin,
                )
                intake_id = req._capability_intake_id or stable_hash(
                    "capability_effect_intake",
                    {"source_fingerprint": receipt_fingerprint},
                )
                capability_effect_admission = (
                    capability_effect_promotion_service.reserve_execution(
                        intake_id=intake_id,
                        target_origin=target_origin,
                        authorization_envelope_id=envelope_id,
                        authorization_envelope_ref=envelope_ref,
                        persona_id=source_persona.persona_id,
                        persona_source_ref=stable_identity_source_ref(
                            "persona_vault",
                            {
                                "persona_id": source_persona.persona_id,
                                "created_at": source_persona.created_at,
                            },
                        ),
                        specification=capability_effect_specification.to_dict(),
                        execution_policy=capability_effect_policy_snapshot,
                        requested_session_id=req._assessment_session_id,
                        source_fingerprint=receipt_fingerprint,
                    )
                )
            except (OSError, RuntimeError, TypeError, ValueError) as exc:
                abort_reserved_root_receipt("capability_evidence_admission_failed")
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "capability evidence admission unavailable; "
                        "execution refused"
                    ),
                ) from exc
        if not reservation.created:
            if reservation.receipt.state == COMPLETED and reservation.receipt.outcome:
                cached = dict(reservation.receipt.outcome)
                cached["status"] = "already_executed"
                cached["receipt"] = {
                    "receipt_id": reservation.receipt.receipt_id,
                    "state": reservation.receipt.state,
                    "reused": True,
                }
                if (
                    capability_effect_profile_selected
                    and capability_effect_promotion_service is not None
                ):
                    cached["capability_effect_promotion"] = (
                        capability_effect_promotion_service.status(
                            reservation.receipt.receipt_id
                        ).to_dict()
                    )
                if (
                    workflow_effect_profile_selected
                    and workflow_effect_promotion_service is not None
                ):
                    if "workflow_effect_evidence" not in cached:
                        if req._assessment_session_id is not None:
                            raise HTTPException(
                                status_code=409,
                                detail="workflow_effect_session_unbound",
                            )
                    else:
                        try:
                            evidence = WorkflowEffectEvidence.from_mapping(
                                cached["workflow_effect_evidence"]
                            )
                            if (
                                req._assessment_session_id is not None
                                and evidence.assessment_session_id
                                != req._assessment_session_id
                            ):
                                raise HTTPException(
                                    status_code=409,
                                    detail="workflow_effect_assessment_session_mismatch",
                                )
                            status = workflow_effect_promotion_service.status(
                                evidence.source_receipt_id
                            )
                            if (
                                status.source_receipt_id
                                != evidence.source_receipt_id
                                or status.assessment_session_id
                                != evidence.assessment_session_id
                                or status.evidence_classification
                                in {"invalid", "unavailable", "legacy_unavailable"}
                            ):
                                raise ValueError("workflow source receipt is invalid")
                        except HTTPException:
                            raise
                        except (OSError, RuntimeError, TypeError, ValueError) as exc:
                            raise HTTPException(
                                status_code=503,
                                detail="workflow evidence unavailable; retry refused",
                            ) from exc
                        cached["assessment_session_id"] = status.assessment_session_id
                        cached["workflow_effect_promotion"] = status.to_dict()
                return cached
            if (
                reservation.receipt.state == ABORTED
                and reservation.receipt.terminal_evidence is not None
            ):
                raise HTTPException(
                    status_code=409,
                    detail=redacted_behavioral_execution_denial_response(
                        reservation.receipt,
                        reused=True,
                    ),
                )
            raise HTTPException(
                status_code=409,
                detail=(
                    "identical behavioral execution is already reserved or terminal "
                    f"(receipt={reservation.receipt.receipt_id}, "
                    f"state={reservation.receipt.state})"
                ),
            )
        if receipt_reservation_token is None:
            raise HTTPException(
                status_code=503,
                detail="behavioral receipt reservation token unavailable; execution refused",
            )
        source_executor = executors[source_persona.persona_id]
        for script_url in (
            () if exclusive_profile_selected else script_urls
        ):
            asset_resolution["attempted"] += 1
            try:
                status, body = await source_executor.send(
                    "GET",
                    script_url,
                    None,
                    hint=SAFE_READ,
                    actor=source_persona.persona_id,
                    target_owner=source_persona.persona_id,
                    target_is_researcher_owned=True,
                    proof_goal="resolve_persisted_graphql_operation",
                    _max_response_chars=catalog.limits.max_artifact_bytes,
                )
            except asyncio.CancelledError:
                abort_reserved_root_receipt("behavioral_execution_cancelled")
                raise
            except Exception:
                asset_resolution["failed"] += 1
                continue
            if 200 <= int(status) < 300 and isinstance(body, str):
                asset_resolution["fetched"] += 1
                asset_resolution["documents_added"] += catalog.ingest_artifact(
                    script_url, body
                )
                try:
                    shadow_artifacts.append(ClientArtifact(script_url, body))
                except ValueError:
                    asset_resolution["shadow_artifacts_rejected"] = (
                        asset_resolution.get("shadow_artifacts_rejected", 0) + 1
                    )
                    logger.warning(
                        "fetched client artifact was rejected by shadow contract"
                    )
            else:
                asset_resolution["failed"] += 1

    source_resolution = catalog.resolve_records(source_records)
    peer_resolution = catalog.resolve_records(peer_records)
    source_records = list(source_resolution.records)
    peer_records = list(peer_resolution.records)

    if (
        config.enabled
        and executors is not None
        and not capability_effect_profile_selected
        and not workflow_effect_profile_selected
        and not concurrency_effect_profile_selected
    ):
        preliminary_plan = scheduler.plan(
            source_records,
            peer_records,
            source_persona=source_persona,
            peer_persona=peer_persona,
        )
        if preliminary_plan.selected is None:
            try:
                explorer = BehavioralReadExplorer(
                    target_origin=target_origin,
                    source_persona_id=source_persona.persona_id,
                    peer_persona_id=peer_persona.persona_id,
                    executors=executors,
                )
                exploration_result = await explorer.explore(
                    source_records,
                    peer_records,
                    stop_when=lambda current_source, current_peer: (
                        scheduler.plan(
                            current_source,
                            current_peer,
                            source_persona=source_persona,
                            peer_persona=peer_persona,
                        ).selected
                        is not None
                    ),
                )
            except asyncio.CancelledError:
                abort_reserved_root_receipt("behavioral_execution_cancelled")
                raise
            except Exception as exc:
                logger.exception("behavioral read exploration failed")
                if (
                    receipt_store is not None
                    and receipt_fingerprint is not None
                    and receipt_reservation_token is not None
                ):
                    try:
                        receipt_store.abort(
                            receipt_fingerprint,
                            reservation_token=receipt_reservation_token,
                            reason="read_exploration_error",
                        )
                    except (OSError, ReceiptStoreError):
                        logger.exception("failed to terminate exploration receipt")
                raise HTTPException(
                    status_code=500,
                    detail="behavioral read exploration failed",
                ) from exc
            else:
                source_records = list(exploration_result.source_records)
                peer_records = list(exploration_result.peer_records)
                read_exploration = {
                    "status": "completed",
                    **exploration_result.diagnostics,
                }
                source_resolution = catalog.resolve_records(source_records)
                peer_resolution = catalog.resolve_records(peer_records)
                source_records = list(source_resolution.records)
                peer_records = list(peer_resolution.records)
        else:
            read_exploration["status"] = "not_needed"

    # Build the full evidence frontier before the optional active run. This
    # compiler-only executor has no target transport, and factory admissions
    # remain default-off even when a proof-carrying experiment is prepared.
    async def _shadow_transport_forbidden(*_args, **_kwargs):
        raise RuntimeError("behavioral shadow transport is unavailable")

    shadow_policy = ExecutionPolicy(
        "bounty_safe",
        scope_filter=scope_filter,
        budget=ProofBudget(
            max_total_requests=7,
            max_requests_per_endpoint=(
                6 if interaction_adaptive_config.enabled else 5
            ),
            max_cross_object_reads=(
                3 if interaction_adaptive_config.enabled else 1
            ),
            max_privilege_mutations=0,
            max_creates=2,
            allow_delete=False,
            allow_real_user_data_access=False,
        ),
        ownership_registry=OwnershipRegistry(),
    )
    shadow_provenance = ProvenanceSink()
    shadow_provenance.record_context(
        target=target_origin,
        proof_mode="bounty_safe_shadow",
        policy_digest=shadow_policy.digest(),
    )
    shadow_executor = PolicyExecutor(
        _shadow_transport_forbidden,
        shadow_policy,
        provenance=shadow_provenance,
    )
    shadow_orchestrator = BehavioralShadowOrchestrator()
    shadow_context = OwnedExperimentShadowContext(
        authorization=envelope,
        actor_persona_id=source_persona.persona_id,
        executor=shadow_executor,
        peer_persona_id=peer_persona.persona_id,
        prerequisite_executor=graph_bound_prerequisite_executor,
        role_world_ids=(
            (
                source_persona.persona_id,
                peer_persona.persona_id,
            )
            if role_specification is not None
            else ()
        ),
    )
    shadow_run = None
    graph_prior_shadow_run = None
    adaptive_result = None
    adaptive_origin_shadow = None
    try:
        if capture_freshness is not None:
            graph_prior_shadow_run = shadow_orchestrator.run(
                prior_source_records or (),
                target_origin=target_origin,
                world_id=source_persona.persona_id,
                peer_records=prior_peer_records or (),
                peer_world_id=peer_persona.persona_id,
                artifacts=(),
                controls=(),
                peer_controls=(),
                interaction_page_url=None,
                experiment_context=shadow_context,
            )
        shadow_run = shadow_orchestrator.run(
            source_records,
            target_origin=target_origin,
            world_id=source_persona.persona_id,
            peer_records=peer_records,
            peer_world_id=peer_persona.persona_id,
            artifacts=tuple(shadow_artifacts),
            controls=source_controls,
            peer_controls=peer_controls,
            interaction_page_url=req.interaction_page_url,
            experiment_context=shadow_context,
        )
        shadow_response = shadow_run.to_dict()
    except Exception as exc:
        if capture_freshness is not None and graph_prior_shadow_run is None:
            abort_reserved_root_receipt(
                "graph_bound_prior_capture_analysis_failed"
            )
            raise HTTPException(
                status_code=409,
                detail="graph-bound prior capture cannot be reconstructed",
            ) from exc
        logger.exception("behavioral shadow orchestration failed")
        shadow_response = {
            "schema_version": 1,
            "mode": "behavioral_closed_loop_shadow_v1",
            "executable": False,
            "status": "error",
            "error_code": "shadow_orchestration_failed",
        }

    if (
        capture_freshness is not None
        and graph_prior_shadow_run is not None
        and shadow_run is not None
    ):
        try:
            capture_freshness = capture_freshness.bind_selection(
                prior_selection=(
                    _graph_bound_capture_selection_descriptor(
                        graph_prior_shadow_run
                    )
                ),
                current_selection=(
                    _graph_bound_capture_selection_descriptor(shadow_run)
                ),
            )
        except GraphBoundCaptureFreshnessDenied as exc:
            abort_reserved_root_receipt(
                "graph_bound_capture_selection_changed"
            )
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    if shadow_run is None and resolver_config.enabled:
        if (
            receipt_store is not None
            and receipt_fingerprint is not None
            and receipt_reservation_token is not None
        ):
            try:
                receipt_store.abort(
                    receipt_fingerprint,
                    reservation_token=receipt_reservation_token,
                    reason="obligation_frontier_error",
                )
            except (OSError, ReceiptStoreError):
                logger.exception("failed to terminate frontier-error receipt")
        raise HTTPException(
            status_code=500,
            detail="behavioral obligation frontier failed; execution refused",
        )

    if (
        shadow_run is not None
        and interaction_acquisition_config.enabled
        and receipt_store is not None
        and shadow_run.interaction_admission.admission is not None
        and not any(item.actionable for item in shadow_run.ranked_frontier)
    ):
        initial_shadow = shadow_run
        admitted_interaction = shadow_run.interaction_admission.admission
        assert admitted_interaction is not None
        admitted_obligation = next(
            item
            for item in shadow_run.ranked_frontier
            if item.obligation_id == admitted_interaction.obligation_id
        )
        cross_persona_probe = (
            admitted_obligation.kind == "interaction_navigation_asymmetry"
        )
        request_persona_id = (
            peer_persona.persona_id
            if cross_persona_probe
            else source_persona.persona_id
        )
        acquisition_executor = make_executor(
            request_persona_id,
            shadow_policy,
            shadow_provenance,
        )
        try:
            acquisition_boundary = InteractionReadAcquisitionBoundary(
                admission=admitted_interaction,
                target_origin=target_origin,
                authorization=envelope,
                actor_persona_id=source_persona.persona_id,
                peer_persona_id=peer_persona.persona_id,
                request_persona_id=request_persona_id,
                executor=acquisition_executor,
                resolver=resolve_interaction_navigation,
                config=interaction_acquisition_config,
            )
            acquisition_admission = InteractionReadAcquisitionAdmission(
                acquisition_boundary,
                receipt_store=receipt_store,
            )
            acquisition_result = await acquisition_admission.execute()
            interaction_acquisition = acquisition_result.to_dict()
            interaction_acquisition["schema_version"] = 1
            interaction_acquisition["mode"] = INTERACTION_ACQUISITION_MODE
            interaction_acquisition["target_requests_sent"] = (
                0 if acquisition_result.reused else 1
            )
            if interaction_second_config.enabled:
                interaction_acquisition["second_transition"] = {
                    "schema_version": 1,
                    "mode": INTERACTION_SECOND_TRANSITION_MODE,
                    "status": "not_needed",
                    "target_requests_sent": 0,
                    "executable": False,
                }
            if interaction_adaptive_config.enabled:
                interaction_acquisition["adaptive_chain"] = {
                    "schema_version": 1,
                    "mode": INTERACTION_ADAPTIVE_MODE,
                    "status": "not_needed",
                    "target_requests_sent": 0,
                    "executable": False,
                }
            render_observation = None
            render_boundary = None
            if acquisition_result.record is not None:
                if cross_persona_probe:
                    peer_records.append(acquisition_result.record)
                else:
                    source_records.append(acquisition_result.record)
                if (
                    cross_persona_probe
                    and interaction_adaptive_config.enabled
                    and acquisition_result.execution.get("response_status")
                    in range(200, 300)
                ):
                    try:
                        peer_navigation_resolution = (
                            await resolve_interaction_navigation(
                            peer_persona.persona_id,
                            tuple(
                                segment.to_dict()
                                for segment in admitted_interaction.locator
                            ),
                        )
                        )
                        peer_destination = peer_navigation_resolution.get(
                            "destination_url"
                        )
                        ownership_proof_ref = (
                            acquisition_result.execution.get(
                                "ownership_proof_ref"
                            )
                        )
                        if (
                            not isinstance(peer_destination, str)
                            or not isinstance(ownership_proof_ref, str)
                        ):
                            raise InteractionCrossPersonaProofDenied(
                                "interaction_cross_persona_proof_resolution_is_incomplete"
                            )
                        proof_executors = {
                            source_persona.persona_id: make_executor(
                                source_persona.persona_id,
                                shadow_policy,
                                shadow_provenance,
                            ),
                            peer_persona.persona_id: acquisition_executor,
                        }
                        proof_boundary = (
                            InteractionCrossPersonaProofBoundary(
                                target_origin=target_origin,
                                authorization=envelope,
                                owner_persona=source_persona,
                                reader_persona=peer_persona,
                                executors=proof_executors,
                                owner_url=acquisition_result.record["url"],
                                reader_url=peer_destination,
                                ownership_proof_ref=ownership_proof_ref,
                            )
                        )
                        baselines = await proof_boundary.acquire_baselines()
                        reader_records = [dict(baselines.reader_record)]
                        owner_records = [dict(baselines.owner_record)]
                        proof_shadow_context = OwnedExperimentShadowContext(
                            authorization=envelope,
                            actor_persona_id=peer_persona.persona_id,
                            executor=proof_executors[
                                peer_persona.persona_id
                            ],
                            peer_persona_id=source_persona.persona_id,
                        )
                        proof_shadow = shadow_orchestrator.run(
                            reader_records,
                            target_origin=target_origin,
                            world_id=peer_persona.persona_id,
                            peer_records=owner_records,
                            peer_world_id=source_persona.persona_id,
                            experiment_context=proof_shadow_context,
                        )
                        proof_plan = obligation_resolver.plan(proof_shadow)
                        selected_proof = proof_plan.selected
                        if (
                            selected_proof is None
                            or selected_proof.resolution_kind
                            != "authorization_proposal"
                            or selected_proof.proposal is None
                        ):
                            raise InteractionCrossPersonaProofDenied(
                                "interaction_cross_persona_proof_has_no_authorization_proposal"
                            )
                        reverse_executor = ControlledAuthorizationExecutor(
                            target_origin=target_origin,
                            authorization=envelope,
                            source_persona=peer_persona,
                            peer_persona=source_persona,
                            executors=proof_executors,
                        )
                        proof_execution = await reverse_executor.execute(
                            selected_proof.proposal,
                            reader_records,
                            owner_records,
                        )
                        if proof_execution.finding is None:
                            raise InteractionCrossPersonaProofDenied(
                                "interaction_cross_persona_html_proof_was_not_confirmed"
                            )
                        independent_proof = (
                            await proof_boundary.confirm_independent_api(
                                proof_execution.finding.leaked
                            )
                        )
                        cross_persona_proof_run = ClosedLoopResolverRun(
                            status=proof_execution.status,
                            plan=proof_plan,
                            execution=proof_execution,
                        )
                        cross_persona_proof_shadow = proof_shadow
                        cross_persona_proof_records = (
                            reader_records,
                            owner_records,
                        )
                        cross_persona_independent_proof = (
                            independent_proof.to_dict()
                        )
                        proof_requests = (
                            baselines.requests_sent
                            + proof_execution.requests_sent
                            + independent_proof.requests_sent
                        )
                        interaction_acquisition[
                            "cross_persona_proof"
                        ] = {
                            "schema_version": 1,
                            "mode": CROSS_PERSONA_PROOF_MODE,
                            "status": "completed",
                            "executable": True,
                            "finding_authority": True,
                            "target_requests_sent": proof_requests,
                            "proof_id": independent_proof.proof_id,
                            "plan_id": proof_plan.plan_id,
                        }
                    except (
                        InteractionCrossPersonaProofDenied,
                        ControlledExecutionDenied,
                        ClosedLoopResolverDenied,
                    ) as exc:
                        interaction_acquisition[
                            "cross_persona_proof"
                        ] = {
                            "schema_version": 1,
                            "mode": CROSS_PERSONA_PROOF_MODE,
                            "status": "denied",
                            "executable": False,
                            "finding_authority": False,
                            "target_requests_sent": 0,
                            "error_code": str(exc).split(":", 1)[0],
                        }
                    except Exception:
                        logger.exception(
                            "cross-persona interaction proof failed"
                        )
                        interaction_acquisition[
                            "cross_persona_proof"
                        ] = {
                            "schema_version": 1,
                            "mode": CROSS_PERSONA_PROOF_MODE,
                            "status": "error",
                            "executable": False,
                            "finding_authority": False,
                            "target_requests_sent": 0,
                            "error_code": (
                                "interaction_cross_persona_proof_internal_error"
                            ),
                        }
                if interaction_render_config.enabled and not cross_persona_probe:
                    try:
                        render_boundary = InteractionRenderObservationBoundary(
                            admission=admitted_interaction,
                            acquisition=acquisition_result.execution,
                            acquisition_receipt_id=acquisition_result.receipt_id,
                            record=acquisition_result.record,
                            target_origin=target_origin,
                            authorization=envelope,
                            actor_persona_id=source_persona.persona_id,
                            peer_persona_id=peer_persona.persona_id,
                            observer=inspect_interaction_response,
                            config=interaction_render_config,
                        )
                        render_observation = await render_boundary.execute()
                        interaction_acquisition["render_observation"] = (
                            render_observation.to_dict()
                        )
                    except InteractionRenderDenied as exc:
                        interaction_acquisition["render_observation"] = {
                            "schema_version": 1,
                            "mode": INTERACTION_RENDER_MODE,
                            "status": "denied",
                            "error_code": str(exc).split(":", 1)[0],
                            "target_requests_sent": 0,
                            "executable": False,
                        }
                    except Exception:
                        logger.exception(
                            "interaction response observation failed"
                        )
                        interaction_acquisition["render_observation"] = {
                            "schema_version": 1,
                            "mode": INTERACTION_RENDER_MODE,
                            "status": "error",
                            "error_code": (
                                "interaction_render_internal_error"
                            ),
                            "target_requests_sent": 0,
                            "executable": False,
                        }
                use_observed_destination = (
                    render_observation is not None
                    and render_observation.complete
                )
                shadow_run = shadow_orchestrator.run(
                    source_records,
                    target_origin=target_origin,
                    world_id=source_persona.persona_id,
                    peer_records=peer_records,
                    peer_world_id=peer_persona.persona_id,
                    artifacts=tuple(shadow_artifacts),
                    controls=(
                        render_observation.controls
                        if use_observed_destination
                        else source_controls
                    ),
                    peer_controls=(
                        () if use_observed_destination else peer_controls
                    ),
                    interaction_page_url=(
                        acquisition_result.record["url"]
                        if use_observed_destination
                        else req.interaction_page_url
                    ),
                    experiment_context=shadow_context,
                    previous_graph=initial_shadow.graph,
                    derivation_round=2,
                )
                if (
                    use_observed_destination
                    and shadow_run.interactions.catalog_id
                    != render_observation.catalog_id
                ):
                    raise ValueError(
                        "observed interaction catalog changed during planning"
                    )
                shadow_response = shadow_run.to_dict()
                shadow_response["interaction_acquisition_ref"] = (
                    acquisition_result.execution.get("acquisition_id")
                )
            elif interaction_render_config.enabled:
                interaction_acquisition["render_observation"] = {
                    "schema_version": 1,
                    "mode": INTERACTION_RENDER_MODE,
                    "status": "unavailable",
                    "reason_code": (
                        "acquisition_response_not_available_for_observation"
                    ),
                    "target_requests_sent": 0,
                    "executable": False,
                }
            state_refs = {
                "destination_page_ref",
                "operation_ref",
            }
            if cross_persona_probe:
                interaction_acquisition["state_transition"] = {
                    "schema_version": 1,
                    "mode": BROWSER_STATE_EXPLORER_MODE,
                    "status": "unavailable",
                    "reason_code": (
                        "cross_persona_probe_has_no_browser_transition"
                    ),
                    "executable": False,
                }
            elif not state_refs.issubset(acquisition_result.execution):
                interaction_acquisition["state_transition"] = {
                    "schema_version": 1,
                    "mode": BROWSER_STATE_EXPLORER_MODE,
                    "status": "unavailable",
                    "reason_code": (
                        "legacy_acquisition_receipt_missing_state_refs"
                    ),
                    "executable": False,
                }
            else:
                try:
                    transition_result = build_acquisition_transition(
                        target_origin=target_origin,
                        world_id=source_persona.persona_id,
                        before_records=(
                            source_records[:-1]
                            if acquisition_result.record is not None
                            else source_records
                        ),
                        admission=admitted_interaction,
                        acquisition=acquisition_result.execution,
                        receipt_id=acquisition_result.receipt_id,
                        policy_digest=shadow_policy.digest(),
                        max_total_requests=(
                            shadow_policy.budget.max_total_requests
                        ),
                        before_frontier=tuple(
                            item.to_dict()
                            for item in initial_shadow.ranked_frontier
                        ),
                        after_frontier=tuple(
                            item.to_dict()
                            for item in shadow_run.ranked_frontier
                        ),
                        next_admission=(
                            shadow_run.interaction_admission.admission
                            if render_observation is not None
                            and render_observation.complete
                            else None
                        ),
                        after_control_surface=(
                            "observed"
                            if render_observation is not None
                            and render_observation.complete
                            else "unobserved"
                        ),
                        after_catalog_id=(
                            render_observation.catalog_id
                            if render_observation is not None
                            and render_observation.complete
                            else None
                        ),
                    )
                    interaction_acquisition["state_transition"] = {
                        "status": "completed",
                        "result": transition_result.to_dict(),
                    }
                    next_interaction = (
                        shadow_run.interaction_admission.admission
                    )
                    if (
                        interaction_adaptive_config.enabled
                        and render_boundary is not None
                        and render_observation is not None
                        and render_observation.complete
                        and transition_result.transition.decision
                        == "eligible_for_next_transition"
                        and next_interaction is not None
                    ):
                        adaptive_parent_shadow = shadow_run

                        async def derive_adaptive_step(
                            record,
                            observation,
                            previous_state,
                            depth,
                        ):
                            derived_shadow = shadow_orchestrator.run(
                                source_records,
                                target_origin=target_origin,
                                world_id=source_persona.persona_id,
                                peer_records=peer_records,
                                peer_world_id=peer_persona.persona_id,
                                artifacts=tuple(shadow_artifacts),
                                controls=observation.controls,
                                peer_controls=(),
                                interaction_page_url=record["url"],
                                experiment_context=shadow_context,
                                previous_graph=previous_state.graph,
                                derivation_round=depth + 1,
                            )
                            if (
                                derived_shadow.interactions.catalog_id
                                != observation.catalog_id
                            ):
                                raise ValueError(
                                    "adaptive observed interaction catalog "
                                    "changed during planning"
                                )
                            return InteractionAdaptiveDerivation(
                                after_frontier=tuple(
                                    item.to_dict()
                                    for item in derived_shadow.ranked_frontier
                                ),
                                next_admission=(
                                    derived_shadow.interaction_admission.admission
                                ),
                                state=derived_shadow,
                            )

                        try:
                            adaptive_result = await (
                                InteractionAdaptiveController(
                                    target_origin=target_origin,
                                    authorization=envelope,
                                    actor_persona_id=(
                                        source_persona.persona_id
                                    ),
                                    peer_persona_id=(
                                        peer_persona.persona_id
                                    ),
                                    executor=acquisition_executor,
                                    resolver=(
                                        resolve_interaction_response_navigation
                                    ),
                                    observer=inspect_interaction_response,
                                    render_config=interaction_render_config,
                                    receipt_store=receipt_store,
                                    config=interaction_adaptive_config,
                                ).run(
                                    initial_parent=transition_result,
                                    initial_source_boundary=render_boundary,
                                    initial_observation=render_observation,
                                    initial_admission=next_interaction,
                                    initial_frontier=tuple(
                                        item.to_dict()
                                        for item in adaptive_parent_shadow.ranked_frontier
                                    ),
                                    initial_state=adaptive_parent_shadow,
                                    derive=derive_adaptive_step,
                                    record_sink=lambda record: (
                                        source_records.append(dict(record))
                                    ),
                                )
                            )
                            interaction_acquisition[
                                "adaptive_chain"
                            ] = adaptive_result.to_dict()
                            adaptive_origin_shadow = initial_shadow
                            shadow_run = adaptive_result.final_state
                            shadow_response = shadow_run.to_dict()
                            shadow_response[
                                "interaction_acquisition_ref"
                            ] = adaptive_result.steps[
                                -1
                            ].acquisition.execution.get("acquisition_id")
                        except InteractionAdaptiveDenied as exc:
                            interaction_acquisition["adaptive_chain"] = {
                                "schema_version": 1,
                                "mode": INTERACTION_ADAPTIVE_MODE,
                                "status": (
                                    "failed"
                                    if (
                                        exc.target_request_possible
                                        or exc.target_requests_sent
                                    )
                                    else "denied"
                                ),
                                "error_code": str(exc).split(":", 1)[0],
                                "target_requests_sent": (
                                    exc.target_requests_sent
                                ),
                                "target_request_may_have_been_sent": (
                                    exc.target_request_possible
                                ),
                                "executable": False,
                            }
                        except Exception:
                            logger.exception(
                                "adaptive interaction controller failed"
                            )
                            interaction_acquisition["adaptive_chain"] = {
                                "schema_version": 1,
                                "mode": INTERACTION_ADAPTIVE_MODE,
                                "status": "failed",
                                "error_code": (
                                    "interaction_adaptive_internal_error"
                                ),
                                "target_requests_sent": 0,
                                "target_request_may_have_been_sent": True,
                                "executable": False,
                            }
                    elif (
                        interaction_second_config.enabled
                        and render_boundary is not None
                        and render_observation is not None
                        and render_observation.complete
                        and transition_result.transition.decision
                        == "eligible_for_next_transition"
                        and next_interaction is not None
                    ):
                        second_parent_shadow = shadow_run
                        try:
                            second_boundary = InteractionSecondReadBoundary(
                                admission=next_interaction,
                                parent_transition=transition_result,
                                source_boundary=render_boundary,
                                observation=render_observation,
                                target_origin=target_origin,
                                authorization=envelope,
                                actor_persona_id=(
                                    source_persona.persona_id
                                ),
                                peer_persona_id=peer_persona.persona_id,
                                executor=acquisition_executor,
                                resolver=(
                                    resolve_interaction_response_navigation
                                ),
                                config=interaction_second_config,
                            )
                            second_result = await (
                                InteractionSecondReadAdmission(
                                    second_boundary,
                                    receipt_store=receipt_store,
                                ).execute()
                            )
                            second_summary = second_result.to_dict()
                            second_summary.update(
                                {
                                    "schema_version": 1,
                                    "mode": (
                                        INTERACTION_SECOND_TRANSITION_MODE
                                    ),
                                    "parent_receipt_id": (
                                        transition_result.transition.receipt_id
                                    ),
                                    "parent_transition_id": (
                                        transition_result.transition.transition_id
                                    ),
                                    "parent_after_state_id": (
                                        transition_result.after_state.state_id
                                    ),
                                    "observation_id": (
                                        render_observation.observation_id
                                    ),
                                    "target_requests_sent": (
                                        0 if second_result.reused else 1
                                    ),
                                    "executable": False,
                                }
                            )
                            second_observation = None
                            if second_result.record is not None:
                                source_records.append(second_result.record)
                                try:
                                    second_render_boundary = (
                                        InteractionRenderObservationBoundary(
                                            admission=next_interaction,
                                            acquisition=(
                                                second_result.execution
                                            ),
                                            acquisition_receipt_id=(
                                                second_result.receipt_id
                                            ),
                                            record=second_result.record,
                                            target_origin=target_origin,
                                            authorization=envelope,
                                            actor_persona_id=(
                                                source_persona.persona_id
                                            ),
                                            peer_persona_id=(
                                                peer_persona.persona_id
                                            ),
                                            observer=(
                                                inspect_interaction_response
                                            ),
                                            config=interaction_render_config,
                                        )
                                    )
                                    second_observation = await (
                                        second_render_boundary.execute()
                                    )
                                    second_summary[
                                        "render_observation"
                                    ] = second_observation.to_dict()
                                except InteractionRenderDenied as exc:
                                    second_summary[
                                        "render_observation"
                                    ] = {
                                        "schema_version": 1,
                                        "mode": INTERACTION_RENDER_MODE,
                                        "status": "denied",
                                        "error_code": str(exc).split(
                                            ":",
                                            1,
                                        )[0],
                                        "target_requests_sent": 0,
                                        "executable": False,
                                    }
                                except Exception:
                                    logger.exception(
                                        "second interaction response "
                                        "observation failed"
                                    )
                                    second_summary[
                                        "render_observation"
                                    ] = {
                                        "schema_version": 1,
                                        "mode": INTERACTION_RENDER_MODE,
                                        "status": "error",
                                        "error_code": (
                                            "interaction_render_internal_error"
                                        ),
                                        "target_requests_sent": 0,
                                        "executable": False,
                                    }
                            else:
                                second_summary["render_observation"] = {
                                    "schema_version": 1,
                                    "mode": INTERACTION_RENDER_MODE,
                                    "status": "unavailable",
                                    "reason_code": (
                                        "acquisition_response_not_available_for_observation"
                                    ),
                                    "target_requests_sent": 0,
                                    "executable": False,
                                }
                            second_observed = (
                                second_observation is not None
                                and second_observation.complete
                            )
                            shadow_run = shadow_orchestrator.run(
                                source_records,
                                target_origin=target_origin,
                                world_id=source_persona.persona_id,
                                peer_records=peer_records,
                                peer_world_id=peer_persona.persona_id,
                                artifacts=tuple(shadow_artifacts),
                                controls=(
                                    second_observation.controls
                                    if second_observed
                                    else render_observation.controls
                                ),
                                peer_controls=(),
                                interaction_page_url=(
                                    second_result.record["url"]
                                    if second_observed
                                    and second_result.record is not None
                                    else (
                                        acquisition_result.record["url"]
                                        if acquisition_result.record
                                        is not None
                                        else req.interaction_page_url
                                    )
                                ),
                                experiment_context=shadow_context,
                                previous_graph=second_parent_shadow.graph,
                                derivation_round=3,
                            )
                            if (
                                second_observed
                                and shadow_run.interactions.catalog_id
                                != second_observation.catalog_id
                            ):
                                raise ValueError(
                                    "second observed interaction catalog "
                                    "changed during planning"
                                )
                            shadow_response = shadow_run.to_dict()
                            shadow_response[
                                "interaction_acquisition_ref"
                            ] = second_result.execution.get(
                                "acquisition_id"
                            )
                            try:
                                second_transition = (
                                    build_chained_acquisition_transition(
                                        parent=transition_result,
                                        world_id=(
                                            source_persona.persona_id
                                        ),
                                        admission=next_interaction,
                                        acquisition=(
                                            second_result.execution
                                        ),
                                        receipt_id=(
                                            second_result.receipt_id
                                        ),
                                        policy_digest=(
                                            shadow_policy.digest()
                                        ),
                                        max_total_requests=(
                                            shadow_policy.budget.max_total_requests
                                        ),
                                        before_frontier=tuple(
                                            item.to_dict()
                                            for item in second_parent_shadow.ranked_frontier
                                        ),
                                        after_frontier=tuple(
                                            item.to_dict()
                                            for item in shadow_run.ranked_frontier
                                        ),
                                        after_control_surface=(
                                            "observed"
                                            if second_observed
                                            else "unobserved"
                                        ),
                                        after_catalog_id=(
                                            second_observation.catalog_id
                                            if second_observed
                                            else None
                                        ),
                                        limits=BrowserStateLimits(
                                            max_transitions=2
                                        ),
                                    )
                                )
                                second_summary["state_transition"] = {
                                    "status": "completed",
                                    "result": second_transition.to_dict(),
                                }
                            except (TypeError, ValueError, KeyError):
                                logger.exception(
                                    "second interaction state transition "
                                    "analysis failed"
                                )
                                second_summary["state_transition"] = {
                                    "schema_version": 1,
                                    "mode": BROWSER_STATE_EXPLORER_MODE,
                                    "status": "error",
                                    "error_code": (
                                        "state_transition_analysis_failed"
                                    ),
                                    "executable": False,
                                }
                            interaction_acquisition[
                                "second_transition"
                            ] = second_summary
                        except InteractionSecondTransitionDenied as exc:
                            interaction_acquisition[
                                "second_transition"
                            ] = {
                                "schema_version": 1,
                                "mode": (
                                    INTERACTION_SECOND_TRANSITION_MODE
                                ),
                                "status": (
                                    "failed"
                                    if exc.target_request_possible
                                    else "denied"
                                ),
                                "error_code": str(exc).split(":", 1)[0],
                                "target_requests_sent": 0,
                                "target_request_may_have_been_sent": (
                                    exc.target_request_possible
                                ),
                                "executable": False,
                            }
                        except Exception:
                            logger.exception(
                                "interaction second transition failed"
                            )
                            interaction_acquisition[
                                "second_transition"
                            ] = {
                                "schema_version": 1,
                                "mode": (
                                    INTERACTION_SECOND_TRANSITION_MODE
                                ),
                                "status": "failed",
                                "error_code": (
                                    "interaction_second_transition_internal_error"
                                ),
                                "target_requests_sent": 0,
                                "target_request_may_have_been_sent": True,
                                "executable": False,
                            }
                except (TypeError, ValueError, KeyError):
                    logger.exception(
                        "interaction state transition analysis failed"
                    )
                    interaction_acquisition["state_transition"] = {
                        "schema_version": 1,
                        "mode": BROWSER_STATE_EXPLORER_MODE,
                        "status": "error",
                        "error_code": "state_transition_analysis_failed",
                        "executable": False,
                    }
        except asyncio.CancelledError:
            abort_reserved_root_receipt("behavioral_execution_cancelled")
            raise
        except InteractionAcquisitionDenied as exc:
            interaction_acquisition = {
                "schema_version": 1,
                "mode": INTERACTION_ACQUISITION_MODE,
                "status": (
                    "failed" if exc.target_request_possible else "denied"
                ),
                "error_code": str(exc).split(":", 1)[0],
                "target_requests_sent": 0,
                "target_request_may_have_been_sent": (
                    exc.target_request_possible
                ),
            }
        except Exception:
            logger.exception("interaction read acquisition failed")
            interaction_acquisition = {
                "schema_version": 1,
                "mode": INTERACTION_ACQUISITION_MODE,
                "status": "failed",
                "error_code": "interaction_acquisition_internal_error",
                "target_requests_sent": 0,
                "target_request_may_have_been_sent": True,
            }

    if (
        shadow_run is not None
        and fresh_boundary_config.enabled
        and boundary_executors is not None
        and shadow_run.experiment_stage.inventory is not None
    ):
        try:
            factory = OwnedExperimentFactory()
            source_inventory = factory.build(
                source_records,
                target_origin=target_origin,
                authorization=envelope,
                actor_persona_id=source_persona.persona_id,
                executor=boundary_executors[source_persona.persona_id],
            )
            peer_inventory = factory.build(
                peer_records,
                target_origin=target_origin,
                authorization=envelope,
                actor_persona_id=peer_persona.persona_id,
                executor=boundary_executors[peer_persona.persona_id],
            )
            candidate_boundary = FreshOwnedBoundaryExecutor(
                source_inventory=source_inventory,
                peer_inventory=peer_inventory,
                source_persona=source_persona,
                peer_persona=peer_persona,
                config=fresh_boundary_config,
            )
            if candidate_boundary.supported_experiment_ids():
                fresh_boundary_executor = candidate_boundary
        except (OwnedExperimentFactoryDenied, ControlledSequenceDenied) as exc:
            logger.warning("fresh owned boundary preflight unavailable: %s", exc)
        except Exception as exc:
            if (
                receipt_store is not None
                and receipt_fingerprint is not None
                and receipt_reservation_token is not None
            ):
                try:
                    receipt_store.abort(
                        receipt_fingerprint,
                        reservation_token=receipt_reservation_token,
                        reason="fresh_boundary_preflight_error",
                    )
                except (OSError, ReceiptStoreError):
                    logger.exception(
                        "failed to terminate fresh-boundary preflight receipt"
                    )
            logger.exception("fresh owned boundary preflight failed")
            raise HTTPException(
                status_code=500,
                detail="fresh owned boundary preflight failed; execution refused",
            ) from exc

    if (
        shadow_run is not None
        and omission_confirmation_config.enabled
        and not continuation_config.enabled
        and receipt_store is not None
    ):
        boundary_refs = (
            frozenset(fresh_boundary_executor.supported_experiment_ids())
            if fresh_boundary_executor is not None
            else frozenset()
        )
        selected_omission = None
        omissions_by_id = {
            experiment.experiment_id: experiment
            for experiment in shadow_run.omissions.experiments
        }
        for item in shadow_run.ranked_frontier:
            if not item.actionable:
                continue
            if item.resolution_kind == "owned_experiment":
                if item.resolution_ref in boundary_refs:
                    break
                continue
            if item.resolution_kind == "authorization_proposal":
                break
            if item.resolution_kind == "omission_experiment":
                selected_omission = omissions_by_id.get(
                    str(item.resolution_ref)
                )
                if selected_omission is None:
                    if (
                        receipt_fingerprint is not None
                        and receipt_reservation_token is not None
                    ):
                        try:
                            receipt_store.abort(
                                receipt_fingerprint,
                                reservation_token=receipt_reservation_token,
                                reason="omission_confirmation_binding_error",
                            )
                        except (OSError, ReceiptStoreError):
                            logger.exception(
                                "failed to terminate unbound omission receipt"
                            )
                    raise HTTPException(
                        status_code=500,
                        detail=(
                            "omission confirmation frontier binding is invalid; "
                            "execution refused"
                        ),
                    )
                break

        if selected_omission is not None:
            omission_policy = ExecutionPolicy(
                "bounty_safe",
                scope_filter=scope_filter,
                budget=ProofBudget(
                    max_total_requests=(
                        len(selected_omission.baseline_operation_ids)
                        + 2 * len(selected_omission.omission_operation_ids)
                        + 3
                    ),
                    max_requests_per_endpoint=3,
                    max_cross_object_reads=0,
                    max_privilege_mutations=0,
                    max_creates=3,
                    allow_delete=False,
                    allow_real_user_data_access=False,
                ),
                ownership_registry=OwnershipRegistry(),
            )
            omission_provenance = ProvenanceSink()
            omission_provenance.record_context(
                target=target_origin,
                proof_mode="bounty_safe",
                policy_digest=omission_policy.digest(),
            )
            omission_executor = make_executor(
                source_persona.persona_id,
                omission_policy,
                omission_provenance,
            )
            try:
                candidate_confirmation = FreshOmissionConfirmationExecutor(
                    source_records,
                    world_id=source_persona.persona_id,
                    target_origin=target_origin,
                    authorization=envelope,
                    actor_persona_id=source_persona.persona_id,
                    executor=omission_executor,
                    experiment=selected_omission,
                    config=omission_confirmation_config,
                )
                omission_confirmation_admission = (
                    FreshOmissionConfirmationAdmission(
                        candidate_confirmation,
                        receipt_store=receipt_store,
                    )
                )
                omission_confirmation_admission.validate_preflight()
            except FreshOmissionDenied as exc:
                if (
                    receipt_fingerprint is not None
                    and receipt_reservation_token is not None
                ):
                    try:
                        receipt_store.abort(
                            receipt_fingerprint,
                            reservation_token=receipt_reservation_token,
                            reason="omission_confirmation_preflight_denied",
                        )
                    except (OSError, ReceiptStoreError):
                        logger.exception(
                            "failed to terminate denied omission receipt"
                        )
                raise HTTPException(status_code=409, detail=str(exc)) from exc
            except Exception as exc:
                if (
                    receipt_fingerprint is not None
                    and receipt_reservation_token is not None
                ):
                    try:
                        receipt_store.abort(
                            receipt_fingerprint,
                            reservation_token=receipt_reservation_token,
                            reason="omission_confirmation_preflight_error",
                        )
                    except (OSError, ReceiptStoreError):
                        logger.exception(
                            "failed to terminate errored omission receipt"
                        )
                logger.exception("omission confirmation preflight failed")
                raise HTTPException(
                    status_code=500,
                    detail="omission confirmation preflight failed; execution refused",
                ) from exc

    def adaptive_proof_handoff_for(
        current_shadow,
        plan,
    ):
        if adaptive_result is None:
            return None
        if adaptive_origin_shadow is None:
            raise AdaptiveProofHandoffDenied(
                "adaptive_proof_handoff_origin_shadow_is_missing"
            )
        if plan.selected is None:
            return None
        handoff = AdaptiveProofHandoff.create(
            initial_shadow=adaptive_origin_shadow,
            adaptive=adaptive_result,
            final_shadow=current_shadow,
            plan=plan,
        )
        if not handoff.validates_plan(plan):
            raise AdaptiveProofHandoffDenied(
                "adaptive_proof_handoff_plan_binding_changed"
            )
        return handoff

    def attach_adaptive_proof_handoff(
        response_value,
        handoff,
        *,
        proof_receipt_id=None,
    ):
        if handoff is None:
            return
        response_value["adaptive_proof_handoff"] = handoff.to_dict()
        if response_value.get("finding") is None:
            return
        finding = response_value.get("finding")
        if not isinstance(finding, dict):
            raise AdaptiveProofHandoffDenied(
                "adaptive_proof_handoff_finding_is_invalid"
            )
        metadata = finding.setdefault("metadata", {})
        if not isinstance(metadata, dict):
            raise AdaptiveProofHandoffDenied(
                "adaptive_proof_handoff_finding_metadata_is_invalid"
            )
        metadata["behavioral_adaptive_proof_handoff"] = handoff.to_dict()
        if proof_receipt_id is not None:
            metadata["behavioral_adaptive_proof_receipt"] = {
                "handoff_id": handoff.handoff_id,
                "receipt_id": proof_receipt_id,
            }

    if continuation_config.enabled:
        if (
            shadow_run is None
            or receipt_store is None
            or receipt_fingerprint is None
            or receipt_reservation_token is None
            or executors is None
        ):
            raise HTTPException(
                status_code=500,
                detail="bounded continuation preflight is incomplete; execution refused",
            )

        continuation_controller = BoundedContinuationController(
            continuation_config
        )
        continuation_context = redacted_receipt_context(
            target_origin=target_origin,
            envelope_id=req.envelope_id,
            source_persona_id=source_persona.persona_id,
            peer_persona_id=peer_persona.persona_id,
        )
        graphql_summary = {
            "catalog": catalog.diagnostics(),
            "assets": asset_resolution,
            "source": source_resolution.diagnostics(),
            "peer": peer_resolution.diagnostics(),
        }
        initial_shadow = shadow_run
        current_shadow = shadow_run
        current_boundary = fresh_boundary_executor
        dispositions = []
        continuation_rounds = []
        response = None
        stop_reason = "no_executable_candidate"
        round_fingerprint = None
        round_token = None

        def abort_continuation_receipt(
            fingerprint: str,
            token: str,
            reason: str,
        ) -> None:
            try:
                receipt_store.abort(
                    fingerprint,
                    reservation_token=token,
                    reason=reason,
                )
            except (OSError, ReceiptStoreError):
                logger.exception("failed to terminate bounded continuation receipt")

        try:
            for round_index in range(1, continuation_config.max_rounds + 1):
                round_controlled_executor = ControlledAuthorizationExecutor(
                    target_origin=target_origin,
                    authorization=envelope,
                    source_persona=source_persona,
                    peer_persona=peer_persona,
                    executors=executors,
                )
                round_controlled_executor.validate_preflight()
                plan = obligation_resolver.plan(
                    current_shadow,
                    fresh_boundary_executor=current_boundary,
                )
                round_handoff = (
                    adaptive_proof_handoff_for(current_shadow, plan)
                    if round_index == 1
                    else None
                )
                admission = continuation_controller.admit_plan(
                    continuation_rounds,
                    plan,
                )
                if not admission.continue_execution:
                    stop_reason = admission.reason
                    if response is None:
                        run = await obligation_resolver.run(
                            current_shadow,
                            source_records,
                            peer_records,
                            controlled_executor=round_controlled_executor,
                            fresh_boundary_executor=current_boundary,
                        )
                        response = run.to_dict()
                        response["behavioral_shadow"] = current_shadow.to_dict()
                        response["graphql_resolution"] = graphql_summary
                        response["read_exploration"] = read_exploration
                        response["interaction_acquisition"] = (
                            interaction_acquisition
                        )
                    break

                selected = plan.selected
                assert selected is not None
                round_descriptor = {
                    "schema_version": 1,
                    "mode": "behavioral_continuation_round",
                    "root_fingerprint": receipt_fingerprint,
                    "round_index": round_index,
                    "shadow_run_id": current_shadow.run_id,
                    "plan_id": plan.plan_id,
                    "obligation_id": selected.obligation_id,
                    "resolution_kind": selected.resolution_kind,
                    "resolution_ref": selected.resolution_ref,
                }
                if round_handoff is not None:
                    round_descriptor["adaptive_proof_handoff_id"] = (
                        round_handoff.handoff_id
                    )
                round_fingerprint = request_fingerprint(round_descriptor)
                round_reservation = receipt_store.reserve(
                    round_fingerprint,
                    context=continuation_context,
                )
                if not round_reservation.created:
                    raise BoundedContinuationDenied(
                        "continuation_round_is_already_reserved_or_terminal"
                    )
                round_token = round_reservation.reservation_token
                if round_token is None:
                    raise BoundedContinuationDenied(
                        "continuation_round_reservation_token_is_unavailable"
                    )

                before_shadow = current_shadow
                run = await obligation_resolver.run(
                    before_shadow,
                    source_records,
                    peer_records,
                    controlled_executor=round_controlled_executor,
                    fresh_boundary_executor=current_boundary,
                    expected_plan=plan,
                )
                response = run.to_dict()
                response["behavioral_shadow"] = before_shadow.to_dict()
                response["graphql_resolution"] = graphql_summary
                response["read_exploration"] = read_exploration
                response["interaction_acquisition"] = interaction_acquisition
                attach_adaptive_proof_handoff(
                    response,
                    round_handoff,
                )
                completed_round_receipt = receipt_store.complete(
                    round_fingerprint,
                    reservation_token=round_token,
                    outcome=redacted_outcome(response),
                )
                round_token = None
                attach_adaptive_proof_handoff(
                    response,
                    round_handoff,
                    proof_receipt_id=completed_round_receipt.receipt_id,
                )

                try:
                    feedback = ReceiptDispositionAdapter().adapt(
                        before_shadow.graph,
                        (completed_round_receipt,),
                        expected_context=continuation_context,
                    )
                    dispositions.extend(feedback.dispositions)
                    after_shadow = shadow_orchestrator.run(
                        source_records,
                        target_origin=target_origin,
                        world_id=source_persona.persona_id,
                        peer_records=peer_records,
                        peer_world_id=peer_persona.persona_id,
                        artifacts=tuple(shadow_artifacts),
                        controls=source_controls,
                        peer_controls=peer_controls,
                        interaction_page_url=req.interaction_page_url,
                        experiment_context=shadow_context,
                        dispositions=tuple(dispositions),
                        previous_graph=before_shadow.graph,
                        derivation_round=round_index + 1,
                    )
                    after_shadow_response = after_shadow.to_dict()
                    after_shadow_response["receipt_feedback"] = feedback.to_dict()
                except Exception:
                    logger.exception("bounded continuation receipt feedback failed")
                    after_shadow = before_shadow
                    after_shadow_response = before_shadow.to_dict()
                    after_shadow_response["receipt_feedback"] = {
                        "schema_version": 1,
                        "mode": "behavioral_receipt_feedback_v1",
                        "executable": False,
                        "status": "error",
                        "error_code": "receipt_feedback_failed",
                    }

                response["behavioral_shadow"] = after_shadow_response
                continuation_round = ContinuationRound.create(
                    round_index=round_index,
                    receipt_fingerprint=round_fingerprint,
                    before=before_shadow,
                    after=after_shadow,
                    run=run,
                )
                continuation_rounds.append(continuation_round)
                if selected.resolution_kind == "owned_experiment":
                    current_boundary = None
                decision = continuation_controller.after_round(
                    continuation_rounds,
                    before=before_shadow,
                    after=after_shadow,
                )
                current_shadow = after_shadow
                if not decision.continue_execution:
                    stop_reason = decision.reason
                    break
            else:
                stop_reason = "round_limit_reached"
        except asyncio.CancelledError:
            if round_fingerprint is not None and round_token is not None:
                abort_continuation_receipt(
                    round_fingerprint,
                    round_token,
                    "behavioral_execution_cancelled",
                )
            abort_reserved_root_receipt("behavioral_execution_cancelled")
            raise
        except (
            ControlledExecutionDenied,
            ControlledSequenceDenied,
            FreshOwnedBoundaryDenied,
            BoundedContinuationDenied,
        ) as exc:
            if round_fingerprint is not None and round_token is not None:
                abort_continuation_receipt(
                    round_fingerprint,
                    round_token,
                    "continuation_execution_denied",
                )
            abort_continuation_receipt(
                receipt_fingerprint,
                receipt_reservation_token,
                "continuation_execution_denied",
            )
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (
            ClosedLoopResolverDenied,
            AdaptiveProofHandoffDenied,
        ) as exc:
            if round_fingerprint is not None and round_token is not None:
                abort_continuation_receipt(
                    round_fingerprint,
                    round_token,
                    "continuation_resolver_error",
                )
            abort_continuation_receipt(
                receipt_fingerprint,
                receipt_reservation_token,
                "continuation_resolver_error",
            )
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        except (OSError, ReceiptStoreError) as exc:
            if round_fingerprint is not None and round_token is not None:
                abort_continuation_receipt(
                    round_fingerprint,
                    round_token,
                    "continuation_receipt_error",
                )
            abort_continuation_receipt(
                receipt_fingerprint,
                receipt_reservation_token,
                "continuation_receipt_error",
            )
            raise HTTPException(
                status_code=503,
                detail="bounded continuation receipt store unavailable; execution stopped",
            ) from exc
        except Exception as exc:
            if round_fingerprint is not None and round_token is not None:
                abort_continuation_receipt(
                    round_fingerprint,
                    round_token,
                    "continuation_internal_error",
                )
            abort_continuation_receipt(
                receipt_fingerprint,
                receipt_reservation_token,
                "continuation_internal_error",
            )
            logger.exception("unexpected bounded continuation failure")
            raise HTTPException(
                status_code=500,
                detail="bounded continuation failed closed",
            ) from exc

        assert response is not None
        try:
            continuation_result = continuation_controller.finish(
                root_fingerprint=receipt_fingerprint,
                initial=initial_shadow,
                final=current_shadow,
                rounds=continuation_rounds,
                stop_reason=stop_reason,
            )
            response["continuation"] = continuation_result.to_dict()
            redacted_response = redacted_outcome(response)
        except (
            BoundedContinuationDenied,
            ReceiptStoreError,
            TypeError,
            ValueError,
        ) as exc:
            abort_continuation_receipt(
                receipt_fingerprint,
                receipt_reservation_token,
                "continuation_result_invalid",
            )
            logger.exception("bounded continuation result validation failed")
            raise HTTPException(
                status_code=500,
                detail="bounded continuation result was invalid and execution stopped",
            ) from exc
        try:
            completed_receipt = receipt_store.complete(
                receipt_fingerprint,
                reservation_token=receipt_reservation_token,
                outcome=redacted_response,
            )
        except (OSError, ReceiptStoreError) as exc:
            raise HTTPException(
                status_code=503,
                detail=(
                    "bounded continuation completed but its root receipt could not "
                    "be finalized; identical retries remain blocked"
                ),
            ) from exc
        response["receipt"] = {
            "receipt_id": completed_receipt.receipt_id,
            "state": completed_receipt.state,
            "reused": False,
        }
        return response

    adaptive_proof_handoff = None
    graph_bound_one_click_run = None
    role_monotonicity_one_click_run = None
    capability_effect_one_click_run = (
        CapabilityEffectOneClickRun.disabled(capability_effect_specification)
        if capability_effect_specification is not None
        and not capability_effect_config.enabled
        else None
    )
    workflow_effect_one_click_run = (
        WorkflowEffectOneClickRun.disabled(workflow_effect_specification)
        if workflow_effect_specification is not None
        and not workflow_effect_config.enabled
        else None
    )
    workflow_effect_run_context = None
    concurrency_effect_one_click_run = (
        ConcurrencyEffectOneClickRun.disabled(concurrency_effect_specification)
        if concurrency_effect_specification is not None
        and not concurrency_effect_config.enabled
        else None
    )
    generalized_one_click_run = None
    graph_bound_shadow_run = shadow_run
    try:
        if (
            capability_effect_specification is not None
            and capability_effect_config.enabled
        ):
            if (
                capability_effect_executor is None
                or receipt_store is None
                or receipt_fingerprint is None
                or receipt_reservation_token is None
            ):
                raise CapabilityEffectOneClickDenied(
                    "capability_effect_receipt_gate_unavailable"
                )
            capability_effect_one_click_run = await (
                CapabilityEffectOneClickDispatcher(
                    target_origin=target_origin,
                    persona_id=source_persona.persona_id,
                    specification=capability_effect_specification,
                    authorization=envelope,
                    executor=capability_effect_executor,
                    persona_vault=vault,
                    evidence_records=source_records,
                    config=capability_effect_config,
                ).run()
            )
        if workflow_effect_specification is not None and workflow_effect_config.enabled:
            if (
                workflow_effect_executor is None
                or vault is None
                or envelope is None
                or receipt_store is None
                or receipt_fingerprint is None
                or receipt_reservation_token is None
            ):
                raise WorkflowEffectOneClickDenied("workflow_effect_execution_gate_unavailable")
            workflow_effect_dispatcher = WorkflowEffectOneClickDispatcher(
                target_origin=target_origin,
                persona_id=source_persona.persona_id,
                specification=workflow_effect_specification,
                authorization=envelope,
                executor=workflow_effect_executor,
                persona_vault=vault,
                evidence_records=workflow_effect_records,
                config=workflow_effect_config,
            )
            workflow_effect_one_click_run = await workflow_effect_dispatcher.run()
            workflow_effect_run_context = workflow_effect_dispatcher.run_context
        if concurrency_effect_specification is not None and concurrency_effect_config.enabled:
            if (
                concurrency_effect_executor is None
                or vault is None
                or envelope is None
                or receipt_store is None
                or receipt_fingerprint is None
                or receipt_reservation_token is None
            ):
                raise ConcurrencyEffectOneClickDenied(
                    "concurrency_effect_execution_gate_unavailable"
                )
            concurrency_effect_one_click_run = await ConcurrencyEffectOneClickDispatcher(
                target_origin=target_origin,
                persona_id=source_persona.persona_id,
                specification=concurrency_effect_specification,
                authorization=envelope,
                executor=concurrency_effect_executor,
                persona_vault=vault,
                evidence_records=concurrency_effect_records,
                config=concurrency_effect_config,
            ).run()
        if (
            capability_effect_specification is None
            and workflow_effect_specification is None
            and concurrency_effect_specification is None
            and cross_persona_proof_run is None
            and graph_bound_shadow_run is not None
            and graph_bound_prerequisite_executor is not None
            and receipt_store is not None
        ):
            graph_bound_one_click_run = await (
                GraphBoundPrerequisiteOneClickDispatcher(
                    target_origin=target_origin,
                    world_id=source_persona.persona_id,
                    actor_persona_id=source_persona.persona_id,
                    authorization=envelope,
                    executor=graph_bound_prerequisite_executor,
                    receipt_store=receipt_store,
                    claim_config=graph_bound_claim_config,
                    execution_config=graph_bound_execution_config,
                    claim_gate_enabled=graph_bound_claim_gate_enabled,
                    provisioning_gate_enabled=(
                        graph_bound_provisioning_gate_enabled
                    ),
                    execution_gate_enabled=graph_bound_execution_gate_enabled,
                ).run(
                    source_records,
                    lifecycle=graph_bound_shadow_run.lifecycle,
                    state_machine=graph_bound_shadow_run.state_machine,
                    compilation=(
                        graph_bound_shadow_run.prerequisite_experiments
                    ),
                    payout_goal_plan=graph_bound_shadow_run.payout_goal_plan,
                    graph=graph_bound_shadow_run.graph,
                    capture_freshness=capture_freshness,
                )
            )
        if (
            capability_effect_specification is None
            and workflow_effect_specification is None
            and concurrency_effect_specification is None
            and cross_persona_proof_run is None
            and shadow_run is not None
            and role_specification is not None
            and role_monotonicity_executor is not None
            and receipt_store is not None
            and not (
                graph_bound_one_click_run is not None
                and graph_bound_one_click_run.selected
            )
        ):
            role_monotonicity_one_click_run = await (
                RoleMonotonicityOneClickDispatcher(
                    target_origin=target_origin,
                    higher_persona_id=source_persona.persona_id,
                    lower_persona_id=peer_persona.persona_id,
                    specification=role_specification,
                    authorization=envelope,
                    executor=role_monotonicity_executor,
                    persona_vault=vault,
                    receipt_store=receipt_store,
                    one_click_config=role_one_click_config,
                    claim_config=role_claim_config,
                    lifecycle_config=role_lifecycle_config,
                    execution_config=role_execution_config,
                ).run(
                    payout_goal_plan=shadow_run.payout_goal_plan,
                    graph=shadow_run.graph,
                )
            )
        if (
            capability_effect_specification is None
            and workflow_effect_specification is None
            and concurrency_effect_specification is None
            and cross_persona_proof_run is None
            and shadow_run is not None
            and controlled_executor is not None
            and receipt_store is not None
            # An explicitly witness-bound owned-VAL report run uses the
            # canonical four-leg BOLA proof. A nonpromoting generalized
            # experiment must not consume that run's selection first.
            and not req._require_independent_witness
            and not (
                graph_bound_one_click_run is not None
                and graph_bound_one_click_run.selected
            )
            and not (
                role_monotonicity_one_click_run is not None
                and role_monotonicity_one_click_run.selected
            )
        ):
            generalized_one_click_run = await (
                GeneralizedAuthorizationOneClickDispatcher(
                    target_origin=target_origin,
                    authorization=envelope,
                    backend=(
                        generalized_authorization_executor
                        or controlled_executor
                    ),
                    persona_vault=vault,
                    receipt_store=receipt_store,
                    admission_config=proof_experiment_admission_config,
                    execution_config=(
                        generalized_authorization_execution_config
                    ),
                ).run(
                    actor_records=source_records,
                    owner_records=peer_records,
                    payout_goal_plan=shadow_run.payout_goal_plan,
                    operations=(
                        shadow_run.semantic_catalog.planner_operations()
                    ),
                )
            )
        if (
            concurrency_effect_one_click_run is not None
            and concurrency_effect_one_click_run.dispatched
        ):
            response = concurrency_effect_one_click_run.execution_response()
        elif (
            workflow_effect_one_click_run is not None
            and workflow_effect_one_click_run.dispatched
        ):
            response = workflow_effect_one_click_run.execution_response()
        elif capability_effect_one_click_run is not None and (
            capability_effect_one_click_run.dispatched
        ):
            response = capability_effect_one_click_run.execution_response()
        elif graph_bound_one_click_run is not None and (
            graph_bound_one_click_run.dispatched
        ):
            response = graph_bound_one_click_run.execution_response()
        elif role_monotonicity_one_click_run is not None and (
            role_monotonicity_one_click_run.dispatched
        ):
            response = role_monotonicity_one_click_run.execution_response()
        elif generalized_one_click_run is not None and (
            generalized_one_click_run.dispatched
        ):
            response = generalized_one_click_run.execution_response()
            _maybe_add_family_a_coverage(
                response=response,
                shadow_run=shadow_run,
                one_click_run=generalized_one_click_run,
                receipt_store=receipt_store,
                enabled=_family_a_coverage_enabled(os.environ),
                derivation_binding=_r6_derivation_binding_enabled(os.environ),
            )
        elif (
            concurrency_effect_one_click_run is not None
            and concurrency_effect_one_click_run.selected
        ):
            run = shadow_run
        elif (
            workflow_effect_one_click_run is not None
            and workflow_effect_one_click_run.selected
        ):
            run = shadow_run
        elif (
            capability_effect_one_click_run is not None
            and capability_effect_one_click_run.selected
        ):
            # A selected Family-D profile cannot fall through to a broader
            # behavioral executor when its independent execution gate is off.
            run = shadow_run
        elif (
            graph_bound_one_click_run is not None
            and graph_bound_one_click_run.selected
        ):
            # Selection is an authority boundary. A disabled or unavailable
            # graph plan must not fall through to a broader legacy executor.
            run = shadow_run
        elif (
            role_monotonicity_one_click_run is not None
            and role_monotonicity_one_click_run.selected
        ):
            # The payout-selected role proof is an authority boundary too. A
            # disabled Family-C run cannot fall through to another executor.
            run = shadow_run
        elif cross_persona_proof_run is not None:
            run = cross_persona_proof_run
        elif shadow_run is None:
            # Disabled mode has no execution authority. Preserve its diagnostic
            # proposal response even if optional shadow analysis failed.
            run = await scheduler.run(
                source_records,
                peer_records,
                source_persona=source_persona,
                peer_persona=peer_persona,
            )
        else:
            sealed_plan = None
            if adaptive_result is not None:
                candidate_plan = obligation_resolver.plan(
                    shadow_run,
                    fresh_boundary_executor=fresh_boundary_executor,
                    omission_confirmation_admission=(
                        omission_confirmation_admission
                    ),
                )
                adaptive_proof_handoff = adaptive_proof_handoff_for(
                    shadow_run,
                    candidate_plan,
                )
                if adaptive_proof_handoff is not None:
                    sealed_plan = candidate_plan
            run = await obligation_resolver.run(
                shadow_run,
                source_records,
                peer_records,
                controlled_executor=controlled_executor,
                fresh_boundary_executor=fresh_boundary_executor,
                omission_confirmation_admission=(
                    omission_confirmation_admission
                ),
                expected_plan=sealed_plan,
                require_independent_witness=req._require_independent_witness,
            )
    except asyncio.CancelledError:
        abort_reserved_root_receipt("behavioral_execution_cancelled")
        raise
    except CapabilityEffectExecutionDenied as exc:
        # Capability receipts carry outcomes, not omission terminal evidence.
        # Keep the root reservation terminal even when evidence is unavailable.
        abort_reserved_root_receipt("controlled_execution_denied")
        return {
            "kind": "capability_effect_one_click",
            "status": DENIED_STATUS,
            "execution": None,
            "finding": None,
            "finding_candidate": None,
            "finding_confirmed": False,
            "promotion_authority": False,
            "finding_authority": False,
            "capability_effect_one_click": {
                "status": "denied",
                "reason": str(exc),
                "category": exc.category,
                "target_request_possible": exc.target_request_possible,
                "cleanup": exc.cleanup.to_dict() if exc.cleanup is not None else None,
                "oracle": exc.oracle.to_dict() if exc.oracle is not None else None,
                "terminal_receipt": (
                    exc.terminal_receipt.to_dict()
                    if exc.terminal_receipt is not None
                    else None
                ),
            },
        }
    except (
        ControlledExecutionDenied,
        ControlledSequenceDenied,
        FreshOwnedBoundaryDenied,
        FreshOmissionDenied,
        GeneralizedAuthorizationOneClickDenied,
        CapabilityEffectOneClickDenied,
        WorkflowEffectOneClickDenied,
        ConcurrencyEffectOneClickDenied,
        GraphBoundManifestAdmissionDenied,
        GraphBoundRequestBindingDenied,
        GraphBoundExecutionClaimDenied,
        GraphBoundPrerequisiteExecutionDenied,
        GraphBoundPrerequisiteOneClickDenied,
        RoleMonotonicityExperimentDenied,
        RoleMonotonicityRequestBindingDenied,
        RoleMonotonicityExecutionClaimDenied,
        RoleProtectedEffectExecutionDenied,
        RoleMonotonicityOneClickDenied,
        RoleMonotonicityOneClickInternalError,
    ) as exc:
        terminal_receipt = getattr(exc, "terminal_receipt", None)
        if (
            terminal_receipt is not None
            and terminal_receipt.terminal_evidence is not None
        ):
            if (
                receipt_store is None
                or receipt_fingerprint is None
                or receipt_reservation_token is None
            ):
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "behavioral denial orchestration receipt is unavailable"
                    ),
                ) from exc
            try:
                root_receipt = receipt_store.abort(
                    receipt_fingerprint,
                    reservation_token=receipt_reservation_token,
                    reason="controlled_execution_denied",
                    terminal_evidence=terminal_receipt.terminal_evidence,
                )
                denial_response = (
                    redacted_behavioral_execution_denial_response(
                        root_receipt,
                        reused=False,
                    )
                )
            except (OSError, ReceiptStoreError) as receipt_exc:
                logger.exception(
                    "failed to persist behavioral denial evidence"
                )
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "behavioral denial receipt terminalization failed"
                    ),
                ) from receipt_exc
            raise HTTPException(
                status_code=409,
                detail=denial_response,
            ) from exc
        if (
            receipt_store is not None
            and receipt_fingerprint is not None
            and receipt_reservation_token is not None
        ):
            try:
                receipt_store.abort(
                    receipt_fingerprint,
                    reservation_token=receipt_reservation_token,
                    reason="controlled_execution_denied",
                )
            except (OSError, ReceiptStoreError):
                logger.exception("failed to terminate denied behavioral receipt")
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (
        ClosedLoopResolverDenied,
        AdaptiveProofHandoffDenied,
    ) as exc:
        if (
            receipt_store is not None
            and receipt_fingerprint is not None
            and receipt_reservation_token is not None
        ):
            try:
                receipt_store.abort(
                    receipt_fingerprint,
                    reservation_token=receipt_reservation_token,
                    reason="closed_loop_resolver_error",
                )
            except (OSError, ReceiptStoreError):
                logger.exception("failed to terminate errored behavioral receipt")
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    except HTTPException:
        if (
            receipt_store is not None
            and receipt_fingerprint is not None
            and receipt_reservation_token is not None
        ):
            try:
                receipt_store.abort(
                    receipt_fingerprint,
                    reservation_token=receipt_reservation_token,
                    reason="behavioral_run_rejected",
                )
            except (OSError, ReceiptStoreError):
                logger.exception("failed to terminate rejected behavioral receipt")
        raise
    except Exception as exc:
        if (
            receipt_store is not None
            and receipt_fingerprint is not None
            and receipt_reservation_token is not None
        ):
            try:
                receipt_store.abort(
                    receipt_fingerprint,
                    reservation_token=receipt_reservation_token,
                    reason="unexpected_behavioral_execution_failure",
                )
            except (OSError, ReceiptStoreError):
                logger.exception("failed to terminate failed behavioral receipt")
        logger.exception("unexpected behavioral execution failure")
        raise HTTPException(
            status_code=500,
            detail="behavioral execution failed closed",
        ) from exc
    if (
        workflow_effect_one_click_run is not None
        and workflow_effect_one_click_run.candidate is not None
    ):
        try:
            if (
                workflow_effect_specification is None
                or workflow_effect_promotion_service is None
                or workflow_effect_producer_identity is None
                or receipt_fingerprint is None
            ):
                raise ValueError("workflow evidence admission is unavailable")
            envelope_id, envelope_ref = authorization_envelope_binding(
                envelope,
                target_origin=target_origin,
            )
            workflow_effect_admission = (
                workflow_effect_promotion_service.reserve_execution(
                    target_origin=target_origin,
                    authorization_envelope_id=envelope_id,
                    authorization_envelope_ref=envelope_ref,
                    persona_id=source_persona.persona_id,
                    persona_source_ref=stable_identity_source_ref(
                        "persona_vault",
                        {
                            "persona_id": source_persona.persona_id,
                            "created_at": source_persona.created_at,
                        },
                    ),
                    world_persona_ref=(
                        workflow_effect_specification.binding.fixture.world.persona_ref
                    ),
                    tenant_ref=(
                        workflow_effect_specification.binding.fixture.contract.tenant_ref
                    ),
                    binding_ref=workflow_effect_specification.binding.binding_id,
                    specification_id=workflow_effect_one_click_run.specification_id,
                    transport_specification_id=(
                        workflow_effect_one_click_run.transport_specification_id
                    ),
                    candidate_id=workflow_effect_one_click_run.candidate.candidate_id,
                    source_fingerprint=receipt_fingerprint,
                    event_run_id=workflow_effect_one_click_run.candidate.result_id,
                    requested_session_id=req._assessment_session_id,
                    producer_identity=workflow_effect_producer_identity,
                )
            )
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            abort_reserved_root_receipt("workflow_evidence_admission_failed")
            raise HTTPException(
                status_code=503,
                detail="workflow evidence admission unavailable; execution stopped",
            ) from exc
    if not (
        (
            concurrency_effect_one_click_run is not None
            and concurrency_effect_one_click_run.dispatched
        )
        or (
            workflow_effect_one_click_run is not None
            and workflow_effect_one_click_run.dispatched
        )
        or (
            capability_effect_one_click_run is not None
            and capability_effect_one_click_run.dispatched
        )
        or (
            graph_bound_one_click_run is not None
            and graph_bound_one_click_run.dispatched
        )
        or (
            role_monotonicity_one_click_run is not None
            and role_monotonicity_one_click_run.dispatched
        )
        or (
            generalized_one_click_run is not None
            and generalized_one_click_run.dispatched
        )
    ):
        if (
            concurrency_effect_one_click_run is not None
            and concurrency_effect_one_click_run.selected
        ) or (
            workflow_effect_one_click_run is not None
            and workflow_effect_one_click_run.selected
        ) or (
            capability_effect_one_click_run is not None
            and capability_effect_one_click_run.selected
        ) or (
            graph_bound_one_click_run is not None
            and graph_bound_one_click_run.selected
        ) or (
            role_monotonicity_one_click_run is not None
            and role_monotonicity_one_click_run.selected
        ):
            response = {
                "status": "no_executable_candidate",
                "plan": {"selected_proposal_id": None},
                "execution": None,
                "finding": None,
                "finding_confirmed": False,
            }
        else:
            response = run.to_dict()
        if graph_bound_one_click_run is not None:
            response["graph_bound_prerequisite_one_click"] = (
                graph_bound_one_click_run.to_dict()
            )
        if role_monotonicity_one_click_run is not None:
            response["role_monotonicity_one_click"] = (
                role_monotonicity_one_click_run.to_dict()
            )
        if capability_effect_one_click_run is not None:
            response["capability_effect_one_click"] = (
                capability_effect_one_click_run.to_dict()
            )
        if workflow_effect_one_click_run is not None:
            response["workflow_invariant_effect_one_click"] = (
                workflow_effect_one_click_run.to_dict()
            )
        if concurrency_effect_one_click_run is not None:
            response["concurrency_invariant_effect_one_click"] = (
                concurrency_effect_one_click_run.to_dict()
            )
        if generalized_one_click_run is not None:
            response["generalized_authorization_one_click"] = (
                generalized_one_click_run.to_dict()
            )
    effective_shadow_run = (
        cross_persona_proof_shadow or shadow_run
    )
    response["behavioral_shadow"] = (
        effective_shadow_run.to_dict()
        if cross_persona_proof_shadow is not None
        else shadow_response
    )
    response["graphql_resolution"] = {
        "catalog": catalog.diagnostics(),
        "assets": asset_resolution,
        "source": source_resolution.diagnostics(),
        "peer": peer_resolution.diagnostics(),
    }
    response["read_exploration"] = read_exploration
    response["interaction_acquisition"] = interaction_acquisition
    if (
        cross_persona_independent_proof is not None
        and isinstance(response.get("finding"), dict)
    ):
        finding = response["finding"]
        finding["type"] = "cross_principal_object_access"
        metadata = finding.setdefault("metadata", {})
        metadata["finding_class"] = "cross_principal_object_access"
        metadata["owner_persona_id"] = source_persona.persona_id
        metadata["reader_persona_id"] = peer_persona.persona_id
        metadata[
            "behavioral_interaction_cross_persona_proof"
        ] = cross_persona_independent_proof
        interaction_acquisition[
            "independent_proof"
        ] = cross_persona_independent_proof
    if (
        capability_effect_one_click_run is not None
        and capability_effect_one_click_run.dispatched
    ):
        try:
            execution_result = capability_effect_one_click_run.execution
            if (
                execution_result is None
                or capability_effect_admission is None
                or capability_effect_policy_snapshot is None
                or capability_effect_provenance is None
                or capability_effect_runtime_classification is None
                or receipt_fingerprint is None
            ):
                raise ValueError("capability evidence source context is unavailable")
            execution_export = execution_result.evidence_export()
            observed_at_epoch = max(
                float(item["observed_epoch"])
                for item in execution_export["terminal_receipts"]
            )
            conduct_provenance_root = capability_effect_provenance.root()
            if conduct_provenance_root is None:
                raise ValueError("capability conduct provenance is unavailable")
            capability_evidence = build_capability_effect_evidence(
                execution_export=execution_export,
                source_receipt_id=f"behavioral-{receipt_fingerprint}",
                execution_admission_ref=capability_effect_admission.admission_id,
                assessment_session_id=capability_effect_admission.session_id,
                identity_binding=capability_effect_admission.identity_binding,
                target_origin=capability_effect_admission.target_origin,
                specification_ref=capability_effect_admission.specification_ref,
                operation_ref=capability_effect_admission.operation_ref,
                execution_policy=capability_effect_policy_snapshot,
                conduct_provenance_root=conduct_provenance_root,
                producer_identity=capability_effect_admission.producer_identity,
                observed_at_epoch=observed_at_epoch,
                runtime_evidence_classification=(
                    capability_effect_runtime_classification
                ),
            )
            response["capability_effect_evidence"] = capability_evidence.to_dict()
            response["assessment_session_id"] = capability_effect_admission.session_id
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            abort_reserved_root_receipt("capability_evidence_publication_failed")
            raise HTTPException(
                status_code=500,
                detail=(
                    "capability execution completed but durable evidence "
                    "could not be constructed"
                ),
            ) from exc
    if (
        workflow_effect_one_click_run is not None
        and workflow_effect_one_click_run.candidate is not None
    ):
        try:
            workflow_result = workflow_effect_one_click_run.result
            workflow_candidate = workflow_effect_one_click_run.candidate
            if (
                workflow_result is None
                or workflow_result.evidence is None
                or workflow_effect_specification is None
                or workflow_effect_admission is None
                or workflow_effect_run_context is None
                or workflow_effect_producer_identity is None
                or workflow_effect_runtime_classification is None
                or receipt_fingerprint is None
                or any(
                    value is None
                    for value in (
                        workflow_effect_run_context.experiment_world_ref,
                        workflow_effect_run_context.authority_ref,
                        workflow_effect_run_context.tenant_ref,
                        workflow_effect_run_context.source_evidence_ref,
                    )
                )
            ):
                raise ValueError("workflow evidence source context is unavailable")
            workflow_evidence = WorkflowEffectEvidence.build(
                source_receipt_id=f"behavioral-{receipt_fingerprint}",
                execution_admission_ref=workflow_effect_admission.admission_id,
                specification_id=workflow_effect_specification.specification_id,
                transport_specification_id=(
                    workflow_effect_one_click_run.transport_specification_id
                ),
                candidate_id=workflow_candidate.candidate_id,
                result_id=workflow_candidate.result_id,
                evidence_id=workflow_candidate.evidence_id,
                target_origin=target_origin,
                assessment_session_id=workflow_effect_admission.session_id,
                identity_binding=workflow_effect_admission.identity_binding,
                experiment_world_ref=workflow_effect_run_context.experiment_world_ref,
                authority_ref=workflow_effect_run_context.authority_ref,
                tenant_ref=workflow_effect_run_context.tenant_ref,
                source_evidence_ref=(
                    workflow_effect_run_context.source_evidence_ref
                ),
                oracle={
                    "outcome": workflow_result.evidence.oracle_outcome.value,
                    "correspondence": workflow_result.correspondence.value,
                    "effect_observed": (
                        workflow_result.evidence.oracle_outcome.value
                        == "effect_observed_violation"
                        and workflow_result.correspondence.value == "coherent"
                    ),
                    "adversarial_triage_required": (
                        workflow_candidate.adversarial_triage_required
                    ),
                    "promotion_authority": workflow_candidate.promotion_authority,
                    "finding_authority": workflow_candidate.finding_authority,
                },
                compensating_cleanup_verified=(
                    workflow_result.compensating_cleanup_verified
                ),
                producer_identity=workflow_effect_producer_identity,
                observed_at_epoch=workflow_effect_run_context.observed_at_epoch,
                runtime_evidence_classification=(
                    workflow_effect_runtime_classification
                ),
            )
            bind_workflow_effect_to_run(
                workflow_evidence, workflow_effect_one_click_run
            )
            response["workflow_effect_evidence"] = workflow_evidence.to_dict()
            response["assessment_session_id"] = workflow_effect_admission.session_id
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            abort_reserved_root_receipt("workflow_evidence_publication_failed")
            raise HTTPException(
                status_code=500,
                detail=(
                    "workflow execution completed but durable evidence "
                    "could not be constructed"
                ),
            ) from exc
    attach_adaptive_proof_handoff(
        response,
        adaptive_proof_handoff,
    )
    if (
        receipt_store is not None
        and receipt_fingerprint is not None
        and receipt_reservation_token is not None
    ):
        try:
            completed_receipt = receipt_store.complete(
                receipt_fingerprint,
                reservation_token=receipt_reservation_token,
                outcome=redacted_outcome(
                    _concurrency_effect_receipt_projection(
                        _workflow_effect_receipt_projection(
                            _capability_effect_receipt_projection(
                                response,
                                retain_authoritative_evidence=True,
                            ),
                            retain_authoritative_evidence=True,
                        )
                    )
                ),
            )
        except (OSError, ReceiptStoreError) as exc:
            raise HTTPException(
                status_code=503,
                detail=(
                    "behavioral execution completed but its durable receipt could not "
                    "be finalized; identical retries remain blocked"
                ),
            ) from exc
        response["receipt"] = {
            "receipt_id": completed_receipt.receipt_id,
            "state": completed_receipt.state,
            "reused": False,
        }
        if (
            capability_effect_one_click_run is not None
            and capability_effect_one_click_run.dispatched
            and capability_effect_promotion_service is not None
        ):
            try:
                response["capability_effect_promotion"] = (
                    capability_effect_promotion_service.promote(
                        completed_receipt.receipt_id
                    ).to_dict()
                )
            except Exception:
                # The completed inner receipt is the recovery boundary.  A
                # local interpretation failure must not erase that source or
                # cause the matrix to run again.
                logger.exception(
                    "capability source persisted but local promotion failed"
                )
                response["capability_effect_promotion"] = {
                    "schema_version": 1,
                    "slice": "R5D10",
                    "execution_id": completed_receipt.receipt_id,
                    "assessment_session_id": (
                        capability_effect_admission.session_id
                        if capability_effect_admission is not None
                        else None
                    ),
                    "source_receipt_id": completed_receipt.receipt_id,
                    "execution_state": "completed",
                    "evidence_classification": "unavailable",
                    "promotion_state": "retryable_local_persistence_failure",
                    "reason_code": "retryable_local_persistence_failure",
                    "canonical_observation_id": None,
                    "canonical_finding_id": None,
                    "permitted_next_local_action": "retry_promotion",
                }
        if (
            workflow_effect_one_click_run is not None
            and workflow_effect_one_click_run.candidate is not None
            and workflow_effect_promotion_service is not None
        ):
            try:
                response["workflow_effect_promotion"] = (
                    workflow_effect_promotion_service.promote(
                        completed_receipt.receipt_id
                    ).to_dict()
                )
            except Exception:
                logger.exception(
                    "workflow source persisted but local promotion failed"
                )
                response["workflow_effect_promotion"] = {
                    "schema_version": 1,
                    "slice": "R5E9f",
                    "execution_id": completed_receipt.receipt_id,
                    "assessment_session_id": (
                        workflow_effect_admission.session_id
                        if workflow_effect_admission is not None
                        else None
                    ),
                    "source_receipt_id": completed_receipt.receipt_id,
                    "execution_state": "completed",
                    "evidence_classification": "unavailable",
                    "promotion_state": "retryable_local_persistence_failure",
                    "reason_code": "retryable_local_persistence_failure",
                    "canonical_observation_id": None,
                    "canonical_finding_id": None,
                    "permitted_next_local_action": "retry_promotion",
                }
        attach_adaptive_proof_handoff(
            response,
            adaptive_proof_handoff,
            proof_receipt_id=completed_receipt.receipt_id,
        )
        if effective_shadow_run is not None:
            shadow_response = effective_shadow_run.to_dict()
            try:
                if response.get("kind") == "graph_bound_prerequisite_execution":
                    raise GraphBoundPrerequisiteOneClickDenied(
                        "graph_bound_receipt_obligation_binding_unavailable"
                    )
                if response.get("kind") == "role_protected_effect_execution":
                    raise RoleMonotonicityOneClickDenied(
                        "role_receipt_obligation_binding_unavailable"
                    )
                if response.get("kind") == "capability_effect_one_click":
                    raise CapabilityEffectOneClickDenied(
                        "capability_effect_receipt_obligation_binding_unavailable"
                    )
                if response.get("kind") == "workflow_invariant_effect_one_click":
                    raise WorkflowEffectOneClickDenied(
                        "workflow_effect_receipt_obligation_binding_unavailable"
                    )
                if response.get("kind") == "concurrency_invariant_effect_one_click":
                    raise ConcurrencyEffectOneClickDenied(
                        "concurrency_effect_receipt_obligation_binding_unavailable"
                    )
                feedback = ReceiptDispositionAdapter().adapt(
                    effective_shadow_run.graph,
                    (completed_receipt,),
                    expected_context=redacted_receipt_context(
                        target_origin=target_origin,
                        envelope_id=req.envelope_id,
                        source_persona_id=source_persona.persona_id,
                        peer_persona_id=peer_persona.persona_id,
                    ),
                )
                feedback_source_records = source_records
                feedback_peer_records = peer_records
                feedback_world_id = source_persona.persona_id
                feedback_peer_world_id = peer_persona.persona_id
                feedback_controls = source_controls
                feedback_peer_controls = peer_controls
                feedback_experiment_context = shadow_context
                if cross_persona_proof_records is not None:
                    (
                        feedback_source_records,
                        feedback_peer_records,
                    ) = cross_persona_proof_records
                    feedback_world_id = peer_persona.persona_id
                    feedback_peer_world_id = source_persona.persona_id
                    feedback_controls = ()
                    feedback_peer_controls = ()
                    feedback_experiment_context = None
                feedback_run = shadow_orchestrator.run(
                    feedback_source_records,
                    target_origin=target_origin,
                    world_id=feedback_world_id,
                    peer_records=feedback_peer_records,
                    peer_world_id=feedback_peer_world_id,
                    artifacts=tuple(shadow_artifacts),
                    controls=feedback_controls,
                    peer_controls=feedback_peer_controls,
                    interaction_page_url=req.interaction_page_url,
                    experiment_context=feedback_experiment_context,
                    dispositions=feedback.dispositions,
                    previous_graph=effective_shadow_run.graph,
                    derivation_round=2,
                )
                shadow_response = feedback_run.to_dict()
                shadow_response["receipt_feedback"] = feedback.to_dict()
            except Exception:
                # A feedback failure cannot erase or falsify the already finalized
                # proof receipt.  Keep the pre-execution frontier and expose the
                # failed accounting step explicitly.
                if response.get("kind") in {
                    "graph_bound_prerequisite_execution",
                    "role_protected_effect_execution",
                    "capability_effect_one_click",
                    "workflow_invariant_effect_one_click",
                    "concurrency_invariant_effect_one_click",
                }:
                    feedback_error_codes = {
                        "graph_bound_prerequisite_execution": (
                            "graph_bound_receipt_obligation_binding_unavailable"
                        ),
                        "role_protected_effect_execution": (
                            "role_receipt_obligation_binding_unavailable"
                        ),
                        "capability_effect_one_click": (
                            "capability_effect_receipt_obligation_binding_unavailable"
                        ),
                        "workflow_invariant_effect_one_click": (
                            "workflow_effect_receipt_obligation_binding_unavailable"
                        ),
                        "concurrency_invariant_effect_one_click": (
                            "concurrency_effect_receipt_obligation_binding_unavailable"
                        ),
                    }
                    shadow_response["receipt_feedback"] = {
                        "schema_version": 1,
                        "mode": "behavioral_receipt_feedback_v1",
                        "executable": False,
                        "status": "unsupported",
                        "error_code": feedback_error_codes[response["kind"]],
                    }
                else:
                    logger.exception("behavioral receipt feedback failed")
                    shadow_response["receipt_feedback"] = {
                        "schema_version": 1,
                        "mode": "behavioral_receipt_feedback_v1",
                        "executable": False,
                        "status": "error",
                        "error_code": "receipt_feedback_failed",
                    }
            response["behavioral_shadow"] = shadow_response
    return response


async def _run_cross_principal_witness_only(
    req: RunBehavioralAuthorizationFromURLRequest,
) -> Dict[str, Any]:
    """Capture a paired observation through the existing URL boundary.

    This branch never calls the active behavioral endpoint, the finding router,
    or any promotion service. Its completed receipt explicitly denies finding
    authority, even if a later caller presents that receipt to the ledger.
    """
    from core.base.scope import canonical_origin
    from core.behavior.orchestrator import BehavioralShadowOrchestrator
    from core.behavior.native_artifact_lineage import (
        prepare_native_ordered_artifact_leads,
    )
    from core.behavior.native_capture_store import (
        NativeCaptureStoreError,
        load_native_ordered_capture,
        remember_native_ordered_capture,
    )
    from core.bounty.h1_active_admission import (
        H1ActiveAdmissionError,
        fetch_h1_active_snapshot,
    )
    from core.bounty.h1_client import HackerOneClient
    from core.behavior.cross_principal_election import observed_ownership_records
    from core.wraith.bola_scale import _extract_owner, _first_object
    from core.behavior.receipts import (
        COMPLETED,
        BehavioralReceiptStore,
        ReceiptStoreError,
        redacted_outcome,
        redacted_receipt_context,
        request_fingerprint,
    )
    from core.foundry.authorization import get_envelope
    from core.foundry.vault import PersonaVault
    from core.base.exceptions import ScopePolicyViolationError
    from core.net.egress import admit_egress
    from core.behavior.active import (
        ControlledExecutionDenied,
        validate_controlled_capture_context,
    )
    from core.server.routers.driver import (
        CaptureConflict,
        DriverBridgeError,
        PersonaWindowUnavailable,
        capture_persona_pair,
        ensure_capture_available,
        persona_session_binding,
        retained_persona_url,
        validate_capture_url,
        validate_h1_owned_peer_url,
        validate_persona_windows,
        validate_retained_peer_url,
    )

    try:
        target_url = validate_capture_url(req.target_url)
        target_origin, scope_filter = _behavioral_scope_filter(target_url)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    canonical = canonical_origin(target_origin)
    if canonical is None:
        raise HTTPException(status_code=400, detail="invalid target origin")
    origin = canonical.as_url()
    envelope = get_envelope(req.envelope_id)
    vault = PersonaVault()
    source = vault.get_persona(req.source_persona_id)
    peer = vault.get_persona(req.peer_persona_id)
    if envelope is None or source is None or peer is None:
        raise HTTPException(status_code=409, detail="witness identity source unavailable")
    h1_peer_url = None
    h1_snapshot = None
    h1_admission = None
    if req.h1_program_handle is not None:
        if req._use_retained_peer_url or envelope.authorized_origins != [origin]:
            raise HTTPException(status_code=409, detail="h1_native_capture_context_invalid")
        signed_urls = envelope.h1_capture_urls_by_origin_and_persona
        if req.peer_target_url is not None:
            try:
                h1_peer_url = validate_h1_owned_peer_url(
                    target_url, req.peer_target_url,
                )
            except ValueError as exc:
                raise HTTPException(
                    status_code=409, detail="h1_owned_peer_url_invalid",
                ) from exc
            if (
                set(signed_urls) != {origin}
                or signed_urls[origin] != {
                    source.persona_id: target_url,
                    peer.persona_id: h1_peer_url,
                }
                or not envelope.signature_is_valid()
            ):
                raise HTTPException(
                    status_code=409, detail="h1_owned_peer_url_not_signed",
                )
        elif signed_urls:
            raise HTTPException(
                status_code=409, detail="h1_owned_peer_url_required",
            )
        try:
            h1_snapshot = fetch_h1_active_snapshot(
                HackerOneClient(), handle=req.h1_program_handle,
                target_url=target_url,
            )
            from core.bounty.h1_attribution import required_per_request_header
            if required_per_request_header(
                h1_snapshot.program.policy, target_url=target_url,
            ) is not None or h1_peer_url is not None and required_per_request_header(
                h1_snapshot.program.policy, target_url=h1_peer_url,
            ) is not None:
                raise HTTPException(
                    status_code=409,
                    detail="h1_native_per_request_attribution_unavailable",
                )
            h1_admission = h1_snapshot.admit(envelope)
            if h1_peer_url is not None and not h1_admission.allows(h1_peer_url):
                raise HTTPException(
                    status_code=409, detail="h1_owned_peer_url_outside_scope",
                )
        except H1ActiveAdmissionError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    origin_scope_filter = scope_filter
    scan_scope_filter = req._scan_scope_filter

    def scope_filter(url: str) -> bool:
        return (
            origin_scope_filter(url)
            and (h1_admission is None or h1_admission.allows(url))
            and (scan_scope_filter is None or scan_scope_filter(url))
        )
    try:
        admit_egress(target_url, scope_filter)
        if h1_peer_url is not None:
            admit_egress(h1_peer_url, scope_filter)
    except ScopePolicyViolationError as exc:
        raise HTTPException(
            status_code=409, detail="witness URL outside admitted scope"
        ) from exc
    try:
        validate_controlled_capture_context(
            target_origin=origin,
            authorization=envelope,
            source_persona=source,
            peer_persona=peer,
        )
    except ControlledExecutionDenied as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    expected_native_sessions: dict[str, str] = {}
    if h1_snapshot is not None:
        from core.server.h1_account_sources import (
            H1AccountSourceDenied, checked_h1_account_sessions,
        )

        try:
            account_sessions = await checked_h1_account_sessions(
                envelope, target_origin=origin,
                target_handle=h1_snapshot.handle,
                personas=(source, peer), vault=vault,
            )
        except H1AccountSourceDenied as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        try:
            for persona in (source, peer):
                binding = await persona_session_binding(persona.persona_id)
                account_session_id = account_sessions[persona.persona_id]
                if (
                    account_session_id is not None
                    and binding.session_id != account_session_id
                ) or (
                    canonical_origin(binding.current_url) != canonical
                    or not scope_filter(binding.current_url)
                ):
                    raise H1AccountSourceDenied("h1_native_session_changed")
                expected_native_sessions[persona.persona_id] = binding.session_id
            if len(set(expected_native_sessions.values())) != 2:
                raise H1AccountSourceDenied("h1_native_sessions_not_distinct")
        except (KeyError, ValueError, PersonaWindowUnavailable, DriverBridgeError,
                H1AccountSourceDenied) as exc:
            raise HTTPException(
                status_code=409, detail="h1_native_session_unavailable",
            ) from exc
    else:
        bound_ids = set(envelope.provisioned_persona_ids_by_origin.get(origin, []))
        bound_ids.update(envelope.signup_persona_ids_by_origin.get(origin, []))
        if not {source.persona_id, peer.persona_id} <= bound_ids:
            raise HTTPException(status_code=409, detail="personas are not envelope-bound")
    if req._expected_native_session_ids is not None and (
        h1_snapshot is None or req._expected_native_session_ids != expected_native_sessions
    ):
        raise HTTPException(status_code=409, detail="h1_account_research_native_session_changed")
    if envelope.max_accounts_per_service < 2:
        raise HTTPException(status_code=409, detail="envelope account budget is below paired minimum")

    fingerprint_input = {
        "mode": (
            "h1_native_derived_artifact_capture_v1"
            if h1_snapshot is not None else (
                "cross_principal_witness_only_retained_peer_v1"
                if req._use_retained_peer_url else "cross_principal_witness_only_v1"
            )
        ),
        "target_url": target_url,
        "envelope_id": envelope.envelope_id,
        "source_persona_id": source.persona_id,
        "peer_persona_id": peer.persona_id,
    }
    if h1_snapshot is not None:
        fingerprint_input["h1_program_handle"] = h1_snapshot.handle
        fingerprint_input["h1_review_digest"] = h1_snapshot.review_digest
        if h1_peer_url is not None:
            fingerprint_input["h1_peer_target_url"] = h1_peer_url
    if req._scan_attempt_id is not None:
        if not isinstance(req._scan_attempt_id, str) or re.fullmatch(
            r"[0-9a-f]{32}", req._scan_attempt_id
        ) is None:
            raise HTTPException(status_code=409, detail="invalid scan attempt identifier")
        fingerprint_input["scan_attempt_id"] = req._scan_attempt_id
    if req._use_retained_peer_url:
        correlation_id = req._lab_correlation_id
        if not isinstance(correlation_id, str) or re.fullmatch(
            r"lab:[0-9a-f]{32}", correlation_id
        ) is None:
            raise HTTPException(
                status_code=409,
                detail="retained witness requires a lab correlation identifier",
            )
        fingerprint_input["lab_correlation_id"] = correlation_id
    fingerprint = request_fingerprint(fingerprint_input)
    store = BehavioralReceiptStore()
    retained_peer_url = h1_peer_url
    try:
        existing = store.load(fingerprint)
        if existing is not None:
            if existing.state == COMPLETED and existing.outcome is not None:
                if h1_snapshot is not None:
                    lineage = existing.outcome.get("native_artifact_lineage")
                    if not isinstance(lineage, dict):
                        raise HTTPException(
                            status_code=409,
                            detail="h1_native_capture_receipt_invalid",
                        )
                    capture_ref = lineage.get("capture_ref")
                    if capture_ref is not None:
                        try:
                            load_native_ordered_capture(
                                capture_ref,
                                expected_target_origin=origin,
                                expected_source_persona_id=source.persona_id,
                                expected_peer_persona_id=peer.persona_id,
                                expected_envelope_id=envelope.envelope_id,
                                expected_envelope_signature=envelope.attestation_signature,
                            )
                        except NativeCaptureStoreError as exc:
                            raise HTTPException(
                                status_code=409,
                                detail="h1_native_capture_handoff_expired",
                            ) from exc
                return {
                    **existing.outcome,
                    "orchestration_receipt": {
                        "receipt_id": existing.receipt_id,
                        "state": existing.state,
                        "reused": True,
                    },
                }
            raise HTTPException(status_code=409, detail="witness capture already reserved or aborted")
        ensure_capture_available()
        await validate_persona_windows((source.persona_id, peer.persona_id))
        if req._use_retained_peer_url:
            retained_peer_url = validate_retained_peer_url(
                target_url, await retained_persona_url(peer.persona_id)
            )
            admit_egress(retained_peer_url, scope_filter)
        reservation = store.reserve(
            fingerprint,
            context=redacted_receipt_context(
                target_origin=origin,
                envelope_id=envelope.envelope_id,
                source_persona_id=source.persona_id,
                peer_persona_id=peer.persona_id,
            ),
        )
    except (CaptureConflict, PersonaWindowUnavailable) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ScopePolicyViolationError as exc:
        raise HTTPException(
            status_code=409, detail="retained witness URL outside scan scope"
        ) from exc
    except (OSError, ReceiptStoreError, DriverBridgeError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail="witness capture preflight unavailable") from exc
    if not reservation.created or reservation.reservation_token is None:
        raise HTTPException(status_code=409, detail="witness capture already reserved")

    try:
        source_capture, peer_capture, _ = await capture_persona_pair(
            target_url=target_url,
            source_persona_id=source.persona_id,
            peer_persona_id=peer.persona_id,
            prefer_target_url=True,
            retained_peer_url=retained_peer_url,
            lab_correlation_id=req._lab_correlation_id,
            bind_native_sessions=h1_snapshot is not None,
            allow_websockets=h1_snapshot is None,
            **({"h1_owned_peer_url": True} if h1_peer_url is not None else {}),
            **({"expected_native_session_ids": expected_native_sessions}
               if h1_snapshot is not None else {}),
        )
        if expected_native_sessions and any(
            capture.session_id != expected_native_sessions.get(capture.persona_id)
            for capture in (source_capture, peer_capture)
        ):
            raise NativeCaptureStoreError("h1_signup_native_session_changed")
        if h1_snapshot is not None and not all(
            scope_filter(capture.page_url)
            for capture in (source_capture, peer_capture)
        ):
            raise NativeCaptureStoreError("h1_native_capture_final_url_outside_scope")
        source_records = _bounded_in_scope_records(
            list(source_capture.records), scope_filter
        )
        peer_records = _bounded_in_scope_records(
            list(peer_capture.records), scope_filter
        )
        retained_pair_indicated = True
        if retained_peer_url is not None:
            source_indicated = observed_ownership_records(
                source_records, target_origin=origin, world_id=source.persona_id
            )
            peer_indicated = observed_ownership_records(
                peer_records, target_origin=origin, world_id=peer.persona_id
            )

            def indicated_owners(records, expected_url):
                values = set()
                for record in records:
                    if record.get("url") != expected_url:
                        continue
                    owner = _extract_owner(_first_object(json.loads(record["response_body"])))
                    if owner is not None:
                        values.add(owner[1])
                return values

            source_owners = indicated_owners(source_indicated, target_url)
            peer_owners = indicated_owners(peer_indicated, retained_peer_url)
            retained_pair_indicated = bool(
                source_owners and peer_owners
                and source_owners.isdisjoint(peer_owners)
            )
        shadow = BehavioralShadowOrchestrator().run(
            source_records,
            target_origin=origin,
            world_id=source.persona_id,
            peer_records=peer_records,
            peer_world_id=peer.persona_id,
        )
        proposals = (
            shadow.proposals.proposals
            if retained_pair_indicated and shadow.proposals else ()
        )
        proposal_refs = sorted({item.proposal_id for item in proposals})[:16]
        response = {
            "kind": "cross_principal_witness_only",
            "schema_version": 1,
            "status": "constructed" if proposals else "captured_no_proposal",
            "witness_run_id": shadow.run_id,
            "proposal_count": len(proposals),
            "proposal_refs": proposal_refs,
            "capture_pair": {
                "source": source_capture.summary(),
                "peer": peer_capture.summary(),
            },
            "finding": None,
            "finding_confirmed": False,
            "finding_authority": False,
            "promotion_authority": False,
            "owned_target_origin_bound": False,
            "live_observed": False,
            "real_concurrency_effect_observed": False,
        }
        if h1_snapshot is not None:
            prepared = prepare_native_ordered_artifact_leads(
                source_capture.records,
                peer_capture.records,
                source_persona_id=source.persona_id,
                peer_persona_id=peer.persona_id,
                source_capture_persona_id=source_capture.persona_id,
                peer_capture_persona_id=peer_capture.persona_id,
                source_limit_reached=source_capture.limit_reached,
                peer_limit_reached=peer_capture.limit_reached,
                scope_filter=scope_filter,
            )
            remember_native_ordered_capture(
                prepared,
                target_origin=origin,
                source_persona_id=source.persona_id,
                peer_persona_id=peer.persona_id,
                envelope_id=envelope.envelope_id,
                envelope_signature=envelope.attestation_signature,
                source_session_id=source_capture.session_id,
                peer_session_id=peer_capture.session_id,
            )
            response["native_artifact_lineage"] = prepared.summary
        response = redacted_outcome(response)
        receipt = store.complete(
            fingerprint,
            reservation_token=reservation.reservation_token,
            outcome=response,
        )
    except BaseException:
        try:
            store.abort(
                fingerprint,
                reservation_token=reservation.reservation_token,
                reason="witness_capture_failed",
            )
        except (OSError, ReceiptStoreError):
            logger.exception("failed to abort witness capture receipt")
        raise
    response["orchestration_receipt"] = {
        "receipt_id": receipt.receipt_id,
        "state": receipt.state,
        "reused": False,
    }
    return response


@router.post("/behavioral-authorization-from-url")
async def run_behavioral_authorization_from_url_endpoint(
    req: RunBehavioralAuthorizationFromURLRequest,
    _: bool = Depends(verify_sensitive_token),
):
    """Capture both registered persona windows sequentially and execute one plan.

    Every authorization and native-window precondition is checked before an
    orchestration receipt is reserved and before either browser is navigated.
    Once capture begins, the durable receipt prevents an identical click from
    silently repeating target traffic after any terminal outcome.
    """
    if req.witness_only:
        return await _run_cross_principal_witness_only(req)
    import asyncio
    import os

    from core.behavior.active import (
        ControlledExecutionDenied,
        validate_controlled_capture_context,
    )
    from core.behavior.receipts import (
        ABORTED,
        COMPLETED,
        BehavioralReceiptStore,
        ReceiptStoreError,
        redacted_behavioral_execution_denial_response,
        redacted_outcome,
        redacted_receipt_context,
        request_fingerprint,
    )
    from core.behavior.boundary import FreshOwnedBoundaryConfig
    from core.behavior.omission_confirmation import (
        FRESH_OMISSION_CONFIRMATION_WORKFLOW,
        FreshOmissionConfirmationConfig,
    )
    from core.behavior.omission_boundary import FRESH_OMISSION_WORKFLOW
    from core.behavior.interaction_boundary import (
        INTERACTION_ACQUISITION_WORKFLOW,
        InteractionAcquisitionConfig,
    )
    from core.behavior.interaction_render import (
        INTERACTION_RENDER_WORKFLOW,
        InteractionRenderConfig,
    )
    from core.behavior.interaction_second_transition import (
        INTERACTION_SECOND_TRANSITION_WORKFLOW,
        InteractionSecondTransitionConfig,
    )
    from core.behavior.interaction_adaptive import (
        INTERACTION_ADAPTIVE_WORKFLOW,
        InteractionAdaptiveConfig,
    )
    from core.behavior.runtime import CONTROLLED_SEQUENCE_WORKFLOW
    from core.behavior.continuation import (
        BoundedContinuationConfig,
        BoundedContinuationDenied,
    )
    from core.behavior.scheduler import PrimaryPlannerConfig
    from core.behavior.experiment_admission import (
        ProofExperimentAdmissionConfig,
        experiment_persona_ref,
    )
    from core.behavior.experiment_generalized_authorization import (
        GeneralizedAuthorizationExecutionConfig,
    )
    from core.behavior.prerequisite_admission import (
        GRAPH_BOUND_PREREQUISITE_WORKFLOW,
    )
    from core.behavior.prerequisite_execution import (
        GRAPH_BOUND_PREREQUISITE_EXECUTION_ENV,
        GraphBoundPrerequisiteExecutionConfig,
    )
    from core.behavior.prerequisite_execution_claim import (
        GRAPH_BOUND_EXECUTION_CLAIM_ENV,
        GraphBoundExecutionClaimConfig,
    )
    from core.behavior.prerequisite_provisioning import (
        GRAPH_BOUND_FRESH_WORLD_PROVISIONING_ENV,
    )
    from core.behavior.role_effect_evaluation import (
        RoleProtectedEffectExecutionConfig,
    )
    from core.behavior.role_execution_claim import (
        RoleMonotonicityExecutionClaimConfig,
    )
    from core.behavior.role_membership_lifecycle import (
        RoleMembershipLifecycleConfig,
    )
    from core.behavior.role_monotonicity import ROLE_MONOTONICITY_WORKFLOW
    from core.behavior.role_monotonicity_one_click import (
        RoleMonotonicityOneClickConfig,
        RoleMonotonicityOneClickSpecification,
    )
    from core.behavior.capability_effect_one_click import (
        CAPABILITY_EFFECT_WORKFLOW,
        CapabilityEffectExecutionConfig,
        CapabilityEffectOneClickRun,
        CapabilityEffectOneClickSpecification,
    )
    from core.behavior.workflow_invariant_effect_one_click import (
        WorkflowEffectExecutionConfig,
        WorkflowEffectOneClickRun,
        WorkflowEffectOneClickSpecification,
    )
    from core.behavior.workflow_effect_evidence import WorkflowEffectEvidence
    from core.behavior.workflow_effect_promotion import (
        WorkflowEffectPromotionService,
    )
    from core.behavior.concurrency_invariant_effect_one_click import (
        ConcurrencyEffectExecutionConfig,
        ConcurrencyEffectOneClickRun,
        ConcurrencyEffectOneClickSpecification,
        disabled_concurrency_effect_thin_selection,
        parse_concurrency_effect_thin_body,
    )
    from core.behavior.capability_effect_promotion import (
        CapabilityEffectPromotionService,
    )
    from core.behavior.native_artifact_lineage import (
        prepare_native_ordered_artifact_leads,
    )
    from core.behavior.native_capture_store import (
        NativeCaptureStoreError,
        remember_native_ordered_capture,
    )
    from core.cortex.execution_policy import ExecutionPolicy
    from core.foundry.authorization import get_envelope
    from core.foundry.identity_adapter import (
        authorization_envelope_binding,
        stable_identity_source_ref,
    )
    from core.foundry.vault import PersonaVault
    from core.safety.proof_budget import ProofBudget
    from core.server.routers.driver import (
        CaptureConflict,
        DriverBridgeError,
        PersonaWindowUnavailable,
        capture_persona_pair,
        ensure_capture_available,
        validate_capture_url,
        validate_persona_windows,
    )

    try:
        target_url = validate_capture_url(req.target_url)
        target_origin, scope_filter = _behavioral_scope_filter(target_url)
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if req._scan_scope_filter is not None:
        from core.base.exceptions import ScopePolicyViolationError
        from core.net.egress import admit_egress

        origin_filter = scope_filter
        scan_filter = req._scan_scope_filter
        def scope_filter(url: str) -> bool:
            return origin_filter(url) and scan_filter(url)
        try:
            admit_egress(target_url, scope_filter)
        except ScopePolicyViolationError as exc:
            raise HTTPException(
                status_code=409, detail="scan_scope_denied_behavioral_capture"
            ) from exc

    role_specification = None
    if req.role_monotonicity is not None:
        try:
            role_specification = (
                RoleMonotonicityOneClickSpecification.from_mapping(
                    req.role_monotonicity,
                    target_origin=target_origin,
                )
            )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    role_profile_selected = role_specification is not None
    capability_effect_specification = None
    if req.capability_effect is not None:
        try:
            capability_effect_specification = (
                CapabilityEffectOneClickSpecification.from_mapping(
                    req.capability_effect,
                    target_origin=target_origin,
                )
            )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    capability_effect_profile_selected = (
        capability_effect_specification is not None
    )
    workflow_effect_specification = None
    if req.workflow_effect is not None:
        try:
            workflow_effect_specification = WorkflowEffectOneClickSpecification.from_mapping(
                req.workflow_effect, target_origin=target_origin
            )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    workflow_effect_profile_selected = workflow_effect_specification is not None
    concurrency_effect_specification = None
    concurrency_effect_thin_body = None
    if req.concurrency_effect is not None:
        try:
            if "binding" in req.concurrency_effect:
                concurrency_effect_specification = (
                    ConcurrencyEffectOneClickSpecification.from_mapping(
                        req.concurrency_effect, target_origin=target_origin
                    )
                )
            else:
                concurrency_effect_thin_body = parse_concurrency_effect_thin_body(
                    req.concurrency_effect, target_origin=target_origin
                )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    concurrency_effect_profile_selected = req.concurrency_effect is not None
    if role_profile_selected and capability_effect_profile_selected:
        raise HTTPException(
            status_code=409,
            detail=(
                "role monotonicity and capability effect profiles are mutually "
                "exclusive"
            ),
        )
    if workflow_effect_profile_selected and (
        role_profile_selected or capability_effect_profile_selected
    ):
        raise HTTPException(
            status_code=409,
            detail="active behavioral profiles are mutually exclusive",
        )
    if concurrency_effect_profile_selected and (
        role_profile_selected
        or capability_effect_profile_selected
        or workflow_effect_profile_selected
    ):
        raise HTTPException(
            status_code=409,
            detail="active behavioral profiles are mutually exclusive",
        )
    exclusive_profile_selected = (
        role_profile_selected
        or capability_effect_profile_selected
        or workflow_effect_profile_selected
        or concurrency_effect_profile_selected
    )
    capability_effect_config = CapabilityEffectExecutionConfig.from_environment()
    workflow_effect_config = WorkflowEffectExecutionConfig.from_environment()
    concurrency_effect_config = ConcurrencyEffectExecutionConfig.from_environment()
    if concurrency_effect_thin_body is not None and not all(
        (
            concurrency_effect_config.enabled,
            PrimaryPlannerConfig.from_environment().enabled,
            ProofExperimentAdmissionConfig.from_environment().enabled,
            GeneralizedAuthorizationExecutionConfig.from_environment().enabled,
        )
    ):
        disabled = disabled_concurrency_effect_thin_selection(
            concurrency_effect_thin_body, target_origin=target_origin
        )
        return {
            "status": "no_executable_candidate",
            "plan": {"selected_proposal_id": None},
            "execution": None,
            "finding": None,
            "finding_confirmed": False,
            "concurrency_invariant_effect_one_click": disabled.to_dict(),
            "promotion_authority": False,
            "finding_authority": False,
        }
    if concurrency_effect_specification is not None and concurrency_effect_config.enabled:
        selected_actors = concurrency_effect_specification.binding.capture.actor_refs
        if selected_actors != (
            experiment_persona_ref(req.source_persona_id),
            experiment_persona_ref(req.peer_persona_id),
        ):
            raise HTTPException(
                status_code=409, detail="concurrency_effect_owned_persona_mismatch"
            )

    if not PrimaryPlannerConfig.from_environment().enabled:
        raise HTTPException(
            status_code=409,
            detail=(
                "one-click behavioral execution requires "
                "SENTINELFORGE_BEHAVIOR_PRIMARY=1"
            ),
        )

    vault = PersonaVault()
    source_persona = vault.get_persona(req.source_persona_id)
    peer_persona = vault.get_persona(req.peer_persona_id)
    if source_persona is None or peer_persona is None:
        raise HTTPException(status_code=404, detail="one or both research personas were not found")
    envelope = get_envelope(req.envelope_id)
    if envelope is None:
        raise HTTPException(status_code=404, detail=f"envelope {req.envelope_id!r} not found")
    try:
        validate_controlled_capture_context(
            target_origin=target_origin,
            authorization=envelope,
            source_persona=source_persona,
            peer_persona=peer_persona,
        )
    except ControlledExecutionDenied as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    from core.behavior.val_owned_cleanup import (
        VAL_OWNED_CLEANUP_WORKFLOW,
        validate_val_owned_cleanup_origin,
    )

    val_owned_report_profile = (
        req._assessment_session_id is not None
        and urlsplit(target_origin).scheme == "https"
        and urlsplit(target_origin).hostname == "app.sentinel-lab.test"
        and urlsplit(target_origin).port in (None, 443, 8443)
        and VAL_OWNED_CLEANUP_WORKFLOW in envelope.allowed_workflows
    )
    if val_owned_report_profile:
        try:
            validate_val_owned_cleanup_origin(target_origin)
            envelope.authorize_action(
                target_origin=target_origin,
                workflow=VAL_OWNED_CLEANUP_WORKFLOW,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=409, detail="val_owned_cleanup_authorization_denied"
            ) from exc
    if capability_effect_profile_selected and capability_effect_config.enabled:
        try:
            envelope.authorize_action(
                target_origin=target_origin,
                workflow=CAPABILITY_EFFECT_WORKFLOW,
            )
        except Exception as exc:
            raise HTTPException(
                status_code=409,
                detail="capability_effect_authorization_denied",
            ) from exc
    if workflow_effect_profile_selected and workflow_effect_config.enabled:
        try:
            envelope.authorize_action(
                target_origin=target_origin,
                workflow="behavioral_workflow_effect",
            )
        except Exception as exc:
            raise HTTPException(
                status_code=409, detail="workflow_effect_authorization_denied"
            ) from exc
    if concurrency_effect_profile_selected and concurrency_effect_config.enabled:
        try:
            envelope.authorize_action(
                target_origin=target_origin,
                workflow="behavioral_concurrency_effect",
            )
        except Exception as exc:
            raise HTTPException(
                status_code=409, detail="concurrency_effect_authorization_denied"
            ) from exc
    if capability_effect_specification is not None and not (
        capability_effect_config.enabled
    ):
        disabled = CapabilityEffectOneClickRun.disabled(
            capability_effect_specification
        )
        return {
            "status": "no_executable_candidate",
            "plan": {"selected_proposal_id": None},
            "execution": None,
            "finding": None,
            "finding_confirmed": False,
            "capability_effect_one_click": disabled.to_dict(),
            "promotion_authority": False,
            "finding_authority": False,
        }
    if workflow_effect_specification is not None and not workflow_effect_config.enabled:
        disabled = WorkflowEffectOneClickRun.disabled(workflow_effect_specification)
        return {
            "status": "no_executable_candidate",
            "plan": {"selected_proposal_id": None},
            "execution": None,
            "finding": None,
            "finding_confirmed": False,
            "workflow_invariant_effect_one_click": disabled.to_dict(),
            "promotion_authority": False,
            "finding_authority": False,
        }
    if concurrency_effect_profile_selected and not concurrency_effect_config.enabled:
        disabled = (
            ConcurrencyEffectOneClickRun.disabled(concurrency_effect_specification)
            if concurrency_effect_specification is not None
            else disabled_concurrency_effect_thin_selection(
                concurrency_effect_thin_body, target_origin=target_origin
            )
        )
        return {
            "status": "no_executable_candidate",
            "plan": {"selected_proposal_id": None},
            "execution": None,
            "finding": None,
            "finding_confirmed": False,
            "concurrency_invariant_effect_one_click": disabled.to_dict(),
            "promotion_authority": False,
            "finding_authority": False,
        }
    # A supplied role or capability-effect specification selects one mutually
    # exclusive active profile before any window access. Ambient backends cannot
    # become prerequisites or authority for that capture.
    continuation_config = (
        BoundedContinuationConfig()
        if exclusive_profile_selected
        else BoundedContinuationConfig.from_environment()
    )
    try:
        continuation_config.authorize(envelope, target_origin=target_origin)
    except BoundedContinuationDenied as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    fresh_boundary_config = (
        FreshOwnedBoundaryConfig()
        if exclusive_profile_selected
        else FreshOwnedBoundaryConfig.from_environment()
    )
    omission_confirmation_config = (
        FreshOmissionConfirmationConfig()
        if exclusive_profile_selected
        else FreshOmissionConfirmationConfig.from_environment()
    )
    proof_experiment_admission_config = (
        ProofExperimentAdmissionConfig()
        if exclusive_profile_selected
        else ProofExperimentAdmissionConfig.from_environment()
    )
    generalized_authorization_execution_config = (
        GeneralizedAuthorizationExecutionConfig()
        if exclusive_profile_selected
        else GeneralizedAuthorizationExecutionConfig.from_environment()
    )
    graph_bound_claim_config = (
        GraphBoundExecutionClaimConfig()
        if exclusive_profile_selected
        else GraphBoundExecutionClaimConfig.from_environment()
    )
    graph_bound_execution_config = (
        GraphBoundPrerequisiteExecutionConfig()
        if exclusive_profile_selected
        else GraphBoundPrerequisiteExecutionConfig.from_environment()
    )
    graph_bound_claim_gate_enabled = (
        False
        if exclusive_profile_selected
        else os.environ.get(GRAPH_BOUND_EXECUTION_CLAIM_ENV, "").strip().lower()
        in {"1", "true", "yes", "on"}
    )
    graph_bound_provisioning_gate_enabled = (
        False
        if exclusive_profile_selected
        else os.environ.get(GRAPH_BOUND_FRESH_WORLD_PROVISIONING_ENV, "")
        .strip()
        .lower()
        in {"1", "true", "yes", "on"}
    )
    graph_bound_execution_gate_enabled = (
        False
        if exclusive_profile_selected
        else os.environ.get(GRAPH_BOUND_PREREQUISITE_EXECUTION_ENV, "")
        .strip()
        .lower()
        in {"1", "true", "yes", "on"}
    )
    role_one_click_config = RoleMonotonicityOneClickConfig.from_environment()
    role_claim_config = RoleMonotonicityExecutionClaimConfig.from_environment()
    role_lifecycle_config = RoleMembershipLifecycleConfig.from_environment()
    role_execution_config = RoleProtectedEffectExecutionConfig.from_environment()
    role_execution_active = all(
        (
            role_one_click_config.enabled,
            role_claim_config.enabled,
            role_lifecycle_config.enabled,
            role_execution_config.enabled,
        )
    )
    if (
        continuation_config.enabled
        and GRAPH_BOUND_PREREQUISITE_WORKFLOW in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "bounded continuation and graph-bound prerequisite execution "
                "are mutually exclusive"
            ),
        )
    if (
        role_specification is not None
        and continuation_config.enabled
        and ROLE_MONOTONICITY_WORKFLOW in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "bounded continuation and role monotonicity execution are "
                "mutually exclusive"
            ),
        )
    if (
        role_specification is not None
        and role_execution_active
        and ROLE_MONOTONICITY_WORKFLOW not in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "one-click role monotonicity authorization denied; missing "
                f"signed workflow: {ROLE_MONOTONICITY_WORKFLOW}"
            ),
        )
    # Keep independently enabled interaction settings out of either exact
    # profile so unrelated workflows cannot become accidental prerequisites.
    interaction_acquisition_config = (
        InteractionAcquisitionConfig()
        if exclusive_profile_selected
        else InteractionAcquisitionConfig.from_environment()
    )
    interaction_render_config = (
        InteractionRenderConfig()
        if exclusive_profile_selected
        else InteractionRenderConfig.from_environment()
    )
    interaction_second_config = (
        InteractionSecondTransitionConfig()
        if exclusive_profile_selected
        else InteractionSecondTransitionConfig.from_environment()
    )
    interaction_adaptive_config = (
        InteractionAdaptiveConfig()
        if exclusive_profile_selected
        else InteractionAdaptiveConfig.from_environment()
    )
    if (
        interaction_render_config.enabled
        and not interaction_acquisition_config.enabled
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "one-click interaction response observation requires "
                "SENTINELFORGE_BEHAVIOR_INTERACTION_ACQUISITION=1"
            ),
        )
    if interaction_second_config.enabled and not interaction_render_config.enabled:
        raise HTTPException(
            status_code=409,
            detail=(
                "one-click interaction second transition requires "
                "SENTINELFORGE_BEHAVIOR_INTERACTION_RENDER=1"
            ),
        )
    if (
        interaction_adaptive_config.enabled
        and not interaction_render_config.enabled
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "one-click adaptive interaction requires "
                "SENTINELFORGE_BEHAVIOR_INTERACTION_RENDER=1"
            ),
        )
    if (
        interaction_adaptive_config.enabled
        and interaction_second_config.enabled
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "one-click adaptive and fixed second interaction modes are "
                "mutually exclusive"
            ),
        )
    if (
        interaction_acquisition_config.enabled
        and INTERACTION_ACQUISITION_WORKFLOW not in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "one-click interaction acquisition authorization denied; "
                f"missing signed workflow: {INTERACTION_ACQUISITION_WORKFLOW}"
            ),
        )
    if (
        interaction_render_config.enabled
        and INTERACTION_RENDER_WORKFLOW not in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "one-click interaction response observation authorization "
                "denied; missing signed workflow: "
                f"{INTERACTION_RENDER_WORKFLOW}"
            ),
        )
    if (
        interaction_second_config.enabled
        and INTERACTION_SECOND_TRANSITION_WORKFLOW
        not in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "one-click interaction second transition authorization "
                "denied; missing signed workflow: "
                f"{INTERACTION_SECOND_TRANSITION_WORKFLOW}"
            ),
        )
    if (
        interaction_adaptive_config.enabled
        and INTERACTION_ADAPTIVE_WORKFLOW not in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "one-click adaptive interaction authorization denied; "
                "missing signed workflow: "
                f"{INTERACTION_ADAPTIVE_WORKFLOW}"
            ),
        )
    if omission_confirmation_config.enabled:
        missing_workflows = sorted(
            {
                CONTROLLED_SEQUENCE_WORKFLOW,
                FRESH_OMISSION_WORKFLOW,
                FRESH_OMISSION_CONFIRMATION_WORKFLOW,
            }
            - set(envelope.allowed_workflows)
        )
        if missing_workflows:
            raise HTTPException(
                status_code=409,
                detail=(
                    "one-click omission confirmation authorization denied; "
                    f"missing signed workflows: {', '.join(missing_workflows)}"
                ),
            )
    if (
        graph_bound_claim_config.enabled
        and graph_bound_execution_config.enabled
        and GRAPH_BOUND_PREREQUISITE_WORKFLOW
        not in envelope.allowed_workflows
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "one-click graph-bound prerequisite authorization denied; "
                f"missing signed workflow: {GRAPH_BOUND_PREREQUISITE_WORKFLOW}"
            ),
        )

    graph_bound_execution_active = (
        graph_bound_claim_gate_enabled
        and graph_bound_provisioning_gate_enabled
        and graph_bound_execution_gate_enabled
    )
    prior_source_records = None
    prior_peer_records = None
    if graph_bound_execution_active and req.prior_source_records is None:
        raise HTTPException(
            status_code=409,
            detail=(
                "graph-bound prerequisite execution requires an explicit "
                "prior paired capture"
            ),
        )
    if req.prior_source_records is not None:
        try:
            if (
                _behavioral_capture_bytes(
                    req.prior_source_records,
                    req.prior_peer_records or [],
                )
                > _MAX_BEHAVIORAL_CAPTURE_BYTES
            ):
                raise ValueError(
                    "prior paired capture exceeds the 16 MiB execution limit"
                )
            prior_source_records = _bounded_in_scope_records(
                req.prior_source_records,
                scope_filter,
            )
            prior_peer_records = _bounded_in_scope_records(
                req.prior_peer_records or [],
                scope_filter,
            )
            if not prior_source_records or not prior_peer_records:
                raise ValueError(
                    "prior paired captures have no in-scope records"
                )
        except (TypeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        fingerprint = request_fingerprint({
            "schema_version": 2,
            "mode": "behavioral_url_capture_orchestration",
            "execution_profile": {
                "primary": True,
                "interaction_acquisition": (
                    interaction_acquisition_config.enabled
                ),
                "interaction_render": interaction_render_config.enabled,
                "interaction_second_transition": (
                    interaction_second_config.enabled
                ),
                "interaction_adaptive": (
                    interaction_adaptive_config.enabled
                ),
                "fresh_owned_boundary": fresh_boundary_config.enabled,
                "fresh_omission_confirmation": (
                    omission_confirmation_config.enabled
                ),
                "bounded_continuation": continuation_config.enabled,
                "proof_experiment_admission": (
                    proof_experiment_admission_config.enabled
                ),
                "generalized_authorization_execution": (
                    generalized_authorization_execution_config.enabled
                ),
                "graph_bound_execution_claim": graph_bound_claim_gate_enabled,
                "graph_bound_fresh_world_provisioning": (
                    graph_bound_provisioning_gate_enabled
                ),
                "graph_bound_prerequisite_execution": (
                    graph_bound_execution_gate_enabled
                ),
                "role_monotonicity_one_click": role_one_click_config.enabled,
                "role_monotonicity_execution_claim": (
                    role_claim_config.enabled
                ),
                "role_membership_lifecycle": role_lifecycle_config.enabled,
                "role_protected_effect_execution": (
                    role_execution_config.enabled
                ),
                "capability_effect_execution": (
                    capability_effect_config.enabled
                ),
                "workflow_effect_execution": workflow_effect_config.enabled,
                "concurrency_effect_execution": concurrency_effect_config.enabled,
            },
            "target_url": target_url,
            "envelope_id": req.envelope_id,
            **({
                "val_owned_report_profile": {
                    "profile_version": 1,
                    "envelope_signature": envelope.attestation_signature,
                    "assessment_session_id": req._assessment_session_id,
                }
            } if val_owned_report_profile else {}),
            "source_persona_id": source_persona.persona_id,
            "peer_persona_id": peer_persona.persona_id,
            "role_specification_id": (
                role_specification.specification_id
                if role_specification is not None
                else None
            ),
            "capability_effect_specification_id": (
                capability_effect_specification.specification_id
                if capability_effect_specification is not None
                else None
            ),
            "workflow_effect_specification_id": (
                workflow_effect_specification.specification_id
                if workflow_effect_specification is not None
                else None
            ),
            "concurrency_effect_specification_id": (
                concurrency_effect_specification.specification_id
                if concurrency_effect_specification is not None
                else (
                    disabled_concurrency_effect_thin_selection(
                        concurrency_effect_thin_body, target_origin=target_origin
                    ).specification_id
                    if concurrency_effect_thin_body is not None
                    else None
                )
            ),
            "prior_capture_ref": (
                request_fingerprint(
                    {
                        "source_records": prior_source_records,
                        "peer_records": prior_peer_records,
                    }
                )
                if prior_source_records is not None
                else None
            ),
        })
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=400,
            detail="one-click request cannot be fingerprinted deterministically",
        ) from exc

    receipt_store = BehavioralReceiptStore()
    capability_effect_promotion_service = None
    workflow_effect_promotion_service = None
    capability_effect_intake_admission = None
    capability_effect_intake_id = None
    capability_effect_policy_snapshot = None
    if capability_effect_profile_selected:
        try:
            capability_effect_promotion_service = CapabilityEffectPromotionService(
                receipt_store=receipt_store,
            )
            capability_policy = ExecutionPolicy(
                "bounty_safe",
                scope_filter=scope_filter,
                budget=ProofBudget(
                    max_total_requests=6,
                    max_requests_per_endpoint=5,
                    max_cross_object_reads=0,
                    max_privilege_mutations=0,
                    max_creates=0,
                    allow_delete=False,
                    allow_real_user_data_access=False,
                ),
            )
            capability_effect_policy_snapshot = (
                _capability_execution_policy_snapshot(capability_policy.digest())
            )
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            raise HTTPException(
                status_code=503,
                detail=(
                    "capability evidence persistence unavailable; "
                    "capture refused"
                ),
            ) from exc
    if workflow_effect_profile_selected:
        try:
            workflow_effect_promotion_service = WorkflowEffectPromotionService(
                receipt_store=receipt_store,
            )
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            raise HTTPException(
                status_code=503,
                detail="workflow evidence persistence unavailable; capture refused",
            ) from exc

    def duplicate_response(receipt):
        if receipt.state == ABORTED and receipt.terminal_evidence is not None:
            raise HTTPException(
                status_code=409,
                detail=redacted_behavioral_execution_denial_response(
                    receipt,
                    reused=True,
                ),
            )
        if receipt.state == COMPLETED and receipt.outcome:
            cached = dict(receipt.outcome)
            cached["status"] = "already_executed"
            cached["orchestration_receipt"] = {
                "receipt_id": receipt.receipt_id,
                "state": receipt.state,
                "reused": True,
            }
            if (
                capability_effect_profile_selected
                and capability_effect_promotion_service is not None
            ):
                status_identifier = cached.get("source_receipt_id")
                if not isinstance(status_identifier, str):
                    status_identifier = stable_hash(
                        "capability_effect_intake",
                        {"outer_fingerprint": fingerprint},
                    )
                intake_status = capability_effect_promotion_service.status(
                    status_identifier
                )
                cached["assessment_session_id"] = (
                    intake_status.assessment_session_id
                )
                cached["capability_effect_promotion"] = intake_status.to_dict()
            if (
                workflow_effect_profile_selected
                and workflow_effect_promotion_service is not None
            ):
                if "workflow_effect_evidence" not in cached:
                    if req._assessment_session_id is not None:
                        raise HTTPException(
                            status_code=409,
                            detail="workflow_effect_session_unbound",
                        )
                else:
                    try:
                        evidence = WorkflowEffectEvidence.from_mapping(
                            cached["workflow_effect_evidence"]
                        )
                        if (
                            req._assessment_session_id is not None
                            and evidence.assessment_session_id
                            != req._assessment_session_id
                        ):
                            raise HTTPException(
                                status_code=409,
                                detail="workflow_effect_assessment_session_mismatch",
                            )
                        status = workflow_effect_promotion_service.status(
                            evidence.source_receipt_id
                        )
                        if (
                            status.source_receipt_id != evidence.source_receipt_id
                            or status.assessment_session_id
                            != evidence.assessment_session_id
                            or status.evidence_classification
                            in {"invalid", "unavailable", "legacy_unavailable"}
                        ):
                            raise ValueError("workflow source receipt is invalid")
                    except HTTPException:
                        raise
                    except (OSError, RuntimeError, TypeError, ValueError) as exc:
                        raise HTTPException(
                            status_code=503,
                            detail="workflow evidence unavailable; retry refused",
                        ) from exc
                    cached["assessment_session_id"] = status.assessment_session_id
                    cached["workflow_effect_promotion"] = status.to_dict()
            return cached
        raise HTTPException(
            status_code=409,
            detail=(
                "identical one-click execution is already reserved or terminal "
                f"(receipt={receipt.receipt_id}, state={receipt.state})"
            ),
        )

    try:
        existing = receipt_store.load(fingerprint)
    except (OSError, ReceiptStoreError) as exc:
        raise HTTPException(
            status_code=503,
            detail="behavioral receipt store unavailable; capture refused",
        ) from exc
    if existing is not None:
        return duplicate_response(existing)

    try:
        ensure_capture_available()
        await validate_persona_windows(
            (source_persona.persona_id, peer_persona.persona_id)
        )
        ensure_capture_available()
    except CaptureConflict as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except PersonaWindowUnavailable as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (DriverBridgeError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    try:
        reservation = receipt_store.reserve(
            fingerprint,
            context=redacted_receipt_context(
                target_origin=target_origin,
                envelope_id=req.envelope_id,
                source_persona_id=source_persona.persona_id,
                peer_persona_id=peer_persona.persona_id,
            ),
        )
    except (OSError, ReceiptStoreError) as exc:
        raise HTTPException(
            status_code=503,
            detail="behavioral receipt store unavailable; capture refused",
        ) from exc
    if not reservation.created:
        return duplicate_response(reservation.receipt)
    reservation_token = reservation.reservation_token
    if reservation_token is None:
        raise HTTPException(
            status_code=503,
            detail="behavioral receipt reservation token unavailable; capture refused",
        )

    def abort_receipt(reason: str, *, terminal_evidence=None):
        try:
            return receipt_store.abort(
                fingerprint,
                reservation_token=reservation_token,
                reason=reason,
                terminal_evidence=terminal_evidence,
            )
        except (OSError, ReceiptStoreError):
            logger.exception("failed to terminate one-click behavioral receipt")
            return None

    if capability_effect_profile_selected:
        try:
            if (
                capability_effect_specification is None
                or capability_effect_promotion_service is None
                or capability_effect_policy_snapshot is None
            ):
                raise ValueError("capability intake admission is unavailable")
            envelope_id, envelope_ref = authorization_envelope_binding(
                envelope,
                target_origin=target_origin,
            )
            capability_effect_intake_id = stable_hash(
                "capability_effect_intake",
                {"outer_fingerprint": fingerprint},
            )
            capability_effect_intake_admission = (
                capability_effect_promotion_service.reserve_execution(
                    intake_id=capability_effect_intake_id,
                    target_origin=target_origin,
                    authorization_envelope_id=envelope_id,
                    authorization_envelope_ref=envelope_ref,
                    persona_id=source_persona.persona_id,
                    persona_source_ref=stable_identity_source_ref(
                        "persona_vault",
                        {
                            "persona_id": source_persona.persona_id,
                            "created_at": source_persona.created_at,
                        },
                    ),
                    specification=capability_effect_specification.to_dict(),
                    execution_policy=capability_effect_policy_snapshot,
                    requested_session_id=req._assessment_session_id,
                )
            )
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            abort_receipt("capability_evidence_admission_failed")
            raise HTTPException(
                status_code=503,
                detail=(
                    "capability evidence admission unavailable; capture refused"
                ),
            ) from exc

    val_owned_cleanup_result = None
    partial_val_captures = []
    partial_val_capture_failed = False
    try:
        try:
            source_capture, peer_capture, script_urls = await capture_persona_pair(
                target_url=target_url,
                source_persona_id=source_persona.persona_id,
                peer_persona_id=peer_persona.persona_id,
                bind_native_sessions=True,
                **({"on_artifact": partial_val_captures.append}
                   if val_owned_report_profile else {}),
            )
        except (Exception, asyncio.CancelledError):
            if val_owned_report_profile:
                partial_val_capture_failed = True
                from core.behavior.val_owned_cleanup import (
                    cleanup_val_owned_capture_pair,
                    cleanup_val_owned_partial_capture,
                )

                try:
                    if len(partial_val_captures) == 1:
                        partial_result = await cleanup_val_owned_partial_capture(
                            target_origin=target_origin,
                            authorization=envelope,
                            scope_filter=scope_filter,
                            capture=partial_val_captures[0],
                            persona=(
                                source_persona
                                if partial_val_captures[0].persona_id
                                == source_persona.persona_id
                                else peer_persona
                            ),
                        )
                        logger.warning(
                            "VAL paired capture failed; known document absent=%s; "
                            "orphan state remains uncertain",
                            partial_result.known_document_absent,
                        )
                    elif len(partial_val_captures) == 2:
                        partial_pair_result = await cleanup_val_owned_capture_pair(
                            target_origin=target_origin,
                            authorization=envelope,
                            scope_filter=scope_filter,
                            source_capture=partial_val_captures[0],
                            peer_capture=partial_val_captures[1],
                            source_persona=source_persona,
                            peer_persona=peer_persona,
                        )
                        logger.warning(
                            "VAL paired capture failed; two known documents "
                            "cleaned=%s; orphan state remains uncertain",
                            partial_pair_result.verified,
                        )
                    else:
                        logger.warning(
                            "VAL paired capture failed without complete document "
                            "lineage; orphan state remains uncertain"
                        )
                except Exception:
                    logger.exception(
                        "VAL partial capture cleanup could not be verified"
                    )
            raise
        native_artifact_analysis = prepare_native_ordered_artifact_leads(
            source_capture.records,
            peer_capture.records,
            source_persona_id=source_persona.persona_id,
            peer_persona_id=peer_persona.persona_id,
            source_capture_persona_id=source_capture.persona_id,
            peer_capture_persona_id=peer_capture.persona_id,
            source_limit_reached=source_capture.limit_reached,
            peer_limit_reached=peer_capture.limit_reached,
            scope_filter=scope_filter,
        )
        native_artifact_lineage = native_artifact_analysis.summary
        inner_request = RunBehavioralAuthorizationRequest(
                target_origin=target_origin,
                envelope_id=req.envelope_id,
                source_persona_id=source_persona.persona_id,
                peer_persona_id=peer_persona.persona_id,
                source_records=list(source_capture.records),
                peer_records=list(peer_capture.records),
                prior_source_records=prior_source_records,
                prior_peer_records=prior_peer_records,
                script_urls=list(script_urls),
                source_controls=list(source_capture.controls),
                peer_controls=list(peer_capture.controls),
                interaction_page_url=source_capture.page_url or target_url,
                role_monotonicity=(
                    role_specification.private_payload()
                    if role_specification is not None
                    else None
                ),
                capability_effect=(
                    req.capability_effect
                    if capability_effect_specification is not None
                    else None
                ),
                workflow_effect=(
                    req.workflow_effect
                    if workflow_effect_specification is not None
                    else None
                ),
                concurrency_effect=(
                    req.concurrency_effect
                    if concurrency_effect_profile_selected
                    else None
                ),
            )
        if capability_effect_intake_admission is not None:
            inner_request._assessment_session_id = (
                capability_effect_intake_admission.session_id
            )
            inner_request._capability_intake_id = capability_effect_intake_id
        elif req._assessment_session_id is not None:
            inner_request._assessment_session_id = req._assessment_session_id
        inner_request._require_independent_witness = val_owned_report_profile
        if val_owned_report_profile:
            inner_request._native_session_ids = {
                source_persona.persona_id: source_capture.session_id,
                peer_persona.persona_id: peer_capture.session_id,
            }
        inner_request._scan_scope_filter = req._scan_scope_filter
        try:
            response = await run_behavioral_authorization_endpoint(
                inner_request,
                _=True,
            )
        finally:
            if val_owned_report_profile:
                from core.behavior.val_owned_cleanup import (
                    cleanup_val_owned_capture_pair,
                )

                try:
                    val_owned_cleanup_result = await cleanup_val_owned_capture_pair(
                        target_origin=target_origin,
                        authorization=envelope,
                        scope_filter=scope_filter,
                        source_capture=source_capture,
                        peer_capture=peer_capture,
                        source_persona=source_persona,
                        peer_persona=peer_persona,
                    )
                except Exception:
                    logger.exception("VAL owned capture cleanup could not be verified")
    except asyncio.CancelledError:
        abort_receipt(
            "val_owned_capture_incomplete_orphan_possible"
            if partial_val_capture_failed else "capture_orchestration_cancelled"
        )
        raise
    except HTTPException as exc:
        detail = exc.detail
        if (
            exc.status_code == 409
            and isinstance(detail, dict)
            and detail.get("schema_version") == 1
            and detail.get("kind")
            in {
                "graph_bound_prerequisite_execution_denial",
                "role_protected_effect_execution_denial",
            }
            and detail.get("status") == "denied"
            and isinstance(detail.get("denial"), dict)
        ):
            terminal_receipt = abort_receipt(
                "controlled_execution_denied",
                terminal_evidence=detail["denial"],
            )
            if terminal_receipt is None:
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "behavioral denial capture receipt "
                        "terminalization failed"
                    ),
                ) from exc
            try:
                denial_response = (
                    redacted_behavioral_execution_denial_response(
                        terminal_receipt,
                        reused=False,
                    )
                )
            except (TypeError, ReceiptStoreError) as receipt_exc:
                logger.exception(
                    "failed to render persisted behavioral denial evidence"
                )
                raise HTTPException(
                    status_code=503,
                    detail="behavioral denial capture receipt is invalid",
                ) from receipt_exc
            raise HTTPException(
                status_code=409,
                detail=denial_response,
            ) from exc
        abort_receipt(
            "val_owned_capture_incomplete_orphan_possible"
            if partial_val_capture_failed else "behavioral_run_rejected"
        )
        raise
    except (CaptureConflict, PersonaWindowUnavailable) as exc:
        abort_receipt(
            "val_owned_capture_incomplete_orphan_possible"
            if partial_val_capture_failed else "capture_unavailable"
        )
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (DriverBridgeError, OSError, RuntimeError) as exc:
        abort_receipt(
            "val_owned_capture_incomplete_orphan_possible"
            if partial_val_capture_failed else "capture_orchestration_failed"
        )
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        abort_receipt(
            "val_owned_capture_incomplete_orphan_possible"
            if partial_val_capture_failed else "capture_orchestration_failed"
        )
        logger.exception("unexpected one-click behavioral orchestration failure")
        raise HTTPException(
            status_code=500,
            detail="one-click behavioral orchestration failed",
        ) from exc

    response["native_artifact_lineage"] = native_artifact_lineage
    if val_owned_cleanup_result is not None:
        response["val_owned_cleanup"] = val_owned_cleanup_result.to_dict()
    if (
        val_owned_report_profile
        and val_owned_cleanup_result is not None
        and val_owned_cleanup_result.verified
        and val_owned_cleanup_result.account_binding_verified
        and not val_owned_cleanup_result.orphaned_owned_state_possible
        and response.get("status") == "completed"
    ):
        from core.reporting.bola_attestation import (
            BolaEvidenceAttestation,
            bola_finding_claim_sha256,
        )

        execution = response.get("execution")
        plan = response.get("plan")
        finding = response.get("finding")
        if (
            isinstance(execution, Mapping)
            and execution.get("status") == "completed"
            and execution.get("legacy_verdict") == "BOLA_CONFIRMED"
            and execution.get("finding_confirmed") is True
            and execution.get("independent_witness_sent") is True
            and execution.get("independent_witness_valid") is True
            and execution.get("requests_attempted") == 4
            and execution.get("requests_sent") == 4
            and isinstance(execution.get("provenance_root"), str)
            and isinstance(plan, Mapping)
            and isinstance(plan.get("selected_proposal_id"), str)
            and isinstance(finding, Mapping)
            and isinstance(finding.get("metadata"), Mapping)
            and finding["metadata"].get("vuln_class") == "bola"
            and finding["metadata"].get("sentinel_provenance_root")
            == execution.get("provenance_root")
        ):
            claim_sha256 = bola_finding_claim_sha256(finding)
            proof_ref = stable_hash("bola_proof_evidence", {
                "source_receipt_id": f"behavioral-{fingerprint}",
                "assessment_session_id": req._assessment_session_id,
                "provenance_root": execution["provenance_root"],
                "selected_proposal_id": plan.get("selected_proposal_id"),
                "finding_claim_sha256": claim_sha256,
                "source_session_ref": stable_hash(
                    "native_session", source_capture.session_id
                ),
                "peer_session_ref": stable_hash(
                    "native_session", peer_capture.session_id
                ),
                "requests_sent": 4,
                "independent_witness_valid": True,
            })
            response["bola_evidence_attestation"] = (
                BolaEvidenceAttestation(
                    schema_version=1,
                    kind="legacy_bola_receipt_attestation",
                    source_receipt_id=f"behavioral-{fingerprint}",
                    assessment_session_id=req._assessment_session_id,
                    provenance_root=execution["provenance_root"],
                    selected_proposal_id=plan["selected_proposal_id"],
                    finding_claim_sha256=claim_sha256,
                    proof_evidence_ref=proof_ref,
                    owner_baseline_verified=True,
                    cross_principal_private_marker_verified=True,
                    independent_witness_verified=True,
                    cleanup_evidence_ref=val_owned_cleanup_result.evidence_ref,
                    cleanup_verified=True,
                    orphaned_owned_state_possible=False,
                ).to_dict()
            )
    receiptable_response = dict(response)
    workflow_evidence = None
    if workflow_effect_profile_selected and "workflow_effect_evidence" in response:
        try:
            workflow_evidence = WorkflowEffectEvidence.from_mapping(
                response["workflow_effect_evidence"]
            )
            source_receipt = response.get("receipt")
            promotion = response.get("workflow_effect_promotion")
            if (
                not isinstance(source_receipt, Mapping)
                or source_receipt.get("receipt_id")
                != workflow_evidence.source_receipt_id
                or response.get("assessment_session_id")
                != workflow_evidence.assessment_session_id
                or (
                    req._assessment_session_id is not None
                    and workflow_evidence.assessment_session_id
                    != req._assessment_session_id
                )
                or not isinstance(promotion, Mapping)
                or promotion.get("schema_version") != 1
                or promotion.get("slice") != "R5E9f"
                or promotion.get("source_receipt_id")
                != workflow_evidence.source_receipt_id
                or promotion.get("assessment_session_id")
                != workflow_evidence.assessment_session_id
            ):
                raise ValueError("workflow source session does not correspond")
        except (TypeError, ValueError) as exc:
            abort_receipt("workflow_evidence_correspondence_failed")
            raise HTTPException(
                status_code=503,
                detail="workflow evidence correspondence failed; capture refused",
            ) from exc
    if receiptable_response.get("status") == "already_executed":
        execution = receiptable_response.get("execution")
        if workflow_evidence is not None:
            receiptable_response["status"] = workflow_evidence.oracle[
                "correspondence"
            ]
        elif isinstance(execution, dict) and execution.get("status") in {
            "completed",
            "aborted",
            "cleanup_failed",
        }:
            receiptable_response["status"] = execution["status"]
        elif (
            execution is None
            and receiptable_response.get("kind")
            == "fresh_omission_confirmation"
        ):
            error_code = receiptable_response.get("error_code")
            receiptable_response["status"] = (
                "completed"
                if error_code is None
                else (
                    "cleanup_failed"
                    if error_code
                    == "fresh_omission_confirmation_cleanup_failed"
                    else "aborted"
                )
            )
        elif (
            execution is None
            and receiptable_response.get("kind")
            == "graph_bound_prerequisite_execution"
            and receiptable_response.get("oracle_verdict")
            in {"confirmed", "refuted", "inconclusive"}
        ):
            receiptable_response["status"] = receiptable_response[
                "oracle_verdict"
            ]
        elif (
            execution is None
            and receiptable_response.get("kind")
            == "role_protected_effect_execution"
            and receiptable_response.get("oracle_verdict")
            in {
                "confirmed_active_escalation",
                "confirmed_revocation_survival",
                "refuted",
            }
        ):
            receiptable_response["status"] = receiptable_response[
                "oracle_verdict"
            ]
        elif execution is None:
            receiptable_response["status"] = "no_executable_candidate"
    try:
        projected_outcome = _concurrency_effect_receipt_projection(
            _workflow_effect_receipt_projection(
                _capability_effect_receipt_projection(receiptable_response),
                retain_authoritative_evidence=True,
            )
        )
        # The store validates the raw BOLA finding claim before discarding it.
        # Pre-redacting here would make that exact-claim check impossible.
        outcome_for_store = (
            projected_outcome
            if "bola_evidence_attestation" in projected_outcome
            else redacted_outcome(projected_outcome)
        )
        completed_receipt = receipt_store.complete(
            fingerprint,
            reservation_token=reservation_token,
            outcome=outcome_for_store,
        )
    except (OSError, ReceiptStoreError) as exc:
        raise HTTPException(
            status_code=503,
            detail=(
                "one-click execution completed but its durable receipt could not "
                "be finalized; identical retries remain blocked"
            ),
        ) from exc

    try:
        remember_native_ordered_capture(
            native_artifact_analysis,
            target_origin=target_origin,
            source_persona_id=source_persona.persona_id,
            peer_persona_id=peer_persona.persona_id,
            envelope_id=envelope.envelope_id,
            envelope_signature=envelope.attestation_signature,
            source_session_id=source_capture.session_id,
            peer_session_id=peer_capture.session_id,
        )
    except NativeCaptureStoreError:
        logger.warning("native ordered capture handoff unavailable")

    response["capture_pair"] = {
        "source": source_capture.summary(),
        "peer": peer_capture.summary(),
    }
    response["orchestration_receipt"] = {
        "receipt_id": completed_receipt.receipt_id,
        "state": completed_receipt.state,
        "reused": False,
    }
    return response


@router.post("/behavioral-derived-artifact-openapi-draft")
async def draft_derived_artifact_openapi_endpoint(
    req: DraftDerivedArtifactOpenAPIRequest,
    _: bool = Depends(verify_sensitive_token),
):
    """Draft routes from one exact native capture without target traffic."""

    from core.base.scope import canonical_origin
    from core.behavior.active import (
        ControlledExecutionDenied,
        validate_controlled_capture_context,
    )
    from core.behavior.affordances import ClientArtifact
    from core.behavior.derived_artifact_openapi import (
        DerivedArtifactOpenAPIDenied,
        compile_derived_artifact_openapi_draft,
    )
    from core.behavior.native_capture_store import (
        NativeCaptureStoreError,
        load_native_ordered_capture,
    )
    from core.foundry.authorization import get_envelope
    from core.foundry.vault import PersonaVault

    vault = PersonaVault()
    source_persona = vault.get_persona(req.source_persona_id)
    peer_persona = vault.get_persona(req.peer_persona_id)
    envelope = get_envelope(req.envelope_id)
    if source_persona is None or peer_persona is None or envelope is None:
        raise HTTPException(status_code=404, detail="capture context unavailable")
    try:
        target_origin = validate_controlled_capture_context(
            target_origin=req.target_origin,
            authorization=envelope,
            source_persona=source_persona,
            peer_persona=peer_persona,
        )
        captured = load_native_ordered_capture(
            req.capture_ref,
            expected_target_origin=target_origin,
            expected_source_persona_id=source_persona.persona_id,
            expected_peer_persona_id=peer_persona.persona_id,
            expected_envelope_id=envelope.envelope_id,
            expected_envelope_signature=envelope.attestation_signature,
        )
        ledger = captured.ledger()
        candidate = captured.select_candidate(req.candidate_id)
        if req.document_source_ref not in {
            item.source_ref for item in ledger.observations
        }:
            raise DerivedArtifactOpenAPIDenied("openapi_capture_source_unavailable")
        record = ledger._record(req.document_source_ref)
        document_url = record.get("url")
        document_text = record.get("response_body")
        if (
            record.get("method") != "GET"
            or type(record.get("response_status")) is not int
            or not 200 <= record["response_status"] < 300
            or not isinstance(document_url, str)
            or canonical_origin(document_url) != canonical_origin(target_origin)
            or not isinstance(document_text, str)
        ):
            raise DerivedArtifactOpenAPIDenied("openapi_capture_document_invalid")
        draft = compile_derived_artifact_openapi_draft(
            ClientArtifact(document_url, document_text, kind="openapi"),
            ledger,
            candidate,
            target_origin=target_origin,
            owner_persona_id=source_persona.persona_id,
            member_persona_id=peer_persona.persona_id,
            creation_source_ref=req.creation_source_ref,
            selected_operation_ids=req.selected_operation_ids,
        )
    except (
        ControlledExecutionDenied,
        NativeCaptureStoreError,
        DerivedArtifactOpenAPIDenied,
        ValueError,
    ) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return draft.to_dict()


@router.post("/behavioral-owned-read-proof")
async def run_owned_read_proof_endpoint(
    req: RunOwnedReadProofRequest,
    _: bool = Depends(verify_sensitive_token),
):
    """Execute one exact owned GET once, then replay its durable receipt."""

    from core.behavior.interaction_boundary import InteractionAcquisitionConfig
    from core.behavior.owned_read_proof import (
        OwnedReadProofDenied,
        execute_owned_read_proof,
    )
    from core.behavior.receipts import BehavioralReceiptStore
    from core.epistemic.cas import ContentAddressableStorage
    from core.foundry.authorization import AuthorizationDenied, get_envelope
    from core.foundry.vault import PersonaVault
    from core.server.routers.driver import (
        DriverBridgeError,
        capture_persona_interaction_snapshot,
        resolve_interaction_navigation,
    )
    from core.wraith.bola_replay import SNDReplayTransport

    persona = PersonaVault().get_persona(req.persona_id)
    if persona is None:
        raise HTTPException(status_code=404, detail="research persona was not found")
    envelope = get_envelope(req.envelope_id)
    if envelope is None:
        raise HTTPException(status_code=404, detail="authorization envelope was not found")
    try:
        result = await execute_owned_read_proof(
            proof_url=req.proof_url,
            envelope=envelope,
            persona_id=persona.persona_id,
            snapshot=capture_persona_interaction_snapshot,
            resolve_navigation=resolve_interaction_navigation,
            transport=SNDReplayTransport(scope_filter=envelope.authorizes_origin),
            store_artifact=ContentAddressableStorage().store,
            receipt_store=BehavioralReceiptStore(),
            acquisition_config=InteractionAcquisitionConfig.from_environment(),
        )
    except AuthorizationDenied as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except DriverBridgeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except OwnedReadProofDenied as exc:
        raise HTTPException(
            status_code=503 if exc.target_request_possible else 409,
            detail=str(exc),
        ) from exc
    return result.to_dict()


@router.post("/behavioral-owned-state-transition-proof")
async def run_owned_state_transition_proof_endpoint(
    req: RunOwnedStateTransitionProofRequest,
    _: bool = Depends(verify_sensitive_token),
):
    """Execute one signed, rehearsed lifecycle omission proof exactly once."""

    from core.behavior.receipts import BehavioralReceiptStore
    from core.behavior.state_transition_proof import (
        OwnedStateTransitionDenied,
        StateTransitionContract,
        execute_owned_state_transition_proof,
    )
    from core.epistemic.cas import ContentAddressableStorage
    from core.foundry.authorization import AuthorizationDenied, get_envelope
    from core.foundry.vault import PersonaVault
    from core.wraith.bola_replay import SNDReplayTransport

    persona = PersonaVault().get_persona(req.persona_id)
    if persona is None:
        raise HTTPException(status_code=404, detail="research persona was not found")
    envelope = get_envelope(req.envelope_id)
    if envelope is None:
        raise HTTPException(status_code=404, detail="authorization envelope was not found")
    try:
        contract = StateTransitionContract(
            initial_state=req.initial_state,
            prerequisite_action=req.prerequisite_action,
            prerequisite_state=req.prerequisite_state,
            terminal_action=req.terminal_action,
            terminal_state=req.terminal_state,
            cleanup_action=req.cleanup_action,
        )
        result = await execute_owned_state_transition_proof(
            collection_url=req.collection_url,
            contract=contract,
            envelope=envelope,
            persona_id=persona.persona_id,
            transport=SNDReplayTransport(scope_filter=envelope.authorizes_origin),
            store_artifact=ContentAddressableStorage().store,
            receipt_store=BehavioralReceiptStore(),
        )
    except AuthorizationDenied as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except OwnedStateTransitionDenied as exc:
        raise HTTPException(
            status_code=503 if exc.target_request_possible else 409,
            detail=str(exc),
        ) from exc
    return result.to_dict()


def _review_krisp_stage_signup(req: StartSignupRequest) -> tuple[Any, str]:
    """Reuse the exact signed two-origin gate before signup or read-only preflight."""

    from core.bounty.h1_active_admission import (
        H1ActiveAdmissionError,
        fetch_h1_active_snapshot,
    )
    from core.bounty.h1_client import HackerOneClient
    from core.foundry.authorization import get_envelope
    from core.foundry.h1_staged_signup import is_reviewed_h1_signup_recipe
    from core.foundry.krisp_stage_recipe import (
        API_ORIGIN, API_SIGNUP_URLS, AUTHORIZED_ORIGINS, ORIGIN,
        SERVICE_HANDLE, SIGNUP_URL, is_reviewed_krisp_stage_signup_recipe,
    )
    from core.foundry.recipe import StepKind
    from core.foundry.recipe_store import load_recipe
    from core.foundry.vault import PersonaVault

    envelope = get_envelope(req.envelope_id)
    recipe = load_recipe(req.recipe_id)
    persona = PersonaVault().get_persona(req.persona_id)
    h1_client = HackerOneClient()
    try:
        credential_username = h1_client.credential_username()
    except ValueError as exc:
        raise HTTPException(
            status_code=409, detail="krisp_stage_h1_credential_unavailable"
        ) from exc
    if (
        recipe is None
        or persona is None
        or envelope is None
        or envelope.target_handle != "krisp"
        or envelope.researcher_identity != credential_username
        or envelope.authorized_origins != list(AUTHORIZED_ORIGINS)
        or envelope.allowed_workflows != [SERVICE_HANDLE]
        or envelope.signup_recipe_ids_by_origin.get(ORIGIN) != req.recipe_id
        or envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or req.persona_id not in envelope.signup_persona_ids_by_origin.get(ORIGIN, [])
        or not persona.email.strip().lower().endswith("@wearehackerone.com")
    ):
        raise HTTPException(status_code=409, detail="krisp_stage_signup_binding_invalid")
    try:
        current = fetch_h1_active_snapshot(
            h1_client, handle="krisp", target_url=SIGNUP_URL,
        )
        admission = current.admit(envelope)
        api_current = fetch_h1_active_snapshot(
            h1_client, handle="krisp", target_url=API_SIGNUP_URLS[0],
        )
        api_admission = api_current.admit(envelope)
    except (H1ActiveAdmissionError, ValueError) as exc:
        raise HTTPException(
            status_code=409, detail="krisp_stage_h1_admission_unavailable"
        ) from exc
    if (
        not is_reviewed_krisp_stage_signup_recipe(
            recipe, current.required_basis_marker,
            api_review_marker=api_current.required_basis_marker,
            credential_username=credential_username,
        )
        or api_current.target_origin != API_ORIGIN
        or api_current.target_url != API_SIGNUP_URLS[0]
        or not is_reviewed_h1_signup_recipe(
            recipe, persona, envelope, current.required_basis_marker,
            credential_username=credential_username,
        )
        or not all(
            admission.allows(step.url)
            for step in recipe.steps
            if step.kind is StepKind.NAVIGATE and step.url is not None
        )
        or not all(api_admission.allows(url) for url in API_SIGNUP_URLS)
    ):
        raise HTTPException(status_code=409, detail="krisp_stage_signup_recipe_unreviewed")
    return (recipe, persona, envelope, current.required_basis_marker), credential_username


def _redacted_krisp_recaptcha_probe(raw: Any) -> dict[str, Any]:
    """Keep only phase outcomes and Google reCAPTCHA origin/path evidence."""

    if not isinstance(raw, dict):
        raise ValueError("Krisp challenge probe result is unavailable")
    phase_map = {
        "loader": {"loaded": "loaded", "error": "failed", "pending": "timed_out"},
        "ready": {
            "ready": "ready", "error": "failed", "unavailable": "failed",
            "unobserved": "unobserved",
        },
        "execute": {
            "resolved": "resolved", "rejected": "failed", "error": "failed",
            "unavailable": "failed", "pending": "timed_out",
            "unobserved": "unobserved",
        },
    }
    result: dict[str, Any] = {}
    for phase, choices in phase_map.items():
        value = raw.get(phase)
        if not isinstance(value, str) or value not in choices:
            raise ValueError("Krisp challenge probe phase changed")
        result[phase] = choices[value]
    entries = raw.get("resources")
    if not isinstance(entries, list) or len(entries) > 32:
        raise ValueError("Krisp challenge probe resources changed")
    resources: list[dict[str, str]] = []
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"kind", "url"}:
            raise ValueError("Krisp challenge probe resource changed")
        kind, raw_url = entry["kind"], entry["url"]
        if kind not in {"script", "iframe", "performance"} or not isinstance(raw_url, str):
            raise ValueError("Krisp challenge probe resource changed")
        parsed = urlsplit(raw_url)
        if (
            parsed.scheme != "https"
            or parsed.hostname not in {"www.google.com", "recaptcha.google.com", "www.gstatic.com"}
            or parsed.port not in {None, 443}
            or parsed.username is not None or parsed.password is not None
            or parsed.query or parsed.fragment
            or not parsed.path.startswith("/recaptcha/")
            or len(parsed.path) > 200
        ):
            raise ValueError("Krisp challenge probe resource changed")
        resource = {"kind": kind, "origin": f"https://{parsed.hostname}",
                    "path": parsed.path}
        if resource not in resources:
            resources.append(resource)
    result["resources"] = resources[:32]
    return result


@router.post("/signup/krisp-stage-recaptcha-probe")
async def krisp_stage_recaptcha_probe_endpoint(
    req: KrispStageRecaptchaProbeRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Run one signed, no-submit challenge dependency probe on staging."""

    import hashlib

    from core.bounty.h1_active_admission import fetch_h1_active_snapshot
    from core.bounty.h1_client import HackerOneClient
    from core.foundry.authorization import get_envelope
    from core.foundry.driver_native import GhostNativeDriver
    from core.foundry.krisp_challenge_probe_receipt import claim, finish, reserve
    from core.foundry.krisp_stage_recipe import (
        API_ORIGIN, API_SIGNUP_URLS, AUTHORIZED_ORIGINS,
        CHALLENGE_RESOURCE_PROFILE, ORIGIN, SIGNUP_URL,
        normalize_krisp_stage_wire_snapshot,
    )

    envelope = get_envelope(req.envelope_id)
    client = HackerOneClient()
    try:
        username = client.credential_username()
        site_key_marker = "krisp_stage_recaptcha_key_sha256:" + hashlib.sha256(
            req.site_key.encode("ascii")
        ).hexdigest()
        if (
            envelope is None or not envelope.is_approved()
            or envelope.target_handle != "krisp"
            or envelope.researcher_identity != username
            or envelope.authorized_origins != list(AUTHORIZED_ORIGINS)
            or envelope.allowed_workflows != ["krisp_staging_recaptcha_probe"]
            or envelope.max_accounts_per_service != 0
            or envelope.signup_persona_ids_by_origin
            or envelope.signup_recipe_ids_by_origin
            or envelope.signup_recipe_ids_by_origin_and_persona
            or envelope.h1_capture_urls_by_origin_and_persona
            or envelope.provisioned_persona_ids_by_origin
            or site_key_marker not in envelope.authorization_basis.split()
        ):
            raise ValueError("Krisp challenge probe authority changed")
        app = fetch_h1_active_snapshot(client, handle="krisp", target_url=SIGNUP_URL)
        api = fetch_h1_active_snapshot(
            client, handle="krisp", target_url=API_SIGNUP_URLS[0]
        )
        app_admission = app.admit(envelope)
        api_admission = api.admit(envelope)
        if (
            app.target_origin != ORIGIN or api.target_origin != API_ORIGIN
            or not app_admission.allows(SIGNUP_URL)
            or not all(api_admission.allows(url) for url in API_SIGNUP_URLS)
        ):
            raise ValueError("Krisp challenge probe target is not admitted")
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=409, detail="krisp_stage_recaptcha_probe_unreviewed"
        ) from exc

    try:
        reservation = reserve(
            envelope.envelope_id, app.required_basis_marker,
            api.required_basis_marker, SIGNUP_URL,
        )
    except (OSError, ValueError) as exc:
        raise HTTPException(
            status_code=409, detail="krisp_stage_recaptcha_probe_budget_used"
        ) from exc
    driver = None
    try:
        driver = await GhostNativeDriver.launch(headless=False)
        await driver.restrict_to_origins(
            list(AUTHORIZED_ORIGINS), lockdown_mode=True,
            challenge_resource_profile=CHALLENGE_RESOURCE_PROFILE,
        )
        await driver.start_krisp_signup_wire_diagnostic()
        driver.set_h1_research_username(username)
        fresh_envelope = get_envelope(req.envelope_id)
        if (
            fresh_envelope is None
            or not fresh_envelope.is_approved()
            or fresh_envelope.to_dict() != envelope.to_dict()
        ):
            raise ValueError("Krisp challenge probe envelope changed before navigation")
        fresh_app = fetch_h1_active_snapshot(
            client, handle="krisp", target_url=SIGNUP_URL
        )
        fresh_api = fetch_h1_active_snapshot(
            client, handle="krisp", target_url=API_SIGNUP_URLS[0]
        )
        if (
            fresh_app.required_basis_marker != app.required_basis_marker
            or fresh_api.required_basis_marker != api.required_basis_marker
            or fresh_app.target_origin != ORIGIN
            or fresh_api.target_origin != API_ORIGIN
            or not fresh_app.admit(fresh_envelope).allows(SIGNUP_URL)
            or not all(
                fresh_api.admit(fresh_envelope).allows(url)
                for url in API_SIGNUP_URLS
            )
        ):
            raise ValueError("Krisp challenge probe H1 review changed before navigation")
        claim(reservation, "navigation")
        await driver.navigate(SIGNUP_URL)
        await driver.wait_for(
            {"by": "css", "value": 'button[data-test-id="continueWithEmail"]'},
            15.0,
        )
        if await driver.current_url() != SIGNUP_URL:
            raise ValueError("Krisp challenge probe page changed")
        claim(reservation, "loader")
        claim(reservation, "execute")
        raw = await driver._send(
            "krisp_stage_recaptcha_probe", {"site_key": req.site_key},
            timeout=35.0,
        )
        result = _redacted_krisp_recaptcha_probe(raw)
        if await driver.current_url() != SIGNUP_URL:
            raise ValueError("Krisp challenge probe page changed")
        wire = normalize_krisp_stage_wire_snapshot(
            await driver.krisp_signup_wire_snapshot()
        )
        if wire["observation_state"] != "not_observed":
            raise ValueError("Krisp challenge probe observed a signup page API call")
        receipt = finish(reservation, result=result)
        return {
            "state": "completed", "result": receipt["result"],
            "receipt_id": receipt.get("receipt_id"),
            "signup_page_api_observation": "not_observed",
            "account_attempt_reserved": False,
        }
    except Exception as exc:
        try:
            finish(reservation, error="probe_failed")
        except (OSError, ValueError):
            logger.exception("Krisp challenge probe receipt finalization failed")
        raise HTTPException(
            status_code=409, detail="krisp_stage_recaptcha_probe_failed"
        ) from exc
    finally:
        if driver is not None:
            await driver.close()


@router.post("/signup/krisp-stage-preflight")
async def krisp_stage_signup_preflight_endpoint(
    req: StartSignupRequest,
    _: bool = Depends(verify_sensitive_token),
) -> dict[str, Any]:
    """Observe the reviewed staging form without credentials or a submit click."""

    from core.foundry.driver_native import GhostNativeDriver
    from core.foundry.krisp_stage_recipe import (
        AUTHORIZED_ORIGINS, CHALLENGE_RESOURCE_PROFILE, SIGNUP_URL,
        normalize_krisp_stage_wire_snapshot,
    )

    reviewed, researcher_username = _review_krisp_stage_signup(req)
    recipe = reviewed[0]
    driver = await GhostNativeDriver.launch(headless=False)
    try:
        await driver.restrict_to_origins(
            list(AUTHORIZED_ORIGINS), lockdown_mode=True,
            challenge_resource_profile=CHALLENGE_RESOURCE_PROFILE,
        )
        await driver.start_krisp_signup_wire_diagnostic()
        driver.set_h1_research_username(researcher_username)
        await driver.navigate(SIGNUP_URL)
        await driver.wait_for(recipe.steps[1].selector, 15.0)
        await driver.click(recipe.steps[1].selector)
        await driver.wait_for(recipe.steps[2].selector, 15.0)
        diagnostic = await driver._send("krisp_stage_signup_diagnostic")
        if (
            not isinstance(diagnostic, dict)
            or diagnostic.get("page_url") != SIGNUP_URL
            or await driver.current_url() != SIGNUP_URL
        ):
            raise ValueError("Krisp staging preflight page changed")
        errors = diagnostic.get("visible_error_markers")
        if not isinstance(errors, list) or not all(
            isinstance(marker, str) for marker in errors
        ):
            raise ValueError("Krisp staging diagnostic changed")
        wire = normalize_krisp_stage_wire_snapshot(
            await driver.krisp_signup_wire_snapshot()
        )
        if wire["observation_state"] != "not_observed":
            raise ValueError("Krisp staging preflight observed a signup POST")
        recaptcha_readiness = (
            "observed_failure" if any("ReCaptcha" in marker for marker in errors)
            else "observed_ready"
            if diagnostic.get("enterprise_execute_present") is True
            else "unobserved"
        )
        return {
            "page_preflight": (
                "observed_form" if diagnostic.get("email_field_visible") is True
                else "form_unavailable"
            ),
            "recaptcha_readiness": recaptcha_readiness,
            "diagnostic": diagnostic,
            "wire_hook_ready": wire["hook_ready"],
            "submitted": False,
            "attempt_reserved": False,
        }
    except Exception as exc:
        raise HTTPException(
            status_code=409, detail="krisp_stage_preflight_unavailable",
        ) from exc
    finally:
        await driver.close()


@router.post("/signup")
async def start_signup_endpoint(
    req: StartSignupRequest,
    _: bool = Depends(verify_sensitive_token),
):
    """Kick off a signup WITHIN an authorization envelope: launch a
    browser, replay the recipe with the persona, hand off anti-bot
    walls to the human via the challenge bus.

    The envelope is the precondition. If it doesn't authorize this
    target + workflow (or is missing / expired / unapproved), the
    request is refused (403) before any browser launches — judgment
    before execution.

    Returns immediately with a job id (the replay runs in the
    background). Poll /signup/{job_id}; challenges surface via
    GET /challenges and resolve via /challenges/{id}/resolve.
    """
    from core.foundry.authorization import AuthorizationDenied, get_envelope
    from core.foundry.krisp_stage_recipe import (
        ORIGIN as KRISP_STAGE_ORIGIN,
        touches_krisp_stage_signup,
    )
    from core.foundry.h1_staged_signup import (
        h1_signup_resource_manifest,
        is_reviewed_h1_signup_recipe,
        requires_h1_signup_review,
    )
    from core.foundry.recipe import StepKind
    from core.foundry.recipe_store import load_recipe
    from core.foundry.signup import get_orchestrator

    native_egress_origin = None
    reviewed_objects = None
    reviewed_h1_credential_username = None
    envelope = get_envelope(req.envelope_id)
    recipe = load_recipe(req.recipe_id)
    if (
        (
            envelope is not None
            and (
                envelope.target_handle == "krisp"
                or KRISP_STAGE_ORIGIN in envelope.authorized_origins
            )
        )
        or (recipe is not None and touches_krisp_stage_signup(recipe))
    ):
        reviewed_objects, reviewed_h1_credential_username = (
            _review_krisp_stage_signup(req)
        )
        native_egress_origin = KRISP_STAGE_ORIGIN
    elif requires_h1_signup_review(recipe, envelope):
        from core.bounty.h1_active_admission import (
            H1ActiveAdmissionError,
            fetch_h1_active_snapshot,
        )
        from core.bounty.h1_attribution import required_per_request_header
        from core.bounty.h1_client import HackerOneClient
        from core.bounty.h1_native_resources import native_resource_scope_url
        from core.foundry.vault import PersonaVault

        persona = PersonaVault().get_persona(req.persona_id)
        if (
            recipe is None
            or persona is None
            or envelope is None
            or not recipe.steps
            or recipe.steps[0].kind is not StepKind.NAVIGATE
            or not isinstance(recipe.steps[0].url, str)
        ):
            raise HTTPException(status_code=409, detail="h1_staged_signup_binding_invalid")
        try:
            h1_client = HackerOneClient()
            credential_username = h1_client.credential_username()
            current = fetch_h1_active_snapshot(
                h1_client, handle=envelope.target_handle,
                target_url=recipe.steps[0].url,
            )
            if required_per_request_header(
                current.program.policy, target_url=recipe.steps[0].url,
            ) is not None:
                raise HTTPException(
                    status_code=409,
                    detail="h1_native_per_request_attribution_unavailable",
                )
            admission = current.admit(envelope)
            resource_manifest = h1_signup_resource_manifest(
                recipe, current.required_basis_marker, envelope=envelope,
            )
            if resource_manifest is not None:
                from core.bounty.h1_native_resources import (
                    authorize_native_resource_manifest,
                )

                authorize_native_resource_manifest(resource_manifest, current, envelope)
        except (H1ActiveAdmissionError, ValueError) as exc:
            raise HTTPException(
                status_code=409, detail="h1_staged_signup_admission_unavailable"
            ) from exc
        if (
            not is_reviewed_h1_signup_recipe(
                recipe, persona, envelope, current.required_basis_marker,
                credential_username=credential_username,
            )
            or not all(
                admission.allows(native_resource_scope_url(step.url, resource_manifest))
                for step in recipe.steps
                if step.kind is StepKind.NAVIGATE and step.url is not None
            )
        ):
            raise HTTPException(status_code=409, detail="h1_staged_signup_recipe_unreviewed")
        native_egress_origin = current.target_origin
        reviewed_h1_credential_username = credential_username
        reviewed_objects = (
            recipe, persona, envelope, current.required_basis_marker,
        )

    orch = get_orchestrator()
    try:
        reviewed_kwargs = (
            {"reviewed_objects": reviewed_objects}
            if reviewed_objects is not None else {}
        )
        if reviewed_h1_credential_username is not None:
            reviewed_kwargs["h1_credential_username"] = reviewed_h1_credential_username
        job = await orch.start(
            req.recipe_id, req.persona_id, envelope_id=req.envelope_id,
            native_egress_origin=native_egress_origin,
            **reviewed_kwargs,
        )
    except AuthorizationDenied as e:
        raise HTTPException(status_code=403, detail=str(e))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return job.to_dict()


@router.get("/signup")
async def list_signup_jobs_endpoint(_: bool = Depends(verify_sensitive_token)):
    """List signup jobs (extracted secrets redacted)."""
    from core.foundry.signup import get_orchestrator

    orch = get_orchestrator()
    return [j.to_dict() for j in orch.list_jobs()]


@router.get("/signup/{job_id}")
async def get_signup_job_endpoint(
    job_id: str,
    _: bool = Depends(verify_sensitive_token),
):
    """One signup job's status. Extracted secrets redacted to
    length-only — the operator reads the actual token from the vault /
    a dedicated secure path, never the status listing."""
    from core.foundry.signup import get_orchestrator

    orch = get_orchestrator()
    job = orch.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"signup job {job_id!r} not found")
    return job.to_dict()
