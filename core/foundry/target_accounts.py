"""Durable references to a target's recorded Foundry account flows.

Profiles contain configuration, not credentials or permission to contact a target.
The account coordinator must obtain fresh HackerOne scope and signed authority
before using these exact recipe bindings.
"""
from __future__ import annotations

import json
import math
import os
import re
import tempfile
from dataclasses import asdict, dataclass, field, replace
from hashlib import sha256
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from core.base.scope import canonical_origin
from core.bounty.h1_native_resources import (
    exact_native_page_url,
    exact_native_resource_url,
    native_resource_manifest_digest,
    validate_native_resource_manifest,
)
from core.foundry import recipe_store
from core.foundry.authorization import AuthorizationEnvelope, get_envelope
from core.foundry.h1_staged_signup import h1_signup_recipe_review_token
from core.foundry.recipe import SignupRecipe, StepKind

_HANDLE = re.compile(r"[a-z0-9][a-z0-9_-]{0,127}\Z")
_REFERENCE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")


@dataclass
class TargetAccountProfile:
    program_handle: str
    origin: str
    login_recipe_id: str
    identity_url: str
    email_pointer: str
    authorization_envelope_id: str
    signup_recipe_id: str | None = None
    auth_mode: str = "cookie_only"
    native_resource_manifest: dict[str, Any] | None = None
    native_resource_manifest_digest: str | None = None
    provided_persona_ids: list[str] = field(default_factory=list)
    allow_signup: bool = False
    max_accounts: int = 2
    research_mode: str | None = None
    recorded_research: dict[str, Any] | None = None
    recipe_hashes: dict[str, str] = field(default_factory=dict)

    @property
    def profile_id(self) -> str:
        return _profile_key(self.program_handle, self.origin)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _profile_key(program_handle: str, origin: str) -> str:
    if type(program_handle) is not str or _HANDLE.fullmatch(program_handle) is None:
        raise ValueError("target_account_program_invalid")
    exact_native_resource_url(origin, origin_only=True)
    return sha256((program_handle + "\n" + origin).encode()).hexdigest()


def _store_dir() -> Path:
    root = os.environ.get("SENTINEL_DATA_DIR")
    return (Path(root) if root else Path.home() / ".sentinelforge") / "target_account_profiles"


def _load_exact_recipe(recipe_id: str, origin: str, *, login: bool) -> SignupRecipe:
    if type(recipe_id) is not str or _REFERENCE.fullmatch(recipe_id) is None:
        raise ValueError("target_account_recipe_id_invalid")
    # The ordinary loader selects the first matching id. A durable binding must
    # reject duplicate ids, including a malformed duplicate, rather than guess.
    paths = list(recipe_store._store_dir().glob(f"*-{recipe_id}.json"))
    if len(paths) != 1:
        raise ValueError("target_account_recipe_missing_or_ambiguous")
    try:
        recipe = SignupRecipe.from_dict(json.loads(paths[0].read_text()))
        recipe.validate()
        if recipe.recipe_id != recipe_id or recipe.origin != origin:
            raise ValueError("recipe binding differs")
        if recipe.steps[0].kind is not StepKind.NAVIGATE:
            raise ValueError("recipe must start with navigation")
        if login:
            if (recipe.provenance.get("purpose") != "login"
                    or recipe.steps[-1].kind is not StepKind.WAIT_FOR
                    or not 3 <= len(recipe.steps) <= 100
                    or not any(step.value_binding in {"persona:email", "persona:username"}
                               for step in recipe.steps)):
                raise ValueError("login recipe requires declared purpose and bounded identity flow")
            parts = urlsplit(recipe.steps[0].url)
            if parts.query or parts.fragment:
                raise ValueError("login URL cannot contain query or fragment")
        for step in recipe.steps:
            if type(step.metadata) is not dict:
                raise ValueError("invalid step metadata")
            if step.kind is StepKind.NAVIGATE:
                exact_native_page_url(step.url)
                if canonical_origin(step.url).as_url() != origin:
                    raise ValueError("recipe navigation differs from origin")
            if login and (
                "account_creation_submit" in step.metadata
                or not math.isfinite(step.timeout_s)
                or not 0 < step.timeout_s <= 120
                or (step.kind is StepKind.FILL and (step.value_binding or "").partition(":")[0]
                    not in {"persona", "verification", "extracted"})
            ):
                raise ValueError("login recipe creates account or credentials")
    except (ValueError, TypeError, KeyError, AttributeError, OSError) as exc:
        raise ValueError("target_account_recipe_invalid") from exc
    return recipe


def validate_target_account_authorization(profile: TargetAccountProfile) -> AuthorizationEnvelope:
    """Resolve approved, exact-origin parent authority without contacting a target."""
    _profile_key(profile.program_handle, profile.origin)
    if type(profile.allow_signup) is not bool or type(profile.max_accounts) is not int or not 1 <= profile.max_accounts <= 3:
        raise ValueError("target_account_budget_invalid")
    if (type(profile.authorization_envelope_id) is not str
            or re.fullmatch(r"[0-9a-f]{32}", profile.authorization_envelope_id) is None):
        raise ValueError("target_account_authorization_invalid")
    envelope = get_envelope(profile.authorization_envelope_id)
    if (envelope is None or not envelope.is_approved()
            or envelope.target_handle != profile.program_handle
            or envelope.authorized_origins != [profile.origin]
            or not envelope.permits_workflow("h1_account_acquisition")
            or not envelope.permits_workflow("behavioral_object_authorization")
            or envelope.max_accounts_per_service < profile.max_accounts):
        raise ValueError("target_account_authorization_invalid")
    if (
        envelope.signup_recipe_ids_by_origin_and_persona
        or envelope.h1_capture_urls_by_origin_and_persona
        or any(set(mapping) - {profile.origin} for mapping in (
            envelope.provisioned_persona_ids_by_origin,
            envelope.signup_persona_ids_by_origin,
            envelope.signup_recipe_ids_by_origin,
        ))
        or profile.allow_signup and envelope.signup_recipe_ids_by_origin
        and envelope.signup_recipe_ids_by_origin.get(profile.origin) != profile.signup_recipe_id
    ):
        raise ValueError("target_account_parent_constraints_incompatible")
    if envelope.provisioned_persona_ids_by_origin or envelope.signup_persona_ids_by_origin:
        bound = set(envelope.provisioned_persona_ids_by_origin.get(profile.origin, [])) | set(
            envelope.signup_persona_ids_by_origin.get(profile.origin, []),
        )
        if set(profile.provided_persona_ids) - bound:
            raise ValueError("target_account_personas_outside_parent")
    return envelope


def _validated(profile: TargetAccountProfile, *, bind_recipes: bool) -> TargetAccountProfile:
    parent = validate_target_account_authorization(profile)
    if profile.research_mode is not None and (
        type(profile.research_mode) is not str
        or profile.research_mode != "h1_derived_artifact_capture"
    ):
        raise ValueError("target_account_research_mode_invalid")
    recorded_research = profile.recorded_research
    if recorded_research is not None:
        from core.foundry.recorded_research import (
            RECORDED_RESEARCH_WORKFLOW, recorded_research_digest, validate_recorded_research,
        )
        if profile.research_mode != "h1_derived_artifact_capture":
            raise ValueError("target_account_recorded_research_mode_invalid")
        recorded_research = validate_recorded_research(
            recorded_research, program_handle=profile.program_handle, origin=profile.origin,
        )
        marker = recorded_research_digest(
            recorded_research, program_handle=profile.program_handle, origin=profile.origin,
        )
        if (not parent.permits_workflow(RECORDED_RESEARCH_WORKFLOW)
                or parent.authorization_basis.split().count(marker) != 1):
            raise ValueError("target_account_recorded_research_authorization_invalid")
    exact_native_page_url(profile.identity_url)
    identity_parts = urlsplit(profile.identity_url)
    if (canonical_origin(profile.identity_url).as_url() != profile.origin
            or identity_parts.query or identity_parts.fragment):
        raise ValueError("target_account_identity_origin_invalid")
    if (
        type(profile.email_pointer) is not str
        or not 2 <= len(profile.email_pointer) <= 256
        or not profile.email_pointer.startswith("/")
        or re.search(r"~(?![01])", profile.email_pointer)
        or any(ord(char) < 32 for char in profile.email_pointer)
    ):
        raise ValueError("target_account_email_pointer_invalid")
    if profile.auth_mode not in {"cookie_only", "airtable_hydration_cookie"}:
        raise ValueError("target_account_auth_mode_invalid")
    if profile.auth_mode == "airtable_hydration_cookie":
        from core.foundry.h1_airtable_research_identity import (
            AIRTABLE_RESEARCH_EMAIL_POINTER, airtable_research_identity_context,
        )
        if (not airtable_research_identity_context(origin=profile.origin,
                identity_url=profile.identity_url, handle=profile.program_handle)
                or profile.email_pointer != AIRTABLE_RESEARCH_EMAIL_POINTER):
            raise ValueError("target_account_auth_mode_origin_invalid")
    if (
        type(profile.provided_persona_ids) is not list
        or any(type(value) is not str or _REFERENCE.fullmatch(value) is None for value in profile.provided_persona_ids)
        or len(set(profile.provided_persona_ids)) != len(profile.provided_persona_ids)
        or len(profile.provided_persona_ids) > profile.max_accounts
    ):
        raise ValueError("target_account_personas_invalid")
    if profile.allow_signup and profile.signup_recipe_id is None:
        raise ValueError("target_account_signup_recipe_required")
    login = _load_exact_recipe(profile.login_recipe_id, profile.origin, login=True)
    hashes = {login.recipe_id: h1_signup_recipe_review_token(login)}
    if profile.signup_recipe_id is not None:
        if profile.signup_recipe_id == profile.login_recipe_id:
            raise ValueError("target_account_recipe_roles_overlap")
        signup = _load_exact_recipe(profile.signup_recipe_id, profile.origin, login=False)
        if sum(step.metadata.get("account_creation_submit") is True for step in signup.steps) != 1:
            raise ValueError("target_account_signup_submit_invalid")
        hashes[signup.recipe_id] = h1_signup_recipe_review_token(signup)
    if not bind_recipes and profile.recipe_hashes != hashes:
        raise ValueError("target_account_recipe_stale")
    if bind_recipes and profile.recipe_hashes and profile.recipe_hashes != hashes:
        raise ValueError("target_account_recipe_stale")
    manifest = profile.native_resource_manifest
    digest = profile.native_resource_manifest_digest
    if (manifest is None) != (digest is None):
        raise ValueError("target_account_resource_binding_incomplete")
    if manifest is not None:
        manifest = validate_native_resource_manifest(manifest, target_origin=profile.origin)
        if manifest["h1_program_handle"] != profile.program_handle or native_resource_manifest_digest(manifest) != digest:
            raise ValueError("target_account_resource_binding_invalid")
    return replace(profile, recipe_hashes=hashes, native_resource_manifest=manifest,
                   provided_persona_ids=list(profile.provided_persona_ids),
                   recorded_research=recorded_research)


def save_target_account_profile(profile: TargetAccountProfile) -> TargetAccountProfile:
    """Validate exact recorded flows and atomically store private configuration."""
    profile = _validated(profile, bind_recipes=True)
    directory = _store_dir()
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    path = directory / (profile.profile_id + ".json")
    fd, temporary = tempfile.mkstemp(prefix=".profile-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump({"schema_version": 1, **profile.to_dict()}, stream, sort_keys=True, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return profile


def _read_profile(path: Path) -> TargetAccountProfile:
    try:
        value = json.loads(path.read_text())
        if (type(value) is not dict or type(value.get("schema_version")) is not int
                or value.pop("schema_version", None) != 1):
            raise ValueError("unsupported profile")
        profile = TargetAccountProfile(**value)
        if path.name != profile.profile_id + ".json":
            raise ValueError("profile key differs")
        return _validated(profile, bind_recipes=False)
    except (ValueError, TypeError, KeyError, OSError) as exc:
        raise ValueError("target_account_profile_invalid_or_stale") from exc


def load_target_account_profile(program_handle: str, origin: str) -> TargetAccountProfile | None:
    path = _store_dir() / (_profile_key(program_handle, origin) + ".json")
    return _read_profile(path) if path.exists() else None


def list_target_account_profiles(*, origin: str | None = None) -> list[TargetAccountProfile]:
    profiles = []
    for path in sorted(_store_dir().glob("*.json")):
        if origin is not None:
            # This is only an index filter. A selected record still passes the
            # complete signature, filename, recipe and configuration checks.
            # A stale profile for another target must not disable this target.
            try:
                candidate = json.loads(path.read_text())
            except (OSError, ValueError):
                continue
            if not isinstance(candidate, dict) or candidate.get("origin") != origin:
                continue
        profiles.append(_read_profile(path))
    return profiles
