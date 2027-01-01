"""Replay a reviewed Foundry login, then prove the existing account's identity.

Login recipes use the existing recipe format with ``provenance.purpose=login``.
They never produce a signup job or account-creation audit. Only the independent
provisioned-login verifier can promote their pending native window to a persona.
"""

from __future__ import annotations

import asyncio
import hmac
from typing import Any
from urllib.parse import urlsplit

from fastapi import HTTPException

from core.base.scope import canonical_origin
from core.behavior.normalize import stable_hash
from core.foundry.authorization import get_envelope
from core.foundry.challenges import get_challenge_bus
from core.foundry.driver_native import GhostNativeDriver
from core.foundry.recipe import SignupRecipe, StepKind
from core.foundry.recipe_store import load_recipe
from core.foundry.replay import RecipeReplayer
from core.server.routers import h1_provisioned_login as login
from core.server.routers.driver import close_pending_persona_window, close_retained_persona_window


_RECOVERY_LOCKS: dict[str, asyncio.Lock] = {}


def _refuse(reason: str) -> None:
    raise HTTPException(status_code=409, detail="h1_recorded_login_" + reason)


def _recipe(
    request: login.ProvisionedLoginReviewRequest, recipe_id: str,
) -> tuple[SignupRecipe, str]:
    recipe = load_recipe(recipe_id)
    if recipe is None:
        _refuse("recipe_unavailable")
    try:
        recipe.validate()
    except (TypeError, ValueError):
        _refuse("recipe_invalid")
    origin = canonical_origin(request.login_url)
    if (
        origin is None or origin.scheme != "https"
        or canonical_origin(recipe.origin) != origin
        or recipe.provenance.get("purpose") != "login"
        or not 3 <= len(recipe.steps) <= 100
        or recipe.steps[0].kind is not StepKind.NAVIGATE
        or recipe.steps[0].url != request.login_url
        or recipe.steps[-1].kind not in {StepKind.WAIT_FOR, StepKind.EXTRACT}
        or (recipe.steps[-1].kind is StepKind.EXTRACT
            and recipe.steps[-1].metadata.get("assert_persona_email") is not True)
    ):
        _refuse("recipe_context_invalid")
    has_identity_binding = False
    for step in recipe.steps:
        if step.metadata.get("account_creation_submit") or step.metadata.get("account_creation_boundary"):
            _refuse("recipe_creates_account")
        if not 0 < step.timeout_s <= 120:
            _refuse("recipe_timeout_invalid")
        if step.kind is StepKind.NAVIGATE:
            parts = urlsplit(step.url or "")
            if (
                canonical_origin(step.url or "") != origin
                or parts.username is not None or parts.password is not None
            ):
                _refuse("recipe_navigation_outside_origin")
        if step.kind is StepKind.FILL:
            binding = step.value_binding or ""
            if binding.startswith("generated:"):
                _refuse("recipe_generated_credentials")
            if binding.partition(":")[0] not in {"persona", "verification", "extracted"}:
                _refuse("recipe_literal_credentials")
            if binding in {"persona:email", "persona:username"}:
                has_identity_binding = True
            if step.semantic_key in {"email", "username", "password", "password_confirmation"}:
                if not binding.startswith("persona:"):
                    _refuse("recipe_literal_credentials")
    if not has_identity_binding:
        _refuse("recipe_identity_binding_missing")
    digest = stable_hash("h1_recorded_login_recipe_sha256", recipe.to_dict())
    return recipe, digest


async def review_recorded_login(
    request: login.ProvisionedLoginReviewRequest, *, login_recipe_id: str,
) -> dict[str, Any]:
    """Bind a login recipe to the existing current-policy login review."""

    _, digest = _recipe(request, login_recipe_id)
    reviewed = await login.review_provisioned_login(request, _=None)
    return {**reviewed, "login_recipe_id": login_recipe_id, "login_recipe_digest": digest}


def _authorized_recipe(
    request: login.ProvisionedLoginStartRequest, recipe_id: str, digest: str,
) -> SignupRecipe:
    recipe, current_digest = _recipe(request, recipe_id)
    envelope = get_envelope(request.envelope_id)
    if (
        not isinstance(digest, str) or not digest.isascii()
        or not hmac.compare_digest(current_digest, digest)
        or envelope is None or envelope.max_accounts_per_service != 0
        or digest not in envelope.authorization_basis.split()
    ):
        _refuse("recipe_authorization_changed")
    envelope.authorize_action(
        target_origin=canonical_origin(request.login_url).as_url(),
        workflow=login._WORKFLOW_PREFIX + request.review_ref,
    )
    return recipe


class _ReviewedLoginDriver:
    """Revalidate artifact, grant, current scope and page before credential actions."""

    def __init__(self, driver: GhostNativeDriver, request: login.ProvisionedLoginStartRequest,
                 recipe_id: str, digest: str, session: Any):
        self._driver = driver
        self._request = request
        self._recipe_id = recipe_id
        self._digest = digest
        self._session = session

    def _current(self) -> None:
        _authorized_recipe(self._request, self._recipe_id, self._digest)
        if login._session(self._session.session_ref) is not self._session:
            _refuse("session_changed")
        envelope = get_envelope(self._request.envelope_id)
        if envelope.attestation_signature != self._session.envelope_signature:
            _refuse("envelope_changed")

    async def _authorize(self, destination: str | None = None) -> None:
        self._current()
        context = await asyncio.to_thread(
            login._admission, self._request, envelope_id=self._request.envelope_id,
            expected_review_ref=self._request.review_ref,
        )
        binding = await login.persona_session_binding(self._session.pending_window_id)
        if (
            binding.session_id != self._session.native_session_id
            or getattr(binding, "native_resource_manifest_digest", None)
            != self._request.native_resource_manifest_digest
            or not context[-1].allows(binding.current_url)
            or (destination is not None and not context[-1].allows(destination))
        ):
            _refuse("window_or_scope_changed")
        self._current()

    async def navigate(self, url: str) -> None:
        await self._authorize(url)
        await self._driver.navigate(url)

    async def fill(self, selector: dict[str, str], value: str) -> None:
        await self._authorize()
        await self._driver.fill(selector, value)

    async def click(self, selector: dict[str, str]) -> None:
        await self._authorize()
        await self._driver.click(selector)

    async def wait_for(self, selector: dict[str, str], timeout_s: float) -> None:
        await self._authorize()
        await self._driver.wait_for(selector, timeout_s)

    async def extract(self, selector: dict[str, str], mode: str) -> str:
        await self._authorize()
        return await self._driver.extract(selector, mode)

    async def current_url(self) -> str:
        self._current()
        return await self._driver.current_url()


async def run_recorded_login(
    request: login.ProvisionedLoginStartRequest, *, login_recipe_id: str,
    login_recipe_digest: str,
) -> dict[str, Any]:
    """Recheck retained auth or replay once; never fall back to account creation."""
    lock = _RECOVERY_LOCKS.setdefault(request.persona_id, asyncio.Lock())
    async with lock:
        return await _run_recorded_login(
            request, login_recipe_id=login_recipe_id,
            login_recipe_digest=login_recipe_digest,
        )


async def _run_recorded_login(
    request: login.ProvisionedLoginStartRequest, *, login_recipe_id: str,
    login_recipe_digest: str,
) -> dict[str, Any]:

    recipe = _authorized_recipe(request, login_recipe_id, login_recipe_digest)
    if any(session.review.persona_id == request.persona_id
           and session.state == "login_cleanup_required" for session in login._SESSIONS.values()):
        _refuse("cleanup_required")
    request_review = login.ProvisionedLoginReviewRequest(**request.model_dump(
        exclude={"review_ref", "envelope_id"},
    ))
    for previous in tuple(login._SESSIONS.values()):
        if previous.state != "verified_pending_window" or previous.review != request_review:
            continue
        prior_envelope = get_envelope(previous.envelope_id)
        if (previous.review_ref != request.review_ref or prior_envelope is None
                or login_recipe_digest not in prior_envelope.authorization_basis.split()):
            _refuse("window_rekey_binding_changed")
        await asyncio.to_thread(
            login._admission, request, envelope_id=request.envelope_id,
            expected_review_ref=request.review_ref,
        )
        resumed = await login.retry_provisioned_login_rekey(
            login.ProvisionedLoginSessionRequest(session_ref=previous.session_ref), _=None,
        )
        if resumed["state"] != "verified":
            _refuse("window_rekey_unavailable")
    try:
        retained_binding = await login.persona_session_binding(request.persona_id)
    except login.PersonaWindowUnavailable:
        retained_binding = None
    if retained_binding is not None:
        retained = await login.review_retained_provisioned_login(
            request, expected_native_session_id=retained_binding.session_id,
        )
        try:
            _authorized_recipe(request, login_recipe_id, login_recipe_digest)
            verified = await login.verify_provisioned_login(
                login.ProvisionedLoginSessionRequest(session_ref=retained["session_ref"]), _=None,
            )
            _authorized_recipe(request, login_recipe_id, login_recipe_digest)
            current_session = login._session(retained["session_ref"])
            if get_envelope(request.envelope_id).attestation_signature != current_session.envelope_signature:
                _refuse("envelope_changed")
            return {**verified, "login_recipe_id": login_recipe_id,
                    "login_recipe_digest": login_recipe_digest}
        except HTTPException as exc:
            if exc.detail != "h1_provisioned_login_session_expired":
                raise
        # Only an explicit authenticated 401/403 justifies retirement. Wrong
        # identity, transport failures and changed scope leave the window intact.
        _authorized_recipe(request, login_recipe_id, login_recipe_digest)
        context = await asyncio.to_thread(
            login._admission, request, envelope_id=request.envelope_id,
            expected_review_ref=request.review_ref,
        )
        current = await login.persona_session_binding(request.persona_id)
        retained_session = login._session(retained["session_ref"])
        if (context[6].attestation_signature != retained_session.envelope_signature
                or current.session_id != retained_binding.session_id
                or not context[-1].allows(current.current_url)
                or getattr(current, "native_resource_manifest_digest", None)
                != request.native_resource_manifest_digest):
            _refuse("retirement_binding_changed")
        await close_retained_persona_window(request.persona_id, retained_binding.session_id)
        login._SESSIONS.pop(retained["session_ref"], None)
    started = await login.start_provisioned_login(request, _=None)
    session = login._session(started["session_ref"])
    try:
        driver = await GhostNativeDriver.from_pending_window(
            session.native_session_id, session.pending_window_id,
        )
        context = await asyncio.to_thread(
            login._admission, request, envelope_id=request.envelope_id,
            expected_review_ref=request.review_ref,
        )
        driver.set_h1_research_username(context[2])
        guarded = _ReviewedLoginDriver(
            driver, request, login_recipe_id, login_recipe_digest, session,
        )
        # start_provisioned_login already navigated and retained this exact window.
        replay_recipe = SignupRecipe.from_dict(recipe.to_dict())
        replay_recipe.steps = replay_recipe.steps[1:]
        outcome = await RecipeReplayer(guarded).run(
            replay_recipe, context[1], challenge_handler=get_challenge_bus().as_handler(),
            audit_account_creation=False,
        )
        if not outcome.succeeded:
            _refuse("replay_incomplete")
        await guarded._authorize()
        verified = await login.verify_provisioned_login(
            login.ProvisionedLoginSessionRequest(session_ref=session.session_ref), _=None,
        )
        _authorized_recipe(request, login_recipe_id, login_recipe_digest)
        if get_envelope(request.envelope_id).attestation_signature != session.envelope_signature:
            _refuse("envelope_changed")
        return {**verified, "login_recipe_id": login_recipe_id,
                "login_recipe_digest": login_recipe_digest}
    except BaseException:
        # A proved-but-not-rekeyed window is recoverable by the existing rekey
        # endpoint. Never destroy it or repeat its spent identity proof.
        if session.state not in {"verified", "verified_pending_window"}:
            session.state = "login_refused"
            try:
                await asyncio.shield(close_pending_persona_window(
                    session.pending_window_id, session.native_session_id,
                ))
            except (login.DriverUnavailable, login.PersonaWindowUnavailable, ValueError):
                session.state = "login_cleanup_required"
        raise
