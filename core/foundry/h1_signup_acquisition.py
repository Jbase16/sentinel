"""Exact program-policy admission for SMTP2GO account acquisition.

The program names a registration landing page outside its structured scan
assets. This review permits one read of that page only; it never contributes
an HTTP scope rule to a scan, signup replay, or behavioral experiment.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from dataclasses import dataclass, field

from core.base.scope import ScopeRegistry
from core.bounty.h1_client import HackerOneClient, parse_to_registry
from core.bounty.h1_path_scope import H1PathScope, H1PathScopeError

from .authorization import AuthorizationEnvelope, _store_dir
from .vault import ResearchPersona


HANDLE = "smtp2go"
PRICING_URL = "https://www.smtp2go.com/pricing/"
ORIGIN = "https://www.smtp2go.com"
WORKFLOW = "smtp2go_account_acquisition_pricing_v1"
_POLICY_CLAUSE = (
    "**Free trial**: You may register up to two test accounts on the "
    "SMTP2GO website (https://www.smtp2go.com/pricing/). However, "
    "please make sure to use your Hacker Email Alias - "
    "[username]`@wearehackerone.com` and "
    "[username+test]`@wearehackerone.com` when creating accounts "
    "for our tracking purposes."
)
_USERNAME = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_ENVELOPE_ID = re.compile(r"[0-9a-f]{32}\Z")


class H1SignupAcquisitionError(ValueError):
    """Current policy or the exact signed acquisition binding refused work."""


@dataclass(frozen=True)
class H1SignupAcquisitionReview:
    researcher_username: str
    policy_digest: str
    scope_digest: str
    exclusions_digest: str
    review_digest: str

    @property
    def required_basis_marker(self) -> str:
        return f"h1_signup_acquisition_sha256:{self.review_digest}"

    @property
    def policy_basis_marker(self) -> str:
        return f"h1_program_sha256:{self.policy_digest}"

    @property
    def expected_aliases(self) -> tuple[str, str]:
        name = self.researcher_username
        return (
            f"{name}@wearehackerone.com",
            f"{name}+test@wearehackerone.com",
        )

    def admit(
        self, envelope: AuthorizationEnvelope,
        personas: tuple[ResearchPersona, ResearchPersona],
    ) -> "H1SignupAcquisitionAdmission":
        """Bind one exact page read to two owned aliases and signed judgment."""

        if (
            not isinstance(envelope, AuthorizationEnvelope)
            or not isinstance(personas, tuple)
            or len(personas) != 2
            or any(not isinstance(persona, ResearchPersona) for persona in personas)
            or personas[0].persona_id == personas[1].persona_id
            or tuple(persona.email for persona in personas) != self.expected_aliases
            or envelope.researcher_identity != self.researcher_username
            or envelope.target_handle != HANDLE
            or envelope.authorized_origins != [ORIGIN]
            or envelope.allowed_workflows != [WORKFLOW]
            or envelope.max_accounts_per_service != 2
            or envelope.provisioned_persona_ids_by_origin
            or envelope.signup_recipe_ids_by_origin
            or envelope.signup_recipe_ids_by_origin_and_persona
            or envelope.h1_capture_urls_by_origin_and_persona
            or envelope.signup_persona_ids_by_origin != {
                ORIGIN: [persona.persona_id for persona in personas]
            }
            or self.required_basis_marker not in envelope.authorization_basis.split()
            or self.policy_basis_marker not in envelope.authorization_basis.split()
            or not envelope.is_approved()
        ):
            raise H1SignupAcquisitionError("h1_signup_acquisition_binding_invalid")
        envelope.authorize_action(target_origin=ORIGIN, workflow=WORKFLOW)
        return H1SignupAcquisitionAdmission(
            review_digest=self.review_digest,
            envelope_signature=envelope.attestation_signature,
            _envelope=envelope,
        )


@dataclass(frozen=True)
class H1SignupAcquisitionAdmission:
    """A single exact URL predicate for the read-only acquisition probe."""

    review_digest: str
    envelope_signature: str
    _envelope: AuthorizationEnvelope = field(repr=False, compare=False)

    def allows(self, url: str) -> bool:
        return bool(
            url == PRICING_URL
            and self._envelope.attestation_signature == self.envelope_signature
            and self._envelope.is_approved()
            and self._envelope.target_handle == HANDLE
            and self._envelope.authorized_origins == [ORIGIN]
            and self._envelope.allowed_workflows == [WORKFLOW]
            and f"h1_signup_acquisition_sha256:{self.review_digest}"
            in self._envelope.authorization_basis.split()
        )

    def reserve_once(self) -> None:
        """Durably consume this envelope's one pricing read before network I/O.

        The record remains after a transport failure or process crash. A new
        signed envelope is required for any later attempt.
        """

        if (
            not self.allows(PRICING_URL)
            or _ENVELOPE_ID.fullmatch(self._envelope.envelope_id) is None
        ):
            raise H1SignupAcquisitionError("h1_signup_acquisition_binding_invalid")
        store = _store_dir()
        try:
            store.mkdir(parents=True, exist_ok=True)
            path = store / (
                "smtp2go-acquisition-probe-"
                f"{self._envelope.envelope_id}.json"
            )
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError as exc:
            raise H1SignupAcquisitionError(
                "h1_signup_acquisition_probe_already_reserved"
            ) from exc
        except OSError as exc:
            raise H1SignupAcquisitionError(
                "h1_signup_acquisition_reservation_unavailable"
            ) from exc
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as record:
                json.dump({
                    "schema_version": 1,
                    "envelope_id": self._envelope.envelope_id,
                    "review_digest": self.review_digest,
                    "target_url": PRICING_URL,
                    "reserved_at": time.time(),
                }, record, sort_keys=True)
                record.flush()
                os.fsync(record.fileno())
            directory_fd = os.open(store, os.O_RDONLY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError as exc:
            raise H1SignupAcquisitionError(
                "h1_signup_acquisition_reservation_unavailable"
            ) from exc


def fetch_smtp2go_acquisition_review(
    client: HackerOneClient,
) -> H1SignupAcquisitionReview:
    """Fetch current H1 sources without treating policy prose as scan scope."""

    if not isinstance(client, HackerOneClient):
        raise H1SignupAcquisitionError("h1_signup_acquisition_client_invalid")
    try:
        username = client.credential_username()
        program = client.fetch_program_via_api(HANDLE)
        dto = client.fetch_via_api(HANDLE)
        exclusions = client.fetch_scope_exclusions_via_api(HANDLE)
    except ValueError as exc:
        raise H1SignupAcquisitionError(
            "h1_signup_acquisition_snapshot_unavailable"
        ) from exc
    if (
        _USERNAME.fullmatch(username) is None
        or program.handle != HANDLE
        or not program.accepts_submissions
        or _POLICY_CLAUSE not in program.policy
        or dto.handle != HANDLE
        or exclusions.handle != HANDLE
    ):
        raise H1SignupAcquisitionError("h1_signup_acquisition_policy_unreviewed")

    registry = ScopeRegistry(bounty_mode=True)
    scope = parse_to_registry(dto, registry, native_origin_urls=True)
    # This exception is only for the policy-named page when structured scope
    # has no matching asset. An explicit exclusion or new grant needs review.
    try:
        path_scope = H1PathScope(dto, native_origin_urls=True)
    except H1PathScopeError as exc:
        raise H1SignupAcquisitionError(
            "h1_signup_acquisition_scope_changed"
        ) from exc
    if (
        registry.resolve(PRICING_URL).reason_code != "NO_MATCH"
        or path_scope.resolve(PRICING_URL).reason_code != "NO_MATCH"
    ):
        raise H1SignupAcquisitionError("h1_signup_acquisition_scope_changed")
    material = {
        "schema_version": 1,
        "handle": HANDLE,
        "target_url": PRICING_URL,
        "workflow": WORKFLOW,
        "researcher_username": username,
        "policy_digest": program.digest,
        "scope_digest": scope.digest,
        "exclusions_digest": exclusions.digest,
    }
    digest = hashlib.sha256(json.dumps(
        material, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    return H1SignupAcquisitionReview(
        researcher_username=username,
        policy_digest=program.digest,
        scope_digest=scope.digest,
        exclusions_digest=exclusions.digest,
        review_digest=digest,
    )


__all__ = [
    "HANDLE", "ORIGIN", "PRICING_URL", "WORKFLOW",
    "H1SignupAcquisitionAdmission", "H1SignupAcquisitionError",
    "H1SignupAcquisitionReview", "fetch_smtp2go_acquisition_review",
]
