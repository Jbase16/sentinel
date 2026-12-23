"""Exact reviewed static-resource permissions, separate from target authority.

The manifest is carried in recipe provenance and bound by its digest in the
operator envelope. A page declaration is evidence to review, never permission.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit

from core.base.scope import canonical_origin
from core.foundry.authorization import AuthorizationEnvelope

from .h1_active_admission import H1ActiveSnapshot


_MANIFEST_KEYS = frozenset({
    "schema_version", "target_origin", "h1_review_marker", "source_url",
    "document_sha256", "resources", "h1_program_handle",
})
_RESOURCE_KEYS = frozenset({"url", "resource_type", "top_page_url"})
_STATIC_TYPES = frozenset({"script", "style-sheet", "image", "font"})
_URL_CHARACTERS = re.compile(r"[A-Za-z0-9:/?@!$&'()*+,=._~\[\]-]+\Z")
_REVIEW_MARKER = re.compile(r"h1_active_review_sha256:[0-9a-f]{64}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_HANDLE = re.compile(r"[a-z0-9][a-z0-9_-]{0,127}\Z")
_MAX_RESOURCES = 32
_MAX_MANIFEST_BYTES = 160 * 1024


def exact_native_resource_url(value: Any, *, origin_only: bool = False) -> str:
    """Reject URL forms the native engine could normalize into another URL."""

    if (
        type(value) is not str or not 1 <= len(value) <= 2048
        or not value.isascii() or _URL_CHARACTERS.fullmatch(value) is None
    ):
        raise ValueError("h1_native_resource_url_invalid")
    try:
        parts = urlsplit(value)
        origin = canonical_origin(value)
        if (
            origin is None or origin.scheme != "https"
            or parts.scheme != "https"
            or parts.username is not None or parts.password is not None
            or parts.fragment or "#" in value
        ):
            raise ValueError("h1_native_resource_url_invalid")
        if origin_only:
            valid = value == origin.as_url()
        else:
            valid = (
                parts.path.startswith("/") and "//" not in parts.path
                and not any(part in {".", ".."} for part in parts.path.split("/"))
                and value == origin.as_url() + parts.path
                + ("?" + parts.query if parts.query else "")
            )
        if not valid:
            raise ValueError("h1_native_resource_url_invalid")
    except (ValueError, TypeError) as exc:
        raise ValueError("h1_native_resource_url_invalid") from exc
    return value


def validate_native_resource_manifest(
    manifest: Any, *, target_origin: str | None = None,
    review_marker: str | None = None,
) -> dict[str, Any]:
    """Return an isolated canonical value after checking the native contract."""

    if (
        type(manifest) is not dict or set(manifest) != _MANIFEST_KEYS
        or type(manifest["schema_version"]) is not int
        or manifest["schema_version"] != 1
        or type(manifest["h1_program_handle"]) is not str
        or _HANDLE.fullmatch(manifest["h1_program_handle"]) is None
        or type(manifest["h1_review_marker"]) is not str
        or _REVIEW_MARKER.fullmatch(manifest["h1_review_marker"]) is None
        or type(manifest["document_sha256"]) is not str
        or _SHA256.fullmatch(manifest["document_sha256"]) is None
        or type(manifest["resources"]) is not list
        or not 1 <= len(manifest["resources"]) <= _MAX_RESOURCES
    ):
        raise ValueError("h1_native_resource_manifest_invalid")
    origin = exact_native_resource_url(manifest["target_origin"], origin_only=True)
    source = exact_native_resource_url(manifest["source_url"])
    if (
        canonical_origin(source).as_url() != origin
        or target_origin is not None and origin != target_origin
        or review_marker is not None and manifest["h1_review_marker"] != review_marker
    ):
        raise ValueError("h1_native_resource_manifest_binding_invalid")
    resources: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in manifest["resources"]:
        if (
            type(item) is not dict or set(item) != _RESOURCE_KEYS
            or type(item["resource_type"]) is not str
            or item["resource_type"] not in _STATIC_TYPES
            or item["top_page_url"] != source
        ):
            raise ValueError("h1_native_resource_manifest_invalid")
        url = exact_native_resource_url(item["url"])
        key = (url, item["resource_type"], source)
        if canonical_origin(url).as_url() == origin or key in seen:
            raise ValueError("h1_native_resource_manifest_invalid")
        seen.add(key)
        resources.append({
            "url": url, "resource_type": item["resource_type"],
            "top_page_url": source,
        })
    canonical = {
        "schema_version": 1, "target_origin": origin,
        "h1_program_handle": manifest["h1_program_handle"],
        "h1_review_marker": manifest["h1_review_marker"], "source_url": source,
        "document_sha256": manifest["document_sha256"], "resources": resources,
    }
    if len(_canonical_bytes(canonical)) > _MAX_MANIFEST_BYTES:
        raise ValueError("h1_native_resource_manifest_too_large")
    return canonical


def _canonical_bytes(manifest: dict[str, Any]) -> bytes:
    return json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def native_resource_manifest_digest(manifest: Any) -> str:
    canonical = validate_native_resource_manifest(manifest)
    return "h1_native_resource_sha256:" + hashlib.sha256(
        _canonical_bytes(canonical),
    ).hexdigest()


def review_native_resource_manifest(
    manifest: Any, snapshot: H1ActiveSnapshot,
) -> dict[str, Any]:
    """Review resources against full current scope without granting navigation."""

    if not isinstance(snapshot, H1ActiveSnapshot):
        raise ValueError("h1_native_resource_snapshot_invalid")
    canonical = validate_native_resource_manifest(
        manifest, target_origin=snapshot.target_origin,
        review_marker=snapshot.required_basis_marker,
    )
    if canonical["h1_program_handle"] != snapshot.handle:
        raise ValueError("h1_native_resource_manifest_binding_invalid")
    if not all(snapshot.allows_native_resource(url) for url in (
        canonical["source_url"], *(item["url"] for item in canonical["resources"]),
    )):
        raise ValueError("h1_native_resource_outside_scope")
    return canonical


def authorize_native_resource_manifest(
    manifest: Any, snapshot: H1ActiveSnapshot, envelope: AuthorizationEnvelope,
) -> dict[str, Any]:
    """Require current scope plus the exact separately signed resource digest."""

    canonical = review_native_resource_manifest(manifest, snapshot)
    admission = snapshot.admit(envelope)
    if (
        native_resource_manifest_digest(canonical)
        not in envelope.authorization_basis.split()
        or not admission.allows(canonical["source_url"])
    ):
        raise ValueError("h1_native_resource_manifest_not_authorized")
    return canonical


__all__ = [
    "exact_native_resource_url", "validate_native_resource_manifest",
    "native_resource_manifest_digest", "review_native_resource_manifest",
    "authorize_native_resource_manifest",
]
