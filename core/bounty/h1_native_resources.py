"""Exact reviewed static-resource permissions, separate from target authority.

The manifest is carried in recipe provenance and bound by its digest in the
operator envelope. A page declaration is evidence to review, never permission.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import unquote_to_bytes, urlsplit

from core.base.scope import canonical_origin
from core.foundry.authorization import AuthorizationEnvelope

from .h1_active_admission import H1ActiveSnapshot


_MANIFEST_KEYS = frozenset({
    "schema_version", "target_origin", "h1_review_marker", "source_url",
    "document_sha256", "resources", "h1_program_handle",
})
_PAGE_CONTEXT_KEYS = frozenset({"source_url", "document_sha256"})
_RESOURCE_KEYS = frozenset({"url", "resource_type", "top_page_url"})
_RESOURCE_PERMISSION_KEYS = _RESOURCE_KEYS | {"permission_basis"}
_PERMISSION_BASES = frozenset({"h1_scope", "observed_page_dependency"})
_STATIC_TYPES = frozenset({"script", "style-sheet", "image", "font"})
_URL_CHARACTERS = re.compile(r"[A-Za-z0-9:/?@!$&'()*+,=._~\[\]-]+\Z")
_PAGE_QUERY_CHARACTERS = re.compile(r"[A-Za-z0-9:/?@!$&'()*+,=._~%-]+\Z")
_REVIEW_MARKER = re.compile(r"h1_active_review_sha256:[0-9a-f]{64}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_HANDLE = re.compile(r"[a-z0-9][a-z0-9_-]{0,127}\Z")
# A selected installation is distinct from the larger discovery catalog and
# each paced collection batch. These bounds also apply in the native decoder.
MAX_NATIVE_RESOURCES = 2048
_MAX_MANIFEST_BYTES = 1024 * 1024


def _public_dependency_url(url: str) -> bool:
    """Limit resource-only exceptions to canonical public DNS names.

    This checks the URL name, not DNS resolution. Native content rules still
    allow only the exact declared static URL in its original page context.
    """

    parts = urlsplit(url)
    host = parts.hostname or ""
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    labels = host.split(".")
    return bool(
        parts.port is None and len(host) <= 253 and len(labels) >= 2
        and labels[-1] not in {
            "localhost", "local", "localdomain", "internal", "test",
            "invalid", "example", "onion", "home", "lan",
        }
        and re.fullmatch(r"[a-z]{2,63}", labels[-1])
        and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in labels)
    )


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


def exact_native_page_url(value: Any) -> str:
    """Preserve exact page query escapes and fragments, separate from resources."""

    if type(value) is not str or not 1 <= len(value) <= 2048:
        raise ValueError("h1_native_page_url_invalid")
    base, separator, fragment = value.partition("#")
    if separator and (not fragment or _URL_CHARACTERS.fullmatch(fragment) is None):
        raise ValueError("h1_native_page_url_invalid")
    path, query_separator, query = base.partition("?")
    try:
        exact_native_resource_url(path)
    except ValueError as exc:
        raise ValueError("h1_native_page_url_invalid") from exc
    if query_separator:
        if _PAGE_QUERY_CHARACTERS.fullmatch(query) is None or any(
            re.fullmatch(r"[0-9A-F]{2}", query[index + 1:index + 3]) is None
            for index, char in enumerate(query) if char == "%"
        ):
            raise ValueError("h1_native_page_url_invalid")
        # Match HTTP scope's byte-level query constraints without decoding or
        # rewriting the signed URL. Literal '+' and '%2B' remain distinct.
        decoded_query = unquote_to_bytes(query)
        if any(byte < 32 or byte in {37, 127} for byte in decoded_query):
            raise ValueError("h1_native_page_url_invalid")
    return value


def native_page_scope_url(value: Any) -> str:
    """HTTP scope applies to the validated page URL without its local fragment."""

    return exact_native_page_url(value).partition("#")[0]


def validate_native_resource_manifest(
    manifest: Any, *, target_origin: str | None = None,
    review_marker: str | None = None,
) -> dict[str, Any]:
    """Return an isolated canonical value after checking the native contract."""

    if (
        type(manifest) is not dict
        or set(manifest) != (_MANIFEST_KEYS | {"page_contexts"} if manifest.get("schema_version") == 3 else _MANIFEST_KEYS)
        or type(manifest["schema_version"]) is not int
        or manifest["schema_version"] not in {1, 2, 3}
        or type(manifest["h1_program_handle"]) is not str
        or _HANDLE.fullmatch(manifest["h1_program_handle"]) is None
        or type(manifest["h1_review_marker"]) is not str
        or _REVIEW_MARKER.fullmatch(manifest["h1_review_marker"]) is None
        or type(manifest["document_sha256"]) is not str
        or _SHA256.fullmatch(manifest["document_sha256"]) is None
        or type(manifest["resources"]) is not list
        or not 1 <= len(manifest["resources"]) <= MAX_NATIVE_RESOURCES
    ):
        raise ValueError("h1_native_resource_manifest_invalid")
    version = manifest["schema_version"]
    origin = exact_native_resource_url(manifest["target_origin"], origin_only=True)
    source = (exact_native_page_url if version == 3 else exact_native_resource_url)(manifest["source_url"])
    if (
        canonical_origin(source).as_url() != origin
        or target_origin is not None and origin != target_origin
        or review_marker is not None and manifest["h1_review_marker"] != review_marker
    ):
        raise ValueError("h1_native_resource_manifest_binding_invalid")
    contexts: list[dict[str, str]] = []
    if version == 3:
        if type(manifest["page_contexts"]) is not list or not 2 <= len(manifest["page_contexts"]) <= 8:
            raise ValueError("h1_native_resource_page_contexts_invalid")
        seen_pages: set[str] = set()
        for context in manifest["page_contexts"]:
            if (
                type(context) is not dict or set(context) != _PAGE_CONTEXT_KEYS
                or type(context["document_sha256"]) is not str
                or _SHA256.fullmatch(context["document_sha256"]) is None
            ):
                raise ValueError("h1_native_resource_page_contexts_invalid")
            page = exact_native_page_url(context["source_url"])
            if canonical_origin(page).as_url() != origin or page in seen_pages:
                raise ValueError("h1_native_resource_page_contexts_invalid")
            seen_pages.add(page)
            contexts.append({"source_url": page, "document_sha256": context["document_sha256"]})
        if contexts[0] != {"source_url": source, "document_sha256": manifest["document_sha256"]}:
            raise ValueError("h1_native_resource_page_contexts_invalid")
    resources: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    has_page_dependency = False
    for item in manifest["resources"]:
        if (
            type(item) is not dict
            or set(item) != (_RESOURCE_KEYS if version == 1 else _RESOURCE_PERMISSION_KEYS)
            or type(item["resource_type"]) is not str
            or item["resource_type"] not in _STATIC_TYPES
            or item["top_page_url"] != source
        ):
            raise ValueError("h1_native_resource_manifest_invalid")
        url = exact_native_resource_url(item["url"])
        if version in {2, 3}:
            basis = item["permission_basis"]
            if type(basis) is not str or basis not in _PERMISSION_BASES:
                raise ValueError("h1_native_resource_manifest_invalid")
            if basis == "observed_page_dependency":
                if not _public_dependency_url(url):
                    raise ValueError("h1_native_resource_dependency_not_public")
                has_page_dependency = True
        key = (url, item["resource_type"], source)
        if canonical_origin(url).as_url() == origin or key in seen:
            raise ValueError("h1_native_resource_manifest_invalid")
        seen.add(key)
        resources.append({
            "url": url, "resource_type": item["resource_type"],
            "top_page_url": source,
            **({"permission_basis": item["permission_basis"]} if version in {2, 3} else {}),
        })
    if version == 2 and not has_page_dependency:
        raise ValueError("h1_native_resource_manifest_invalid")
    canonical = {
        "schema_version": version, "target_origin": origin,
        "h1_program_handle": manifest["h1_program_handle"],
        "h1_review_marker": manifest["h1_review_marker"], "source_url": source,
        "document_sha256": manifest["document_sha256"], "resources": resources,
    }
    if version == 3:
        canonical["page_contexts"] = contexts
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
    """Revalidate target scope and the explicit resource-only permission basis."""

    if not isinstance(snapshot, H1ActiveSnapshot):
        raise ValueError("h1_native_resource_snapshot_invalid")
    canonical = validate_native_resource_manifest(
        manifest, target_origin=snapshot.target_origin,
        review_marker=snapshot.required_basis_marker,
    )
    if canonical["h1_program_handle"] != snapshot.handle:
        raise ValueError("h1_native_resource_manifest_binding_invalid")
    pages = canonical.get("page_contexts", [{"source_url": canonical["source_url"]}])
    if not all(snapshot.allows_native_resource(native_page_scope_url(page["source_url"])) for page in pages):
        raise ValueError("h1_native_resource_outside_scope")
    for item in canonical["resources"]:
        if (
            item.get("permission_basis", "h1_scope") == "h1_scope"
            and not snapshot.allows_native_resource(item["url"])
        ):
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
        or not all(admission.allows(native_page_scope_url(page["source_url"])) for page in
                   canonical.get("page_contexts", [{"source_url": canonical["source_url"]}]))
    ):
        raise ValueError("h1_native_resource_manifest_not_authorized")
    return canonical


def native_resource_scope_url(url: str, manifest: Any = None) -> str:
    """Map only an exact reviewed v3 page context to its HTTP scope URL.

    Callers still bind the full manifest digest to their authority before
    execution. An unselected fragment is left intact for normal scope rejection;
    native navigation always receives the original URL.
    """

    if type(manifest) is dict and manifest.get("schema_version") == 3 and "#" in url:
        canonical = validate_native_resource_manifest(manifest)
        if url in {page["source_url"] for page in canonical["page_contexts"]}:
            return native_page_scope_url(url)
    return url


__all__ = [
    "MAX_NATIVE_RESOURCES",
    "exact_native_page_url", "native_page_scope_url",
    "exact_native_resource_url", "validate_native_resource_manifest",
    "native_resource_manifest_digest", "review_native_resource_manifest",
    "authorize_native_resource_manifest", "native_resource_scope_url",
]
