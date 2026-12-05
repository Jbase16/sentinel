"""Strict HTTP admission for path-limited HackerOne structured assets.

This is a policy predicate, not a scan profile. Callers must still bind it at
every request and redirect hop before admitting a path-limited target.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import unquote_to_bytes, urlsplit

from core.base.scope import ScopeDecision

from .h1_client import H1ScopeDTO, H1ScopeElement, _H1_NON_WEB_ASSET_TYPES


class H1PathScopeError(ValueError):
    """The supplied structured scope cannot safely bound HTTP traffic."""


@dataclass(frozen=True)
class H1HTTPAdmission:
    verdict: ScopeDecision
    reason_code: str
    matched_asset_index: Optional[int] = None

    @property
    def allowed(self) -> bool:
        return self.verdict is ScopeDecision.ALLOW


@dataclass(frozen=True)
class _HTTPURL:
    scheme: str
    host: str
    port: int
    path: str
    query: str
    ip: Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]


@dataclass(frozen=True)
class _DeniedHostGlob:
    suffix: str
    prefix_pattern: re.Pattern[str]

    def matches(self, host: str) -> bool:
        if not host.endswith(f".{self.suffix}"):
            return False
        prefix = host[:-(len(self.suffix) + 1)]
        # A '*' may span labels. This deliberately denies more than a
        # single-label interpretation of an ambiguous H1 host glob.
        return bool(self.prefix_pattern.fullmatch(prefix))


def _host(raw: str) -> tuple[str, Optional[ipaddress.IPv4Address | ipaddress.IPv6Address]]:
    if not raw or "%" in raw:
        raise H1PathScopeError("invalid_host")
    try:
        address = ipaddress.ip_address(raw)
        return str(address), address
    except ValueError:
        pass
    try:
        name = raw.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise H1PathScopeError("invalid_host") from exc
    labels = name.split(".")
    if (
        len(name) > 253
        or not labels
        or any(
            len(label) > 63
            or re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) is None
            for label in labels
        )
    ):
        raise H1PathScopeError("invalid_host")
    return name, None


def _denied_host_glob(raw: str) -> _DeniedHostGlob:
    """Parse a deny-only glob in the leftmost DNS label, never a URL or path."""

    if not isinstance(raw, str) or raw.endswith(".."):
        raise H1PathScopeError("invalid_host_glob")
    normalized = raw[:-1] if raw.endswith(".") else raw
    head, separator, suffix_raw = normalized.partition(".")
    if (
        not separator
        or not 1 <= head.count("*") <= 2
        or "**" in head
        or len(head) > 63
        or re.fullmatch(r"[A-Za-z0-9*](?:[A-Za-z0-9*-]*[A-Za-z0-9*])?", head) is None
        or not any(char.isascii() and char.isalnum() for char in head)
        or "*" in suffix_raw
        or "." not in suffix_raw
    ):
        raise H1PathScopeError("invalid_host_glob")
    try:
        suffix, address = _host(suffix_raw)
    except H1PathScopeError as exc:
        raise H1PathScopeError("invalid_host_glob") from exc
    if address is not None:
        raise H1PathScopeError("invalid_host_glob")
    pattern = re.compile(re.escape(head.lower()).replace(r"\*", ".*"))
    return _DeniedHostGlob(suffix, pattern)


def _http_url(raw: str, *, scope_asset: bool) -> _HTTPURL:
    if (
        not isinstance(raw, str)
        or not raw
        or any(char.isspace() or ord(char) < 32 for char in raw)
        or any(char in raw for char in ("\\", "#"))
    ):
        raise H1PathScopeError("invalid_url")
    value = raw
    if scope_asset and "://" not in value:
        if value.startswith("//"):
            raise H1PathScopeError("invalid_url")
        # HackerOne documents host/path URL identifiers without a scheme.
        # HTTPS only avoids treating a bare identifier as both schemes.
        value = f"https://{value}"
    try:
        parts = urlsplit(value)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.netloc
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
        ):
            raise H1PathScopeError("invalid_url")
        host, ip = _host(parts.hostname)
        port = parts.port
        if port is None:
            port = 443 if parts.scheme == "https" else 80
    except ValueError as exc:
        raise H1PathScopeError("invalid_url") from exc
    if not 1 <= port <= 65535:
        raise H1PathScopeError("invalid_url")
    path = parts.path or "/"
    query = parts.query
    percent_positions = (index for index, char in enumerate(query) if char == "%")
    if any(re.fullmatch(r"[0-9A-Fa-f]{2}", query[index + 1:index + 3]) is None
           for index in percent_positions):
        raise H1PathScopeError("ambiguous_url")
    decoded_query = unquote_to_bytes(query)
    if (
        not path.startswith("/")
        or "%" in path
        or ";" in path
        or "//" in path
        or not path.isascii()
        or any(segment in {".", ".."} for segment in path.split("/"))
        or not query.isascii()
        or b"%" in decoded_query
        or any(byte < 32 or byte == 127 for byte in decoded_query)
    ):
        raise H1PathScopeError("ambiguous_url")
    return _HTTPURL(parts.scheme, host, port, path, query, ip)


def host_only_url_origin(raw: str) -> Optional[str]:
    """Return the exact origin of a pathless or explicit-root H1 URL asset."""

    try:
        url = _http_url(raw, scope_asset=True)
    except H1PathScopeError:
        return None
    value = raw if "://" in raw else f"https://{raw}"
    parts = urlsplit(value)
    if parts.path not in {"", "/"} or parts.query or "?" in value:
        return None
    host = f"[{url.host}]" if ":" in url.host else url.host
    default_port = 443 if url.scheme == "https" else 80
    port = "" if url.port == default_port else f":{url.port}"
    return f"{url.scheme}://{host}{port}"


@dataclass(frozen=True)
class _Rule:
    kind: str
    value: str | ipaddress.IPv4Network | ipaddress.IPv6Network | _DeniedHostGlob
    denied: bool
    asset_index: int
    url: Optional[_HTTPURL] = None
    directory: bool = False

    def matches(self, target: _HTTPURL) -> bool:
        if self.kind == "domain":
            return target.host == self.value
        if self.kind == "wildcard":
            return target.host.endswith(f".{self.value}") and target.host != self.value
        if self.kind == "host_glob":
            return isinstance(self.value, _DeniedHostGlob) and self.value.matches(target.host)
        if self.kind == "ip":
            return target.ip is not None and str(target.ip) == self.value
        if self.kind == "cidr":
            return target.ip is not None and target.ip in self.value
        source = self.url
        if source is None or (
            source.scheme, source.host, source.port
        ) != (target.scheme, target.host, target.port):
            return False
        if self.directory:
            return target.path.startswith(source.path)
        if source.path != target.path:
            return False
        # An excluded URL blocks every query variant at that path. For an
        # allowance, query must match exactly, including an absent query.
        return self.denied or source.query == target.query


class H1PathScope:
    """Compile immutable HTTP rules from one normalized structured scope.

    ``Url`` identifiers ending in ``/`` denote directories, including the
    origin root; other ``Url`` identifiers denote exact URLs. HackerOne documents both
    shapes but does not specify a machine-readable directory flag. This
    convention intentionally declines ambiguous subpaths.
    """

    def __init__(self, dto: H1ScopeDTO, *, native_origin_urls: bool = False) -> None:
        if (
            not isinstance(dto, H1ScopeDTO)
            or not isinstance(dto.handle, str)
            or not dto.handle.strip()
            or not isinstance(dto.in_scope, list)
            or not isinstance(dto.out_of_scope, list)
            or len(dto.in_scope) + len(dto.out_of_scope) > 10_000
        ):
            raise H1PathScopeError("invalid_scope")
        rules: list[_Rule] = []
        for denied, assets, offset in (
            (False, dto.in_scope, 0),
            (True, dto.out_of_scope, len(dto.in_scope)),
        ):
            for item_index, asset in enumerate(assets):
                index = offset + item_index
                if not isinstance(asset, H1ScopeElement):
                    raise H1PathScopeError("invalid_asset")
                identifier = asset.asset_identifier
                if (
                    not isinstance(identifier, str)
                    or not identifier
                    or not isinstance(asset.asset_type, str)
                ):
                    raise H1PathScopeError("invalid_asset")
                kind = asset.asset_type.strip().upper()
                if kind == "URL":
                    url = _http_url(identifier, scope_asset=True)
                    directory = not url.query and (
                        identifier.endswith("/")
                        or native_origin_urls and host_only_url_origin(identifier) is not None
                    )
                    rules.append(_Rule("url", "", denied, index, url, directory))
                elif kind == "DOMAIN":
                    if any(char in identifier for char in "/:?#@\\"):
                        raise H1PathScopeError("invalid_domain")
                    host, address = _host(identifier)
                    if address is not None:
                        raise H1PathScopeError("invalid_domain")
                    rules.append(_Rule("domain", host, denied, index))
                elif kind == "WILDCARD":
                    if identifier.startswith("*.") and "*" not in identifier[2:]:
                        suffix, address = _host(identifier[2:])
                        if address is not None:
                            raise H1PathScopeError("invalid_wildcard")
                        rules.append(_Rule("wildcard", suffix, denied, index))
                    elif denied:
                        rules.append(_Rule(
                            "host_glob", _denied_host_glob(identifier), denied, index,
                        ))
                    else:
                        raise H1PathScopeError("invalid_wildcard")
                elif kind == "IPADDRESS":
                    try:
                        address = ipaddress.ip_address(identifier)
                    except ValueError as exc:
                        raise H1PathScopeError("invalid_ip_address") from exc
                    rules.append(_Rule("ip", str(address), denied, index))
                elif kind == "CIDR":
                    try:
                        network = ipaddress.ip_network(identifier, strict=False)
                    except ValueError as exc:
                        raise H1PathScopeError("invalid_cidr") from exc
                    rules.append(_Rule("cidr", network, denied, index))
                elif denied and kind not in _H1_NON_WEB_ASSET_TYPES:
                    # Unknown exclusions could carve a web path out of a
                    # broader Domain or Wildcard allowance.
                    raise H1PathScopeError("unmodeled_exclusion")
                # Non-web assets and unmodeled allowances never grant HTTP.
        self._denies = tuple(rule for rule in rules if rule.denied)
        self._allows = tuple(rule for rule in rules if not rule.denied)

    def resolve(self, raw_url: str) -> H1HTTPAdmission:
        try:
            target = _http_url(raw_url, scope_asset=False)
        except H1PathScopeError as exc:
            return H1HTTPAdmission(ScopeDecision.DENY, str(exc).upper())
        for rule in self._denies:
            if rule.matches(target):
                return H1HTTPAdmission(ScopeDecision.DENY, "MATCH_DENY", rule.asset_index)
        for rule in self._allows:
            if rule.matches(target):
                return H1HTTPAdmission(ScopeDecision.ALLOW, "MATCH_ALLOW", rule.asset_index)
        return H1HTTPAdmission(ScopeDecision.DENY, "NO_MATCH")


__all__ = [
    "H1HTTPAdmission", "H1PathScope", "H1PathScopeError", "host_only_url_origin",
]
