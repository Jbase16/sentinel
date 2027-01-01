"""Observe a bounded JavaScript module graph without executing target code.

The caller authorizes the exact root scripts with a signed native manifest.
Imports are evidence for resource review, not navigation or execution scope.
Unapproved outside-scope imports are returned as candidates but never fetched.
"""

from __future__ import annotations

import asyncio
from collections import deque
import hashlib
import json
import re
import time
from typing import Any, Callable, Sequence
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from tree_sitter import Language, Node, Parser
import tree_sitter_javascript

from core.base.scope import canonical_origin

from .h1_active_admission import H1ActiveSnapshot
from .h1_native_resources import exact_native_resource_url, review_native_resource_manifest
from .h1_request_pacing import H1RequestPacer


MAX_MODULE_RESOURCES = 512
MAX_MODULE_BYTES = 8 * 1024 * 1024
MAX_GRAPH_BYTES = 64 * 1024 * 1024
MAX_MODULE_METADATA_BYTES = 8 * 1024 * 1024
MAX_GRAPH_METADATA_BYTES = 10 * 1024 * 1024
MAX_GRAPH_SECONDS = 600.0
# The resumable workflow separates discovered URLs from admitted source reads.
# These are ceilings, not authority; its caller must sign and bind the workflow.
MAX_MODULE_CATALOG = 8192
MAX_GRAPH_REQUESTS = 2048
MAX_GRAPH_BATCH_REQUESTS = 128
MAX_GRAPH_BATCH_SECONDS = 180.0
_READ_CHUNK_BYTES = 64 * 1024
_REQUEST_SECONDS = 20.0
_RESEARCHER = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_JAVASCRIPT_TYPES = frozenset({
    "application/javascript", "text/javascript", "application/ecmascript",
    "text/ecmascript", "application/x-javascript",
})
_RESERVED_NAMES = frozenset((
    "await break case catch class const continue debugger default delete do else enum "
    "export extends false finally for function if import in instanceof new null return "
    "super switch this throw true try typeof var void while with yield implements "
    "interface let package private protected public static"
).split())


class H1ModuleResourceError(ValueError):
    """Fatal graph observation failure, without a partial reviewable graph."""

    def __init__(
        self, code: str, *, source_url: str | None = None,
        source_sha256: str | None = None, source_bytes: int | None = None,
        target_requests_sent: int | None = None,
        parse_error_ranges: Sequence[tuple[int, int]] = (),
        response_status: int | None = None,
    ) -> None:
        super().__init__(code)
        self._diagnostic: dict[str, Any] = {}
        if source_url is not None:
            self._diagnostic["source_url"] = exact_native_resource_url(source_url)
        if source_sha256 is not None:
            if not isinstance(source_sha256, str) or re.fullmatch(r"[0-9a-f]{64}", source_sha256) is None:
                raise ValueError("h1_module_diagnostic_invalid")
            self._diagnostic["source_sha256"] = source_sha256
        for key, value, maximum in (
            ("source_bytes", source_bytes, MAX_MODULE_BYTES),
            ("target_requests_sent", target_requests_sent, MAX_MODULE_RESOURCES),
            ("response_status", response_status, 599),
        ):
            if value is not None:
                if type(value) is not int or not 0 <= value <= maximum:
                    raise ValueError("h1_module_diagnostic_invalid")
                self._diagnostic[key] = value
        if len(parse_error_ranges) > 8:
            raise ValueError("h1_module_diagnostic_invalid")
        ranges = []
        for start, end in parse_error_ranges:
            if (
                type(start) is not int or type(end) is not int
                or not 0 <= start <= end <= (source_bytes if source_bytes is not None else MAX_MODULE_BYTES)
            ):
                raise ValueError("h1_module_diagnostic_invalid")
            ranges.append({"start_byte": start, "end_byte": end})
        if ranges:
            self._diagnostic["parse_error_ranges"] = ranges

    @property
    def diagnostic(self) -> dict[str, Any]:
        """Return only bounded URL/hash/count/offset metadata, never source text."""

        return {
            key: [dict(item) for item in value] if key == "parse_error_ranges" else value
            for key, value in self._diagnostic.items()
        }

    def with_request(
        self, *, source_url: str, target_requests_sent: int,
        source_sha256: str | None = None, source_bytes: int | None = None,
        response_status: int | None = None,
    ) -> "H1ModuleResourceError":
        current = self.diagnostic
        return H1ModuleResourceError(
            str(self), source_url=source_url, target_requests_sent=target_requests_sent,
            source_sha256=current.get("source_sha256", source_sha256),
            source_bytes=current.get("source_bytes", source_bytes),
            response_status=response_status,
            parse_error_ranges=[(item["start_byte"], item["end_byte"])
                                for item in current.get("parse_error_ranges", [])],
        )


def _syntax_ranges(root: Node) -> list[tuple[int, int]]:
    ranges: list[tuple[int, int]] = []
    cursor = root.walk()
    while True:
        node = cursor.node
        if node.type == "ERROR" or node.is_missing:
            ranges.append((node.start_byte, node.end_byte))
            if len(ranges) == 8:
                return ranges
        elif cursor.goto_first_child():
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return ranges


def _normalize_reserved_module_names(root: Node, source: bytes) -> bytes | None:
    """Repair one known grammar gap only in parser input, never target source.

    JavaScript ModuleExportName permits reserved IdentifierNames in imported
    names and exported aliases.
    tree-sitter-javascript 0.25 recovers some of these as an ERROR(keyword, as)
    followed by a plain import_specifier for the valid local alias. Require that
    exact AST position and token shape before replacing the imported name with
    an equal-length placeholder. Reparse the entire result without tolerating
    any remaining errors. Dependency string offsets and original hashes stay
    unchanged; the normalized bytes are never executed, returned, or persisted.
    Exported aliases have the corresponding ERROR(as, keyword) shape after a
    plain export_specifier. That exact shape receives the same treatment.
    """

    changes: list[tuple[int, int]] = []
    cursor = root.walk()
    while True:
        node = cursor.node
        parent = node.parent
        if node.type == "ERROR" and parent is not None and parent.type == "named_imports":
            tokens = [child for child in node.children if child.type != "comment"]
            previous = node.prev_sibling
            while previous is not None and previous.type == "comment":
                previous = previous.prev_sibling
            alias = node.next_sibling
            while alias is not None and alias.type == "comment":
                alias = alias.next_sibling
            following = alias.next_sibling if alias is not None else None
            while following is not None and following.type == "comment":
                following = following.next_sibling
            clause = parent.parent
            statement = clause.parent if clause is not None and clause.type == "import_clause" else None
            imported_source = statement.child_by_field_name("source") if statement is not None else None
            alias_name = alias.child_by_field_name("name") if alias is not None else None
            if (
                len(tokens) == 2 and tokens[0].type in _RESERVED_NAMES and tokens[1].type == "as"
                and previous is not None and previous.type in {"{", ","}
                and alias is not None and alias.type == "import_specifier" and not alias.has_error
                and alias.child_by_field_name("alias") is None
                and len(alias.named_children) == 1
                and alias_name is not None and alias_name.type == "identifier"
                and following is not None and following.type in {",", "}"}
                and statement is not None and statement.type == "import_statement"
                and imported_source is not None and imported_source.type == "string"
            ):
                name = source[alias_name.start_byte:alias_name.end_byte]
                if (
                    re.fullmatch(rb"[A-Za-z_$][A-Za-z0-9_$]*", name) is not None
                    and name.decode("ascii") not in _RESERVED_NAMES | {"eval", "arguments"}
                ):
                    changes.append((tokens[0].start_byte, tokens[0].end_byte))
        elif node.type == "ERROR" and parent is not None and parent.type == "export_clause":
            tokens = [child for child in node.children if child.type != "comment"]
            previous = node.prev_sibling
            while previous is not None and previous.type == "comment":
                previous = previous.prev_sibling
            before_name = previous.prev_sibling if previous is not None else None
            while before_name is not None and before_name.type == "comment":
                before_name = before_name.prev_sibling
            following = node.next_sibling
            while following is not None and following.type == "comment":
                following = following.next_sibling
            name = previous.child_by_field_name("name") if previous is not None else None
            if (
                len(tokens) == 2 and tokens[0].type == "as" and tokens[1].type in _RESERVED_NAMES
                and previous is not None and previous.type == "export_specifier" and not previous.has_error
                and previous.child_by_field_name("alias") is None and len(previous.named_children) == 1
                and name is not None and name.type == "identifier"
                and before_name is not None and before_name.type in {"{", ","}
                and following is not None and following.type in {",", "}"}
                and parent.parent is not None and parent.parent.type == "export_statement"
            ):
                changes.append((tokens[1].start_byte, tokens[1].end_byte))
        if cursor.goto_first_child():
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                if not changes:
                    return None
                normalized = bytearray(source)
                for start, end in changes:
                    normalized[start:end] = b"_" * (end - start)
                return bytes(normalized)


def _literal_string(node: Node, source: bytes) -> str:
    """Decode a parser-identified JS string literal, never evaluate its source."""

    if node.type != "string":
        raise H1ModuleResourceError("h1_module_import_literal_unsupported")
    raw = source[node.start_byte:node.end_byte].decode("utf-8")
    if len(raw) < 2 or raw[0] not in {"'", '"'} or raw[-1] != raw[0]:
        raise H1ModuleResourceError("h1_module_import_literal_invalid")
    text = raw[1:-1]
    result: list[str] = []
    index = 0
    escapes = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
    while index < len(text):
        character = text[index]
        index += 1
        if character != "\\":
            result.append(character)
            continue
        if index >= len(text):
            raise H1ModuleResourceError("h1_module_import_literal_invalid")
        escaped = text[index]
        index += 1
        if escaped in {"\n", "\u2028", "\u2029"}:
            continue
        if escaped == "\r":
            if index < len(text) and text[index] == "\n":
                index += 1
            continue
        if escaped in {"x", "u"}:
            if escaped == "u" and index < len(text) and text[index] == "{":
                end = text.find("}", index + 1)
                digits = text[index + 1:end] if end != -1 else ""
                index = end + 1
                valid_length = 1 <= len(digits) <= 6
            else:
                length = 2 if escaped == "x" else 4
                digits = text[index:index + length]
                index += length
                valid_length = len(digits) == length
            if not valid_length or any(c not in _HEX_DIGITS for c in digits):
                raise H1ModuleResourceError("h1_module_import_literal_invalid")
            point = int(digits, 16)
            if point > 0x10FFFF or 0xD800 <= point <= 0xDFFF:
                raise H1ModuleResourceError("h1_module_import_literal_invalid")
            result.append(chr(point))
        elif escaped.isdigit():
            # Legacy octal escapes are forbidden in module strict mode. A NUL
            # escape also cannot form an admitted native resource URL.
            raise H1ModuleResourceError("h1_module_import_literal_unsupported")
        else:
            result.append(escapes.get(escaped, escaped))
    return "".join(result)


def resolve_module_import(module_url: str, specifier: str) -> str:
    """Resolve URL-like imports using browser path semantics, without guessing."""

    exact_native_resource_url(module_url)
    if (
        not isinstance(specifier, str) or not specifier or not specifier.isascii()
        or any(c.isspace() or ord(c) < 32 for c in specifier)
        or any(c in specifier for c in ("\\", "%", "#"))
    ):
        raise H1ModuleResourceError("h1_module_import_url_invalid")
    if not specifier.startswith(("./", "../", "/", "https://")):
        raise H1ModuleResourceError("h1_module_import_resolution_unsupported")
    try:
        declared = urlsplit(specifier)
        if (
            specifier.startswith("///")
            or specifier.startswith(("https://", "//")) and not declared.hostname
            or "?" in specifier and not declared.query
        ):
            # urllib resolves missing authorities and empty queries differently
            # from browser URL parsing. Refuse those forms instead of recording
            # evidence for a URL that the page would not actually request.
            raise ValueError("unsupported module URL normalization")
        resolved = urlsplit(urljoin(module_url, specifier))
        origin = canonical_origin(urlunsplit(resolved))
        if (
            origin is None or origin.scheme != "https"
            or resolved.username is not None or resolved.password is not None
            or resolved.fragment or "//" in resolved.path
        ):
            raise ValueError("invalid module URL")
        # urljoin normalizes relative dot segments; normalize absolute URL
        # paths as well, since browsers apply that same URL resolution rule.
        path = urlsplit(urljoin(origin.as_url() + "/", resolved.path)).path
        result = origin.as_url() + path + ("?" + resolved.query if resolved.query else "")
        return exact_native_resource_url(result)
    except ValueError as exc:
        raise H1ModuleResourceError("h1_module_import_url_invalid") from exc


def parse_module_imports(
    source: bytes, *, module_url: str, deadline: float | None = None,
    catalog_limit: int | None = None,
) -> dict[str, Any]:
    """Extract imports from a real JS syntax tree, excluding comments/strings.

    Computed dynamic imports are counted as unresolved, never guessed. Import
    attributes and dynamic import options require a different resource type
    contract and are rejected rather than treating JSON or CSS as JavaScript.
    """

    limit = MAX_MODULE_RESOURCES if catalog_limit is None else catalog_limit
    if type(limit) is not int or not 1 <= limit <= MAX_MODULE_CATALOG:
        raise H1ModuleResourceError("h1_module_catalog_limit_invalid")
    if not isinstance(source, bytes) or len(source) > MAX_MODULE_BYTES:
        raise H1ModuleResourceError("h1_module_source_too_large")
    exact_native_resource_url(module_url)
    try:
        source.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise H1ModuleResourceError("h1_module_source_encoding_unsupported") from exc
    deadline = time.monotonic() + MAX_GRAPH_SECONDS if deadline is None else deadline
    parser = Parser(Language(tree_sitter_javascript.language()))
    tree = parser.parse(
        lambda offset, _position: source[offset:offset + _READ_CHUNK_BYTES],
        progress_callback=lambda _offset, _has_error: time.monotonic() >= deadline,
    )
    if tree is None or time.monotonic() >= deadline:
        raise H1ModuleResourceError("h1_module_graph_timeout")
    if tree.root_node.has_error:
        normalized = _normalize_reserved_module_names(tree.root_node, source)
        if normalized is not None:
            tree = parser.parse(
                lambda offset, _position: normalized[offset:offset + _READ_CHUNK_BYTES],
                progress_callback=lambda _offset, _has_error: time.monotonic() >= deadline,
            )
            if tree is None or time.monotonic() >= deadline:
                raise H1ModuleResourceError("h1_module_graph_timeout")
    if tree.root_node.has_error:
        raise H1ModuleResourceError(
            "h1_module_source_syntax_unsupported", source_url=module_url,
            source_sha256=hashlib.sha256(source).hexdigest(), source_bytes=len(source),
            parse_error_ranges=_syntax_ranges(tree.root_node),
        )
    dependencies: list[str] = []
    seen: set[str] = set()
    static_dependencies: list[str] = []
    static_seen: set[str] = set()
    deferred_dependencies: list[str] = []
    deferred_seen: set[str] = set()
    unresolved = 0
    cursor = tree.walk()
    while True:
        if time.monotonic() >= deadline:
            raise H1ModuleResourceError("h1_module_graph_timeout")
        node = cursor.node
        literal = None
        deferred = False
        if node.type in {"import_statement", "export_statement"}:
            if any(child.type == "import_attribute" for child in node.named_children):
                raise H1ModuleResourceError("h1_module_import_attributes_unsupported")
            literal = node.child_by_field_name("source")
        elif node.type == "call_expression":
            function = node.child_by_field_name("function")
            if function is not None and function.type == "import":
                arguments = node.child_by_field_name("arguments")
                children = [] if arguments is None else [
                    child for child in arguments.named_children if child.type != "comment"
                ]
                if len(children) != 1:
                    raise H1ModuleResourceError("h1_module_import_attributes_unsupported")
                if children[0].type == "string":
                    literal = children[0]
                    deferred = True
                else:
                    unresolved += 1
        if literal is not None:
            dependency = resolve_module_import(module_url, _literal_string(literal, source))
            if dependency not in seen:
                if len(seen) >= limit:
                    raise H1ModuleResourceError("h1_module_graph_resource_limit")
                seen.add(dependency)
                dependencies.append(dependency)
            dependency_seen = deferred_seen if deferred else static_seen
            dependency_list = deferred_dependencies if deferred else static_dependencies
            if dependency not in dependency_seen:
                dependency_seen.add(dependency)
                dependency_list.append(dependency)
        if cursor.goto_first_child():
            continue
        while not cursor.goto_next_sibling():
            if not cursor.goto_parent():
                return {
                    "dependencies": dependencies, "static_dependencies": static_dependencies,
                    "deferred_dependencies": deferred_dependencies,
                    "unresolved_dynamic_imports": unresolved,
                }


async def observe_native_module_graph(
    *, manifest: dict[str, Any], snapshot: H1ActiveSnapshot,
    researcher_username: str, pacer: H1RequestPacer, client: httpx.AsyncClient,
    authorize_request: Callable[[], None],
    root_script_urls: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Fetch only admitted scripts and return hashes plus exact import edges.

    The route supplies the separately signed graph-observation envelope and
    proves that this manifest came from its retained native page observation.
    This helper rechecks the manifest/snapshot and never grants that authority.
    The injected client is used with fresh Requests, no auth, cookies, inherited
    headers, or redirects. It cannot turn imported third-party URLs into traffic.
    The caller's deterministic authorization callback is checked before pacing
    and again immediately before every request so an expiring grant stops work.
    Only static imports recurse. Literal dynamic imports remain exact review
    candidates until selected as roots, unless also needed by a static import.
    """

    reviewed = review_native_resource_manifest(manifest, snapshot)
    if (
        not isinstance(researcher_username, str)
        or _RESEARCHER.fullmatch(researcher_username) is None
        or not isinstance(client, httpx.AsyncClient)
        or not isinstance(pacer, H1RequestPacer) or pacer._interval < 1.0
        or not callable(authorize_request)
    ):
        raise H1ModuleResourceError("h1_module_observation_context_invalid")
    approved_scripts = {
        item["url"] for item in reviewed["resources"] if item["resource_type"] == "script"
    }
    roots = list(root_script_urls) if root_script_urls is not None else [
        item["url"] for item in reviewed["resources"] if item["resource_type"] == "script"
    ]
    if (
        not roots or len(roots) > MAX_MODULE_RESOURCES
        or any(type(url) is not str or url not in approved_scripts for url in roots)
        or len(set(roots)) != len(roots)
    ):
        raise H1ModuleResourceError("h1_module_root_binding_invalid")
    known = set(roots)
    scheduled = set(roots)
    queue = deque(roots)
    sources: list[dict[str, Any]] = []
    candidates = [{"url": url, "resource_type": "script", "top_page_url": reviewed["source_url"]}
                  for url in roots]
    total_bytes = requests_sent = unresolved = module_metadata_bytes = 0
    deadline = time.monotonic() + MAX_GRAPH_SECONDS
    source_sha256 = source_bytes = response_status = None
    url = roots[0]
    try:
        async with asyncio.timeout(MAX_GRAPH_SECONDS):
            while queue:
                url = queue.popleft()
                source_sha256 = source_bytes = response_status = None
                if not snapshot.allows_native_resource(url) and url not in approved_scripts:
                    continue
                if requests_sent >= MAX_MODULE_RESOURCES:
                    raise H1ModuleResourceError("h1_module_graph_request_limit")
                authorize_request()
                await pacer.before_request()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise H1ModuleResourceError("h1_module_graph_timeout")
                request = httpx.Request(
                    "GET", url,
                    headers={
                        "Accept": "application/javascript, text/javascript",
                        "X-HackerOne-Research": researcher_username,
                    },
                    extensions={"timeout": httpx.Timeout(min(_REQUEST_SECONDS, remaining)).as_dict()},
                )
                authorize_request()
                requests_sent += 1
                response = await client.send(request, auth=None, follow_redirects=False, stream=True)
                response_status = response.status_code
                try:
                    if response.status_code != 200:
                        raise H1ModuleResourceError("h1_module_source_http_status")
                    media_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                    if media_type not in _JAVASCRIPT_TYPES:
                        raise H1ModuleResourceError("h1_module_source_media_type_unsupported")
                    source = bytearray()
                    async for chunk in response.aiter_bytes(chunk_size=_READ_CHUNK_BYTES):
                        if len(source) + len(chunk) > MAX_MODULE_BYTES:
                            raise H1ModuleResourceError("h1_module_source_too_large")
                        if total_bytes + len(source) + len(chunk) > MAX_GRAPH_BYTES:
                            raise H1ModuleResourceError("h1_module_graph_byte_limit")
                        source.extend(chunk)
                finally:
                    await response.aclose()
                body = bytes(source)
                source_sha256 = hashlib.sha256(body).hexdigest()
                source_bytes = len(body)
                total_bytes += len(body)
                parsed = await asyncio.to_thread(parse_module_imports, body, module_url=url, deadline=deadline)
                module_source = {
                    "url": url, "sha256": source_sha256, "bytes": source_bytes,
                    "dependencies": parsed["dependencies"],
                    "static_dependencies": parsed["static_dependencies"],
                    "deferred_dependencies": parsed["deferred_dependencies"],
                    "unresolved_dynamic_imports": parsed["unresolved_dynamic_imports"],
                }
                metadata_bytes = len(json.dumps(
                    module_source, sort_keys=True, separators=(",", ":"),
                ).encode("utf-8"))
                if module_metadata_bytes + metadata_bytes > MAX_MODULE_METADATA_BYTES:
                    raise H1ModuleResourceError("h1_module_graph_metadata_limit")
                for dependency in parsed["dependencies"]:
                    if dependency in known:
                        continue
                    if len(known) >= MAX_MODULE_RESOURCES:
                        raise H1ModuleResourceError("h1_module_graph_resource_limit")
                    known.add(dependency)
                    candidates.append({
                        "url": dependency, "resource_type": "script", "top_page_url": reviewed["source_url"],
                    })
                for dependency in parsed["static_dependencies"]:
                    if dependency not in scheduled and (
                        snapshot.allows_native_resource(dependency) or dependency in approved_scripts
                    ):
                        scheduled.add(dependency)
                        queue.append(dependency)
                unresolved += parsed["unresolved_dynamic_imports"]
                module_metadata_bytes += metadata_bytes
                sources.append(module_source)
    except H1ModuleResourceError as exc:
        raise exc.with_request(
            source_url=url, target_requests_sent=requests_sent,
            source_sha256=source_sha256, source_bytes=source_bytes,
            response_status=response_status,
        ) from exc
    except TimeoutError as exc:
        raise H1ModuleResourceError(
            "h1_module_graph_timeout", source_url=url,
            target_requests_sent=requests_sent,
        ) from exc
    except httpx.HTTPError as exc:
        raise H1ModuleResourceError(
            "h1_module_source_transport_failure", source_url=url,
            target_requests_sent=requests_sent, response_status=response_status,
        ) from exc
    graph = {
        "source_url": reviewed["source_url"], "root_script_urls": roots,
        "module_sources": sources, "resource_candidates": candidates,
        "unresolved_dynamic_imports": unresolved,
    }
    encoded_graph = json.dumps(graph, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(encoded_graph) > MAX_GRAPH_METADATA_BYTES:
        raise H1ModuleResourceError(
            "h1_module_graph_metadata_limit", source_url=url,
            target_requests_sent=requests_sent,
        )
    return {
        **graph, "total_bytes": total_bytes, "target_requests_sent": requests_sent,
        "graph_sha256": hashlib.sha256(encoded_graph).hexdigest(),
    }


_BATCH_STATE_KEYS = frozenset({
    "schema_version", "context_sha256", "status", "module_sources", "pending_urls",
    "target_requests_sent", "total_bytes", "unresolved_dynamic_imports", "in_flight_url",
})
_MODULE_SOURCE_KEYS = frozenset({
    "url", "sha256", "bytes", "dependencies", "static_dependencies",
    "deferred_dependencies", "unresolved_dynamic_imports",
})


def _encoded_metadata(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _isolated_batch_state(state: dict[str, Any]) -> dict[str, Any]:
    encoded = _encoded_metadata(state)
    if len(encoded) > MAX_GRAPH_METADATA_BYTES:
        raise H1ModuleResourceError("h1_module_graph_metadata_limit")
    return json.loads(encoded)


def _batch_frontier(
    state: dict[str, Any], *, context_sha256: str, roots: list[str],
    reviewed: dict[str, Any], snapshot: H1ActiveSnapshot, approved_scripts: set[str],
) -> tuple[deque[str], set[str], list[dict[str, str]], int]:
    """Rebuild private checkpoint structure; it must never come from API input.

    The caller protects retained bytes and exclusive access. The engine also
    checks context, traversal order, recorded counts and the complete frontier.
    Source hashes describe each read's observed bytes, not an atomic deployment.
    """
    if (type(state) is not dict or set(state) != _BATCH_STATE_KEYS
            or type(state["schema_version"]) is not int or state["schema_version"] != 1
            or state["context_sha256"] != context_sha256
            or type(state["status"]) is not str or state["status"] not in {"ready", "in_flight", "complete"}
            or type(state["module_sources"]) is not list
            or len(state["module_sources"]) > MAX_GRAPH_REQUESTS
            or type(state["pending_urls"]) is not list
            or len(state["pending_urls"]) > MAX_GRAPH_REQUESTS):
        raise H1ModuleResourceError("h1_module_checkpoint_invalid")
    for key, maximum in (
        ("target_requests_sent", MAX_GRAPH_REQUESTS), ("total_bytes", MAX_GRAPH_BYTES),
        ("unresolved_dynamic_imports", MAX_GRAPH_BYTES),
    ):
        if type(state[key]) is not int or not 0 <= state[key] <= maximum:
            raise H1ModuleResourceError("h1_module_checkpoint_invalid")
    queue = deque(roots)
    known = set(roots)
    scheduled = set(roots)
    candidates = [{"url": url, "resource_type": "script", "top_page_url": reviewed["source_url"]}
                  for url in roots]
    total_bytes = unresolved = metadata_bytes = 0
    for source in state["module_sources"]:
        if (type(source) is not dict or set(source) != _MODULE_SOURCE_KEYS
                or not queue or source["url"] != queue.popleft()
                or type(source["sha256"]) is not str
                or re.fullmatch(r"[0-9a-f]{64}", source["sha256"]) is None
                or type(source["bytes"]) is not int or not 0 <= source["bytes"] <= MAX_MODULE_BYTES
                or type(source["unresolved_dynamic_imports"]) is not int
                or not 0 <= source["unresolved_dynamic_imports"] <= source["bytes"]):
            raise H1ModuleResourceError("h1_module_checkpoint_invalid")
        for key in ("dependencies", "static_dependencies", "deferred_dependencies"):
            values = source[key]
            if (type(values) is not list or len(values) > MAX_MODULE_CATALOG
                    or any(type(url) is not str for url in values)
                    or len(set(values)) != len(values)):
                raise H1ModuleResourceError("h1_module_checkpoint_invalid")
            for url in values:
                exact_native_resource_url(url)
        if set(source["dependencies"]) != (
            set(source["static_dependencies"]) | set(source["deferred_dependencies"])
        ):
            raise H1ModuleResourceError("h1_module_checkpoint_invalid")
        total_bytes += source["bytes"]
        unresolved += source["unresolved_dynamic_imports"]
        metadata_bytes += len(_encoded_metadata(source))
        for dependency in source["dependencies"]:
            if dependency not in known:
                if len(known) >= MAX_MODULE_CATALOG:
                    raise H1ModuleResourceError("h1_module_graph_catalog_limit")
                known.add(dependency)
                candidates.append({
                    "url": dependency, "resource_type": "script", "top_page_url": reviewed["source_url"],
                })
        for dependency in source["static_dependencies"]:
            if dependency not in scheduled and (
                snapshot.allows_native_resource(dependency) or dependency in approved_scripts
            ):
                if len(scheduled) >= MAX_GRAPH_REQUESTS:
                    raise H1ModuleResourceError("h1_module_graph_request_limit")
                scheduled.add(dependency)
                queue.append(dependency)
    if (total_bytes != state["total_bytes"] or unresolved != state["unresolved_dynamic_imports"]
            or total_bytes > MAX_GRAPH_BYTES or metadata_bytes > MAX_MODULE_METADATA_BYTES
            or list(queue) != state["pending_urls"]
            or state["target_requests_sent"] != len(state["module_sources"]) + (state["status"] == "in_flight")
            or (state["status"] == "complete") != (not queue)
            or state["in_flight_url"] != (queue[0] if state["status"] == "in_flight" and queue else None)):
        raise H1ModuleResourceError("h1_module_checkpoint_invalid")
    if state["status"] == "in_flight":
        raise H1ModuleResourceError("h1_module_checkpoint_dispatch_uncertain")
    return queue, scheduled, candidates, metadata_bytes


def _batch_context(manifest, snapshot, researcher_username, root_script_urls):
    reviewed = review_native_resource_manifest(manifest, snapshot)
    if not isinstance(researcher_username, str) or _RESEARCHER.fullmatch(researcher_username) is None:
        raise H1ModuleResourceError("h1_module_observation_context_invalid")
    approved_scripts = {
        item["url"] for item in reviewed["resources"] if item["resource_type"] == "script"
    }
    roots = list(root_script_urls) if root_script_urls is not None else [
        item["url"] for item in reviewed["resources"] if item["resource_type"] == "script"
    ]
    if (not roots or len(roots) > MAX_GRAPH_REQUESTS
            or any(type(url) is not str or url not in approved_scripts for url in roots)
            or len(set(roots)) != len(roots)):
        raise H1ModuleResourceError("h1_module_root_binding_invalid")
    context_sha256 = hashlib.sha256(_encoded_metadata({
        "manifest": reviewed, "researcher_username": researcher_username,
        "root_script_urls": roots, "catalog_limit": MAX_MODULE_CATALOG,
        "request_limit": MAX_GRAPH_REQUESTS, "batch_request_limit": MAX_GRAPH_BATCH_REQUESTS,
        "batch_seconds": MAX_GRAPH_BATCH_SECONDS,
    })).hexdigest()
    return reviewed, approved_scripts, roots, context_sha256


def _completed_graph(reviewed, roots, current, candidates):
    graph = {
        "source_url": reviewed["source_url"], "root_script_urls": roots,
        "module_sources": current["module_sources"], "resource_candidates": candidates,
        "unresolved_dynamic_imports": current["unresolved_dynamic_imports"],
    }
    encoded = _encoded_metadata(graph)
    if len(encoded) > MAX_GRAPH_METADATA_BYTES:
        raise H1ModuleResourceError("h1_module_graph_metadata_limit")
    graph.update(total_bytes=current["total_bytes"], target_requests_sent=current["target_requests_sent"],
                 graph_sha256=hashlib.sha256(encoded).hexdigest())
    return graph


def validate_completed_module_graph(
    *, manifest: dict[str, Any], snapshot: H1ActiveSnapshot, researcher_username: str,
    state: dict[str, Any], graph: dict[str, Any], root_script_urls: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Reconstruct completed private evidence without requests or side effects.

    This checks retained structure and context, not independent authenticity of
    arbitrary source metadata. The caller still protects the private checkpoint
    and revalidates the signed collection's authority before using this result.
    """
    reviewed, approved_scripts, roots, context_sha256 = _batch_context(
        manifest, snapshot, researcher_username, root_script_urls,
    )
    current = _isolated_batch_state(state)
    queue, _, candidates, _ = _batch_frontier(
        current, context_sha256=context_sha256, roots=roots, reviewed=reviewed,
        snapshot=snapshot, approved_scripts=approved_scripts,
    )
    if queue or current["status"] != "complete":
        raise H1ModuleResourceError("h1_module_checkpoint_not_completed")
    expected = _completed_graph(reviewed, roots, current, candidates)
    if type(graph) is not dict or graph != expected:
        raise H1ModuleResourceError("h1_module_completed_graph_changed")
    return expected


async def observe_native_module_graph_batch(
    *, manifest: dict[str, Any], snapshot: H1ActiveSnapshot,
    researcher_username: str, pacer: H1RequestPacer, client: httpx.AsyncClient,
    authorize_request: Callable[[], None], checkpoint: Callable[[dict[str, Any]], None],
    state: dict[str, Any] | None = None, root_script_urls: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Advance one separately authorized, privately retained module graph batch.

    No incomplete graph is returned for resource review. The caller must hold an
    exclusive durable claim and persist each checkpoint synchronously. A claim
    with an uncertain GET remains unavailable for automatic continuation. Each
    successful source is committed independently so completed batches never
    refetch it; all callbacks and requests remain within current authority.
    """
    reviewed, approved_scripts, roots, context_sha256 = _batch_context(
        manifest, snapshot, researcher_username, root_script_urls,
    )
    if (not isinstance(client, httpx.AsyncClient) or not isinstance(pacer, H1RequestPacer)
            or pacer._interval < 1.0 or not callable(authorize_request) or not callable(checkpoint)):
        raise H1ModuleResourceError("h1_module_observation_context_invalid")
    current = _isolated_batch_state(state) if state is not None else {
        "schema_version": 1, "context_sha256": context_sha256, "status": "ready",
        "module_sources": [], "pending_urls": list(roots), "target_requests_sent": 0,
        "total_bytes": 0, "unresolved_dynamic_imports": 0, "in_flight_url": None,
    }
    queue, scheduled, candidates, metadata_bytes = _batch_frontier(
        current, context_sha256=context_sha256, roots=roots, reviewed=reviewed,
        snapshot=snapshot, approved_scripts=approved_scripts,
    )
    known = {item["url"] for item in candidates}
    batch_requests = 0
    deadline = time.monotonic() + MAX_GRAPH_BATCH_SECONDS
    url = queue[0] if queue else roots[0]
    source_sha256 = source_bytes = response_status = None

    def persist() -> None:
        authorize_request()
        checkpoint(_isolated_batch_state(current))

    persist()
    try:
        while queue and batch_requests < MAX_GRAPH_BATCH_REQUESTS:
            # Leave a bounded request window after pacing. A short remaining
            # batch pauses at a source boundary, never halfway through a source.
            pacing_seconds = deadline - time.monotonic() - _REQUEST_SECONDS
            if pacing_seconds <= 0:
                break
            authorize_request()
            try:
                await asyncio.wait_for(pacer.before_request(), timeout=pacing_seconds)
            except TimeoutError:
                break
            remaining = deadline - time.monotonic()
            if remaining <= _REQUEST_SECONDS:
                break
            url = queue[0]
            source_sha256 = source_bytes = response_status = None
            if current["target_requests_sent"] >= MAX_GRAPH_REQUESTS:
                raise H1ModuleResourceError("h1_module_graph_request_limit")
            if not snapshot.allows_native_resource(url) and url not in approved_scripts:
                raise H1ModuleResourceError("h1_module_checkpoint_scope_changed")
            current.update(status="in_flight", in_flight_url=url)
            current["target_requests_sent"] += 1
            persist()
            request = httpx.Request(
                "GET", url,
                headers={"Accept": "application/javascript, text/javascript",
                         "X-HackerOne-Research": researcher_username},
                extensions={"timeout": httpx.Timeout(min(_REQUEST_SECONDS, remaining)).as_dict()},
            )
            authorize_request()
            batch_requests += 1
            async with asyncio.timeout(remaining):
                response = await client.send(request, auth=None, follow_redirects=False, stream=True)
                response_status = response.status_code
                try:
                    if response.status_code != 200:
                        raise H1ModuleResourceError("h1_module_source_http_status")
                    media_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                    if media_type not in _JAVASCRIPT_TYPES:
                        raise H1ModuleResourceError("h1_module_source_media_type_unsupported")
                    source = bytearray()
                    async for chunk in response.aiter_bytes(chunk_size=_READ_CHUNK_BYTES):
                        if len(source) + len(chunk) > MAX_MODULE_BYTES:
                            raise H1ModuleResourceError("h1_module_source_too_large")
                        if current["total_bytes"] + len(source) + len(chunk) > MAX_GRAPH_BYTES:
                            raise H1ModuleResourceError("h1_module_graph_byte_limit")
                        source.extend(chunk)
                finally:
                    await response.aclose()
                body = bytes(source)
                source_sha256 = hashlib.sha256(body).hexdigest()
                source_bytes = len(body)
                parsed = await asyncio.to_thread(
                    parse_module_imports, body, module_url=url, deadline=deadline,
                    catalog_limit=MAX_MODULE_CATALOG,
                )
            module_source = {
                "url": url, "sha256": source_sha256, "bytes": source_bytes, **parsed,
            }
            new_metadata_bytes = metadata_bytes + len(_encoded_metadata(module_source))
            if new_metadata_bytes > MAX_MODULE_METADATA_BYTES:
                raise H1ModuleResourceError("h1_module_graph_metadata_limit")
            for dependency in parsed["dependencies"]:
                if dependency not in known:
                    if len(known) >= MAX_MODULE_CATALOG:
                        raise H1ModuleResourceError("h1_module_graph_catalog_limit")
                    known.add(dependency)
                    candidates.append({
                        "url": dependency, "resource_type": "script", "top_page_url": reviewed["source_url"],
                    })
            queue.popleft()
            for dependency in parsed["static_dependencies"]:
                if dependency not in scheduled and (
                    snapshot.allows_native_resource(dependency) or dependency in approved_scripts
                ):
                    if len(scheduled) >= MAX_GRAPH_REQUESTS:
                        raise H1ModuleResourceError("h1_module_graph_request_limit")
                    scheduled.add(dependency)
                    queue.append(dependency)
            current["module_sources"].append(module_source)
            current["total_bytes"] += source_bytes
            current["unresolved_dynamic_imports"] += parsed["unresolved_dynamic_imports"]
            current["pending_urls"] = list(queue)
            current.update(status="ready" if queue else "complete", in_flight_url=None)
            metadata_bytes = new_metadata_bytes
            persist()
    except H1ModuleResourceError as exc:
        raise exc.with_request(
            source_url=url, target_requests_sent=batch_requests, source_sha256=source_sha256,
            source_bytes=source_bytes, response_status=response_status,
        ) from exc
    except TimeoutError as exc:
        raise H1ModuleResourceError(
            "h1_module_graph_timeout", source_url=url, target_requests_sent=batch_requests,
        ) from exc
    except httpx.HTTPError as exc:
        raise H1ModuleResourceError(
            "h1_module_source_transport_failure", source_url=url,
            target_requests_sent=batch_requests, response_status=response_status,
        ) from exc
    authorize_request()
    graph = None
    if not queue:
        graph = _completed_graph(reviewed, roots, current, candidates)
    return {"complete": not queue, "state": _isolated_batch_state(current), "graph": graph,
            "batch_requests_sent": batch_requests}


__all__ = [
    "H1ModuleResourceError", "observe_native_module_graph", "parse_module_imports",
    "observe_native_module_graph_batch", "validate_completed_module_graph", "resolve_module_import",
]
