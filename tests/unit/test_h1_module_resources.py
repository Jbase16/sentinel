"""Module dependency evidence never executes code or expands fetch authority."""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import time

import httpx
import pytest

from core.bounty import h1_module_resources as modules
from core.bounty.h1_request_pacing import H1RequestPacer
from core.foundry.authorization import AuthorizationDenied
from tests.unit.test_h1_native_resources import RESOURCE, SOURCE, _dependency_manifest, _manifest, _snapshot


class _Pacer(H1RequestPacer):
    def __init__(self):
        super().__init__(minimum_interval_seconds=1.0)
        self.calls = 0

    async def before_request(self):
        self.calls += 1


def test_parser_extracts_real_syntax_not_comments_regexes_or_strings():
    source = br'''
        // import './comment.js';
        const text = "import './string.js'";
        const expression = /import\('.\/regex.js'\)/;
        import x from "./one.js";
        import './side.js';
        export {x} from '../shared/two.js';
        export * from '/three.js';
        import(/* comment */ './dynamic.js');
        import('./one.js');
        obj.import('./method.js');
        const template = `import('./template.js')`;
        import(variable);
        import(`./${name}.js`);
        import.meta.url;
    '''
    parsed = modules.parse_module_imports(source, module_url='https://static.example.test/js/root.js')
    assert parsed == {
        "dependencies": [
            'https://static.example.test/js/one.js',
            'https://static.example.test/js/side.js',
            'https://static.example.test/shared/two.js',
            'https://static.example.test/three.js',
            'https://static.example.test/js/dynamic.js',
        ],
        "static_dependencies": [
            'https://static.example.test/js/one.js',
            'https://static.example.test/js/side.js',
            'https://static.example.test/shared/two.js',
            'https://static.example.test/three.js',
        ],
        "deferred_dependencies": [
            'https://static.example.test/js/dynamic.js',
            'https://static.example.test/js/one.js',
        ],
        "unresolved_dynamic_imports": 2,
    }


def test_parser_decodes_parser_identified_string_escapes_and_canonical_paths():
    parsed = modules.parse_module_imports(
        br'''import "./\u0061.js"; export * from '\x2e/dir/../b.js';
            import "https://CDN.example.com/x/../c.js?v=1";
            import '//cdn.example.com/c.js?v=1';''',
        module_url=RESOURCE,
    )
    assert parsed["dependencies"] == [
        'https://static.example.test/a.js', 'https://static.example.test/b.js',
        'https://cdn.example.com/c.js?v=1',
    ]


@pytest.mark.parametrize('name', [
    'if', 'else', 'for', 'do', 'in', 'class', 'const', 'break', 'case', 'catch',
    'debugger', 'export', 'extends', 'false', 'finally', 'instanceof', 'new',
    'null', 'super', 'switch', 'this', 'throw', 'true', 'try', 'var', 'void',
    'while', 'with', 'default',
])
def test_parser_accepts_reserved_module_import_names_with_valid_local_alias(name):
    source = f'import {{{name} as local}} from "./real.js"; export {{local}};'.encode()
    parsed = modules.parse_module_imports(source, module_url=RESOURCE)
    assert parsed == {
        'dependencies': ['https://static.example.test/real.js'],
        'static_dependencies': ['https://static.example.test/real.js'],
        'deferred_dependencies': [],
        'unresolved_dynamic_imports': 0,
    }


def test_reserved_import_name_repair_preserves_comment_and_literal_offsets():
    source = b'import {if /* comment */ as local, else as other} from "./real.js";'
    parsed = modules.parse_module_imports(source, module_url=RESOURCE)
    assert parsed['dependencies'] == ['https://static.example.test/real.js']


@pytest.mark.parametrize('name', ['if', 'else', 'return', 'throw', 'class', 'default', 'const'])
@pytest.mark.parametrize('reexport', [False, True])
def test_parser_accepts_reserved_exported_aliases_without_changing_dependencies(name, reexport):
    source = (
        f'export {{remote as {name}}} from "./real.js";' if reexport else
        f'const local=1; export {{local as {name}}}; import "./real.js";'
    ).encode()
    parsed = modules.parse_module_imports(source, module_url=RESOURCE)
    assert parsed['dependencies'] == ['https://static.example.test/real.js']


@pytest.mark.parametrize('source', [
    b'import {if} from "./real.js";',
    b'import {if as} from "./real.js";',
    b'import {if as if} from "./real.js";',
    b'import {if as await} from "./real.js";',
    b'import {if as eval} from "./real.js";',
    b'import {if as alias extra} from "./real.js";',
    b'import {other if as alias} from "./real.js";',
    b'import {if as alias} from "./real.js"; const = 1;',
    b'const local=1; export {local as if extra};',
    b'const local=1; export {local as if}; const = 1;',
    b'export {if};',
])
def test_reserved_name_repair_does_not_accept_nearby_invalid_syntax(source):
    with pytest.raises(modules.H1ModuleResourceError, match='syntax_unsupported'):
        modules.parse_module_imports(source, module_url=RESOURCE)


def test_reserved_name_repair_preserves_original_error_offsets_and_source_hash():
    source = b'import {if as alias} from "./real.js"; const = 1;'
    with pytest.raises(modules.H1ModuleResourceError) as caught:
        modules.parse_module_imports(source, module_url=RESOURCE)
    diagnostic = caught.value.diagnostic
    assert diagnostic['source_sha256'] == hashlib.sha256(source).hexdigest()
    assert diagnostic['source_bytes'] == len(source)
    assert any(span['start_byte'] >= source.index(b'const') for span in diagnostic['parse_error_ranges'])


@pytest.mark.parametrize("source, error", [
    (b'import "bare-package";', 'resolution_unsupported'),
    (b'import "data:text/javascript,void(0)";', 'resolution_unsupported'),
    (b'import "http://cdn.example.com/a.js";', 'resolution_unsupported'),
    (b'import "./a.js#fragment";', 'url_invalid'),
    (b'import "./%61.js";', 'url_invalid'),
    (b'import "https://user:pass@cdn.example.com/a.js";', 'url_invalid'),
    (b'import "./space name.js";', 'url_invalid'),
    (b'import "///cdn.vendor.com/a.js";', 'url_invalid'),
    (b'import "https:///cdn.vendor.com/a.js";', 'url_invalid'),
    (b'import "https://";', 'url_invalid'),
    (b'import "./a.js?";', 'url_invalid'),
    (b'import x from "./a.json" with {type:"json"};', 'attributes_unsupported'),
    (b'import("./a.json", {with:{type:"json"}});', 'attributes_unsupported'),
    (b'import { from "./a.js";', 'syntax_unsupported'),
    (b'const x="\xff";', 'encoding_unsupported'),
    (br'import "./\u{110000}.js";', 'literal_invalid'),
])
def test_parser_refuses_unsupported_or_ambiguous_sources(source, error):
    with pytest.raises(modules.H1ModuleResourceError, match=error):
        modules.parse_module_imports(source, module_url=RESOURCE)


def test_parser_bounds_bytes_imports_and_deadline(monkeypatch):
    monkeypatch.setattr(modules, "MAX_MODULE_BYTES", 4)
    with pytest.raises(modules.H1ModuleResourceError, match="source_too_large"):
        modules.parse_module_imports(b'12345', module_url=RESOURCE)
    monkeypatch.setattr(modules, "MAX_MODULE_BYTES", 1024)
    monkeypatch.setattr(modules, "MAX_MODULE_RESOURCES", 1)
    with pytest.raises(modules.H1ModuleResourceError, match="resource_limit"):
        modules.parse_module_imports(b'import "./a.js"; import "./b.js";', module_url=RESOURCE)
    with pytest.raises(modules.H1ModuleResourceError, match="timeout"):
        modules.parse_module_imports(b'const x=1;', module_url=RESOURCE, deadline=time.monotonic() - 1)


@pytest.mark.asyncio
async def test_graph_recurses_once_with_no_client_credentials_or_redirects(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    manifest = _manifest(snapshot.required_basis_marker)
    a = 'https://static.example.test/a.js'
    b = 'https://static.example.test/b.js'
    outside = 'https://cdn.vendor.com/outside.js'
    sources = {
        RESOURCE: f'import "./a.js"; export * from "{outside}";'.encode(),
        a: b'import "./b.js"; import "./application.js?v=1"; import(variable);',
        b: b'export const ok=1;',
    }
    sent = []

    def handler(request):
        sent.append(str(request.url))
        assert request.method == "GET"
        assert request.headers['X-HackerOne-Research'] == 'owned_researcher'
        assert all(name not in request.headers for name in ('cookie', 'authorization', 'x-private', 'referer'))
        return httpx.Response(200, headers={"content-type": "application/javascript", "set-cookie": "secret=cookie; Secure"}, content=sources[str(request.url)])

    pacer = _Pacer()
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), auth=('private', 'password'),
        cookies={'private': 'cookie'}, headers={'X-Private': 'secret'}, follow_redirects=True,
    ) as client:
        graph = await modules.observe_native_module_graph(
            authorize_request=lambda: None,
            manifest=manifest, snapshot=snapshot, researcher_username='owned_researcher',
            pacer=pacer, client=client,
        )
    assert sent == [RESOURCE, a, b]
    assert graph['target_requests_sent'] == pacer.calls == 3
    assert graph['total_bytes'] == sum(map(len, sources.values()))
    assert graph['unresolved_dynamic_imports'] == 1
    assert {x['url'] for x in graph['resource_candidates']} == {RESOURCE, a, b, outside}
    assert all(x['top_page_url'] == SOURCE and x['resource_type'] == 'script' for x in graph['resource_candidates'])
    assert graph['module_sources'][0]['sha256'] == hashlib.sha256(sources[RESOURCE]).hexdigest()
    assert graph['module_sources'][0]['dependencies'] == [a, outside]
    assert 'export const' not in json.dumps(graph)
    material = {key: graph[key] for key in (
        'source_url', 'root_script_urls', 'module_sources', 'resource_candidates', 'unresolved_dynamic_imports',
    )}
    assert graph['graph_sha256'] == hashlib.sha256(json.dumps(
        material, sort_keys=True, separators=(',', ':'),
    ).encode()).hexdigest()


@pytest.mark.asyncio
async def test_graph_can_fetch_exact_preapproved_dependency_but_not_its_neighbor(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    manifest = _dependency_manifest(snapshot.required_basis_marker)
    approved = manifest['resources'][1]['url']
    neighbor = 'https://cdn.vendor.com/neighbor.js'
    sent = []

    def handler(request):
        sent.append(str(request.url))
        source = f'import "{approved}";' if str(request.url) == RESOURCE else 'import "./neighbor.js";'
        return httpx.Response(200, headers={'content-type': 'text/javascript; charset=utf-8'}, text=source)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        graph = await modules.observe_native_module_graph(
            authorize_request=lambda: None,
            manifest=manifest, snapshot=snapshot, researcher_username='owned_researcher',
            pacer=_Pacer(), client=client, root_script_urls=[RESOURCE],
        )
    assert sent == [RESOURCE, approved]
    assert neighbor in {x['url'] for x in graph['resource_candidates']}


@pytest.mark.asyncio
@pytest.mark.parametrize('select_lazy_root', [False, True])
async def test_deferred_module_is_candidate_without_fetch_unless_selected_root(monkeypatch, select_lazy_root):
    snapshot = _snapshot(monkeypatch)
    manifest = _manifest(snapshot.required_basis_marker)
    lazy = 'https://static.example.test/lazy.js'
    if select_lazy_root:
        manifest['resources'].append({'url': lazy, 'resource_type': 'script', 'top_page_url': SOURCE})
    sent = []

    def handler(request):
        sent.append(str(request.url))
        return httpx.Response(200, headers={'content-type': 'text/javascript'}, content=(
            b'import("./lazy.js");' if str(request.url) == RESOURCE else b'export const ready=true;'
        ))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        graph = await modules.observe_native_module_graph(
            authorize_request=lambda: None,
            manifest=manifest, snapshot=snapshot, researcher_username='owned_researcher',
            pacer=_Pacer(), client=client,
        )
    assert sent == ([RESOURCE, lazy] if select_lazy_root else [RESOURCE])
    assert {x['url'] for x in graph['resource_candidates']} == {RESOURCE, lazy}
    assert graph['module_sources'][0]['static_dependencies'] == []
    assert graph['module_sources'][0]['deferred_dependencies'] == [lazy]
    assert graph['module_sources'][0]['dependencies'] == [lazy]


@pytest.mark.asyncio
async def test_static_import_still_fetches_a_previously_deferred_candidate(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    child = 'https://static.example.test/child.js'
    shared = 'https://static.example.test/shared.js'
    sources = {
        RESOURCE: b'import("./shared.js"); import "./child.js";',
        child: b'import "./shared.js";',
        shared: b'export const ready=true;',
    }
    sent = []

    def handler(request):
        sent.append(str(request.url))
        return httpx.Response(200, headers={'content-type': 'text/javascript'}, content=sources[str(request.url)])

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        graph = await modules.observe_native_module_graph(
            authorize_request=lambda: None,
            manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
            researcher_username='owned_researcher', pacer=_Pacer(), client=client,
        )
    assert sent == [RESOURCE, child, shared]
    assert graph['target_requests_sent'] == 3
    assert len(graph['resource_candidates']) == 3


@pytest.mark.asyncio
@pytest.mark.parametrize('roots', [[], ['https://cdn.vendor.com/unapproved.js'], [RESOURCE, RESOURCE]])
async def test_graph_refuses_unapproved_or_ambiguous_roots_before_traffic(monkeypatch, roots):
    snapshot = _snapshot(monkeypatch)
    sent = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: sent.append(req))) as client:
        with pytest.raises(modules.H1ModuleResourceError, match='root_binding_invalid'):
            await modules.observe_native_module_graph(
                authorize_request=lambda: None,
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=_Pacer(), client=client,
                root_script_urls=roots,
            )
    assert sent == []


@pytest.mark.asyncio
@pytest.mark.parametrize('kind', ['redirect', 'html', 'json', 'transport', 'syntax'])
async def test_graph_refuses_failed_resources_without_partial_result(monkeypatch, kind):
    snapshot = _snapshot(monkeypatch)
    sent = []

    def handler(request):
        sent.append(str(request.url))
        if kind == 'transport':
            raise httpx.ConnectError('private transport details', request=request)
        if kind == 'redirect':
            return httpx.Response(302, headers={'location': 'https://outside.vendor.com/redirected.js'})
        return httpx.Response(200, headers={'content-type': {
            'html': 'text/html', 'json': 'application/json', 'syntax': 'text/javascript',
        }[kind]}, content=b'import { from "./broken.js";')

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True) as client:
        with pytest.raises(modules.H1ModuleResourceError) as caught:
            await modules.observe_native_module_graph(
                authorize_request=lambda: None,
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=_Pacer(), client=client,
            )
    assert str(caught.value).startswith('h1_module_')
    assert 'private transport details' not in str(caught.value)
    assert caught.value.diagnostic['source_url'] == RESOURCE
    assert caught.value.diagnostic['target_requests_sent'] == 1
    if kind == 'syntax':
        diagnostic = caught.value.diagnostic
        assert len(diagnostic['source_sha256']) == 64
        assert diagnostic['source_bytes'] == len(b'import { from "./broken.js";')
        assert 1 <= len(diagnostic['parse_error_ranges']) <= 8
    elif kind == 'redirect':
        assert caught.value.diagnostic['response_status'] == 302
    assert sent == [RESOURCE]


@pytest.mark.asyncio
@pytest.mark.parametrize('limit', ['file', 'graph', 'resources'])
async def test_graph_stops_before_exceeding_file_graph_or_resource_bound(monkeypatch, limit):
    snapshot = _snapshot(monkeypatch)
    sent = []
    body = b'import "./a.js";'
    if limit == 'file':
        monkeypatch.setattr(modules, 'MAX_MODULE_BYTES', len(body) - 1)
    elif limit == 'graph':
        monkeypatch.setattr(modules, 'MAX_GRAPH_BYTES', len(body) + 1)
    else:
        monkeypatch.setattr(modules, 'MAX_MODULE_RESOURCES', 1)

    def handler(request):
        sent.append(str(request.url))
        # The byte gate applies after decompression, not Content-Length.
        return httpx.Response(200, headers={
            'content-type': 'text/javascript', 'content-encoding': 'gzip',
        }, content=gzip.compress(body))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(modules.H1ModuleResourceError, match={
            'file': 'source_too_large', 'graph': 'byte_limit', 'resources': 'resource_limit',
        }[limit]):
            await modules.observe_native_module_graph(
                authorize_request=lambda: None,
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=_Pacer(), client=client,
            )
    assert len(sent) == (2 if limit == 'graph' else 1)


@pytest.mark.asyncio
async def test_graph_deadline_covers_pacing_before_any_request(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    monkeypatch.setattr(modules, 'MAX_GRAPH_SECONDS', 0.01)
    pacer = _Pacer()

    async def slow():
        await asyncio.sleep(1)

    monkeypatch.setattr(pacer, 'before_request', slow)
    sent = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: sent.append(req))) as client:
        with pytest.raises(modules.H1ModuleResourceError, match='timeout'):
            await modules.observe_native_module_graph(
                authorize_request=lambda: None,
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=pacer, client=client,
            )
    assert sent == []


@pytest.mark.asyncio
@pytest.mark.parametrize('limit', ['MAX_MODULE_METADATA_BYTES', 'MAX_GRAPH_METADATA_BYTES'])
async def test_graph_bounds_serialized_module_and_total_metadata(monkeypatch, limit):
    snapshot = _snapshot(monkeypatch)
    monkeypatch.setattr(modules, limit, 1)
    sent = []

    def handler(request):
        sent.append(str(request.url))
        return httpx.Response(200, headers={'content-type': 'text/javascript'}, content=b'export const ok=1;')

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(modules.H1ModuleResourceError, match='graph_metadata_limit'):
            await modules.observe_native_module_graph(
                authorize_request=lambda: None,
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=_Pacer(), client=client,
            )
    assert sent == [RESOURCE]


@pytest.mark.asyncio
async def test_graph_refuses_fast_pacer_and_changed_manifest_before_traffic(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    sent = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: sent.append(req))) as client:
        with pytest.raises(modules.H1ModuleResourceError, match='context_invalid'):
            await modules.observe_native_module_graph(
                authorize_request=lambda: None,
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher',
                pacer=H1RequestPacer(minimum_interval_seconds=0.25), client=client,
            )
        with pytest.raises(ValueError, match='binding_invalid'):
            await modules.observe_native_module_graph(
                authorize_request=lambda: None,
                manifest=_manifest(), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=_Pacer(), client=client,
            )
    assert sent == []


@pytest.mark.asyncio
@pytest.mark.parametrize('expiry', ['after_pacing', 'before_second_request'])
async def test_graph_rechecks_authority_around_pacing_and_each_request(monkeypatch, expiry):
    snapshot = _snapshot(monkeypatch)
    sent = []
    expired = False
    checks = 0
    pacer = _Pacer()

    def authorize():
        nonlocal checks
        checks += 1
        if expired:
            raise AuthorizationDenied('test grant expired')

    async def pace():
        nonlocal expired
        pacer.calls += 1
        if expiry == 'after_pacing':
            expired = True

    def handler(request):
        nonlocal expired
        sent.append(str(request.url))
        if expiry == 'before_second_request':
            expired = True
        return httpx.Response(200, headers={'content-type': 'text/javascript'}, content=b'import "./next.js";')

    monkeypatch.setattr(pacer, 'before_request', pace)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(AuthorizationDenied, match='expired'):
            await modules.observe_native_module_graph(
                authorize_request=authorize,
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=pacer, client=client,
            )
    assert len(sent) == (0 if expiry == 'after_pacing' else 1)
    assert pacer.calls == 1
    assert checks == (2 if expiry == 'after_pacing' else 3)


@pytest.mark.asyncio
async def test_graph_requires_callable_authorizer_before_traffic(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    sent = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda req: sent.append(req))) as client:
        with pytest.raises(modules.H1ModuleResourceError, match='context_invalid'):
            await modules.observe_native_module_graph(
                authorize_request=None,
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=_Pacer(), client=client,
            )
    assert sent == []


@pytest.mark.asyncio
async def test_failing_child_diagnostic_binds_exact_source_and_request_count(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    child = 'https://static.example.test/child.js'
    broken = b'const PRIVATE_RAW_SOURCE = ;'

    def handler(request):
        return httpx.Response(200, headers={'content-type': 'text/javascript'}, content=(
            b'import "./child.js";' if str(request.url) == RESOURCE else broken
        ))

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(modules.H1ModuleResourceError, match='syntax_unsupported') as caught:
            await modules.observe_native_module_graph(
                authorize_request=lambda: None,
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=_Pacer(), client=client,
            )
    diagnostic = caught.value.diagnostic
    assert diagnostic['source_url'] == child
    assert diagnostic['source_sha256'] == hashlib.sha256(broken).hexdigest()
    assert diagnostic['source_bytes'] == len(broken)
    assert diagnostic['target_requests_sent'] == 2
    assert diagnostic['response_status'] == 200
    assert 'PRIVATE_RAW_SOURCE' not in json.dumps(diagnostic)
    assert 1 <= len(diagnostic['parse_error_ranges']) <= 8
    for span in diagnostic['parse_error_ranges']:
        assert 0 <= span['start_byte'] <= span['end_byte'] <= len(broken)
    diagnostic['parse_error_ranges'][0]['start_byte'] = -1
    assert caught.value.diagnostic['parse_error_ranges'][0]['start_byte'] >= 0


@pytest.mark.parametrize('kwargs', [
    {'source_url': 'https://user:secret@cdn.example.com/a.js'},
    {'source_sha256': 'not a hash'},
    {'source_bytes': 8 * 1024 * 1024 + 1},
    {'target_requests_sent': 513},
    {'parse_error_ranges': [(1, 2)] * 9},
    {'source_bytes': 1, 'parse_error_ranges': [(0, 2)]},
])
def test_failure_diagnostic_rejects_unbounded_or_invalid_metadata(kwargs):
    with pytest.raises(ValueError):
        modules.H1ModuleResourceError('h1_module_source_syntax_unsupported', **kwargs)


def test_large_import_catalog_is_explicit_and_does_not_change_legacy_parser_budget():
    source = b''.join(f'import "./part-{index}.js";'.encode() for index in range(653))
    source += b'import("./deferred.js");'
    with pytest.raises(modules.H1ModuleResourceError, match='resource_limit'):
        modules.parse_module_imports(source, module_url=RESOURCE)
    parsed = modules.parse_module_imports(
        source, module_url=RESOURCE, catalog_limit=modules.MAX_MODULE_CATALOG,
    )
    assert len(parsed['static_dependencies']) == 653
    assert len(parsed['deferred_dependencies']) == 1
    assert len(parsed['dependencies']) == 654
    for limit in [True, 0, modules.MAX_MODULE_CATALOG + 1]:
        with pytest.raises(modules.H1ModuleResourceError, match='catalog_limit_invalid'):
            modules.parse_module_imports(source, module_url=RESOURCE, catalog_limit=limit)


@pytest.mark.asyncio
async def test_large_graph_resumes_private_checkpoints_without_refetch_or_partial_graph(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    root_body = b''.join(f'import "./part-{index}.js";'.encode() for index in range(653))
    root_body += b'import("./deferred.js"); export * from "https://cdn.vendor.com/outside.js";'
    sent, checkpoints = [], []

    def handler(request):
        sent.append(str(request.url))
        assert request.method == 'GET'
        assert request.headers['X-HackerOne-Research'] == 'owned_researcher'
        assert all(key not in request.headers for key in ('cookie', 'authorization', 'x-private', 'referer'))
        assert checkpoints[-1]['status'] == 'in_flight'
        assert checkpoints[-1]['in_flight_url'] == str(request.url)
        assert checkpoints[-1]['target_requests_sent'] == len(sent)
        return httpx.Response(200, headers={'content-type': 'text/javascript', 'set-cookie': 'private=secret'},
                              content=root_body if str(request.url) == RESOURCE else b'export const ready=1;')

    state = None
    batches = []
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), auth=('private', 'password'),
        headers={'X-Private': 'secret'}, cookies={'private': 'secret'}, follow_redirects=True,
    ) as client:
        for _ in range(6):
            result = await modules.observe_native_module_graph_batch(
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=_Pacer(), client=client,
                authorize_request=lambda: None, checkpoint=checkpoints.append, state=state,
            )
            state = json.loads(json.dumps(result['state']))
            batches.append(result['batch_requests_sent'])
            if not result['complete']:
                assert result['graph'] is None
                assert state['status'] == 'ready' and state['pending_urls']
        assert result['complete'] and state['status'] == 'complete'
        assert batches == [128, 128, 128, 128, 128, 14]
        assert len(sent) == len(set(sent)) == 654
        graph = result['graph']
        assert graph['target_requests_sent'] == 654
        assert len(graph['module_sources']) == 654
        assert len(graph['resource_candidates']) == 656
        assert not any(url.endswith(('/deferred.js', '/outside.js')) for url in sent)
        assert not state['pending_urls']
        assert 'export const ready' not in json.dumps(state)
        completed = await modules.observe_native_module_graph_batch(
            manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
            researcher_username='owned_researcher', pacer=_Pacer(), client=client,
            authorize_request=lambda: None, checkpoint=checkpoints.append, state=state,
        )
    assert completed['graph'] == graph and completed['batch_requests_sent'] == 0
    assert len(sent) == 654


async def _single_source_checkpoint(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    monkeypatch.setattr(modules, 'MAX_GRAPH_BATCH_REQUESTS', 1)
    checkpoints = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(
        200, headers={'content-type': 'text/javascript'}, content=b'import "./child.js";',
    ))) as client:
        result = await modules.observe_native_module_graph_batch(
            manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
            researcher_username='owned_researcher', pacer=_Pacer(), client=client,
            authorize_request=lambda: None, checkpoint=checkpoints.append,
        )
    return snapshot, result['state'], checkpoints


@pytest.mark.asyncio
@pytest.mark.parametrize('fault', [
    'context', 'frontier', 'requests', 'bytes', 'unresolved', 'source_hash',
    'source_order', 'dependency_membership', 'duplicate_dependency', 'extra_key', 'status',
])
async def test_batch_rejects_changed_private_checkpoint_before_traffic(monkeypatch, fault):
    snapshot, state, _ = await _single_source_checkpoint(monkeypatch)
    if fault == 'context':
        state['context_sha256'] = '0' * 64
    elif fault == 'frontier':
        state['pending_urls'] = [RESOURCE]
    elif fault == 'requests':
        state['target_requests_sent'] += 1
    elif fault == 'bytes':
        state['total_bytes'] += 1
    elif fault == 'unresolved':
        state['unresolved_dynamic_imports'] += 1
    elif fault == 'source_hash':
        state['module_sources'][0]['sha256'] = 'invalid'
    elif fault == 'source_order':
        state['module_sources'][0]['url'] = state['pending_urls'][0]
    elif fault == 'dependency_membership':
        state['module_sources'][0]['static_dependencies'] = []
    elif fault == 'duplicate_dependency':
        state['module_sources'][0]['dependencies'] *= 2
    elif fault == 'status':
        state['status'] = []
    else:
        state['untrusted'] = True
    sent = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: sent.append(request))) as client:
        with pytest.raises(modules.H1ModuleResourceError, match='checkpoint_invalid'):
            await modules.observe_native_module_graph_batch(
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=_Pacer(), client=client,
                authorize_request=lambda: None, checkpoint=lambda value: None, state=state,
            )
    assert sent == []


@pytest.mark.asyncio
@pytest.mark.parametrize('fault', ['redirect', 'html', 'syntax', 'transport', 'expired'])
async def test_failed_or_uncertain_batch_checkpoint_never_replays_automatically(monkeypatch, fault):
    snapshot = _snapshot(monkeypatch)
    checkpoints, sent = [], []
    expired = False

    def authorize():
        if expired:
            raise AuthorizationDenied('owned grant expired')

    def handler(request):
        nonlocal expired
        sent.append(str(request.url))
        if fault == 'transport':
            raise httpx.ConnectError('private details', request=request)
        if fault == 'redirect':
            return httpx.Response(302, headers={'location': 'https://cdn.vendor.com/redirect.js'})
        expired = fault == 'expired'
        return httpx.Response(200, headers={'content-type': 'text/html' if fault == 'html' else 'text/javascript'},
                              content=b'const PRIVATE = ;' if fault == 'syntax' else b'export const ready=1;')

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(AuthorizationDenied if fault == 'expired' else modules.H1ModuleResourceError):
            await modules.observe_native_module_graph_batch(
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=_Pacer(), client=client,
                authorize_request=authorize, checkpoint=checkpoints.append,
            )
        assert checkpoints[-1]['status'] == 'in_flight'
        assert checkpoints[-1]['target_requests_sent'] == 1
        assert checkpoints[-1]['module_sources'] == []
        expired = False
        with pytest.raises(modules.H1ModuleResourceError, match='dispatch_uncertain'):
            await modules.observe_native_module_graph_batch(
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=_Pacer(), client=client,
                authorize_request=authorize, checkpoint=checkpoints.append, state=checkpoints[-1],
            )
    assert sent == [RESOURCE]


@pytest.mark.asyncio
async def test_checkpoint_storage_failure_prevents_dispatch(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    sent = []

    def checkpoint(state):
        if state['status'] == 'in_flight':
            raise OSError('private checkpoint storage failed')

    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: sent.append(request))) as client:
        with pytest.raises(OSError, match='storage failed'):
            await modules.observe_native_module_graph_batch(
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=_Pacer(), client=client,
                authorize_request=lambda: None, checkpoint=checkpoint,
            )
    assert sent == []


@pytest.mark.asyncio
async def test_batch_pacing_deadline_returns_only_unreviewable_progress(monkeypatch):
    snapshot = _snapshot(monkeypatch)
    monkeypatch.setattr(modules, 'MAX_GRAPH_BATCH_SECONDS', 0.02)
    monkeypatch.setattr(modules, '_REQUEST_SECONDS', 0.005)
    pacer = _Pacer()

    async def slow_pacing():
        await asyncio.sleep(1)

    monkeypatch.setattr(pacer, 'before_request', slow_pacing)
    sent = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: sent.append(request))) as client:
        result = await modules.observe_native_module_graph_batch(
            manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
            researcher_username='owned_researcher', pacer=pacer, client=client,
            authorize_request=lambda: None, checkpoint=lambda value: None,
        )
    assert not result['complete'] and result['graph'] is None
    assert result['state']['status'] == 'ready'
    assert result['batch_requests_sent'] == 0 and sent == []


@pytest.mark.asyncio
@pytest.mark.parametrize('limit,error', [
    ('MAX_GRAPH_REQUESTS', 'request_limit'), ('MAX_MODULE_CATALOG', 'resource_limit'),
    ('MAX_MODULE_BYTES', 'source_too_large'), ('MAX_GRAPH_BYTES', 'byte_limit'),
    ('MAX_MODULE_METADATA_BYTES', 'metadata_limit'),
])
async def test_batch_still_enforces_independent_total_bounds(monkeypatch, limit, error):
    snapshot = _snapshot(monkeypatch)
    monkeypatch.setattr(modules, limit, 1)
    sent = []

    def handler(request):
        sent.append(str(request.url))
        return httpx.Response(200, headers={'content-type': 'text/javascript'},
                              content=b'import "./child.js"; import "./other.js";')

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(modules.H1ModuleResourceError, match=error):
            await modules.observe_native_module_graph_batch(
                manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                researcher_username='owned_researcher', pacer=_Pacer(), client=client,
                authorize_request=lambda: None, checkpoint=lambda value: None,
            )
    assert sent == [RESOURCE]


@pytest.mark.asyncio
@pytest.mark.parametrize('batched', [False, True])
@pytest.mark.parametrize('oversize', [False, True])
async def test_streamed_large_bundle_accepts_over_two_mib_and_rejects_over_eight(monkeypatch, batched, oversize):
    snapshot = _snapshot(monkeypatch)
    # A real large, valid bundle must pass parsing; compressed response headers
    # cannot make an over-limit decoded source become accepted graph evidence.
    padding = (8 if oversize else 3) * 1024 * 1024
    body = b'/*' + b'x' * padding + b'*/ export const ready = true;'
    encoded = gzip.compress(body)
    sent, checkpoints = [], []

    class Stream(httpx.AsyncByteStream):
        closed = False

        async def __aiter__(self):
            for offset in range(0, len(encoded), 1024):
                yield encoded[offset:offset + 1024]

        async def aclose(self):
            self.closed = True

    stream = Stream()

    def handle(request):
        sent.append(str(request.url))
        assert request.method == 'GET'
        assert request.headers['X-HackerOne-Research'] == 'owned_researcher'
        assert all(key not in request.headers for key in ('cookie', 'authorization', 'referer', 'x-private'))
        return httpx.Response(200, headers={
            'content-type': 'text/javascript', 'content-encoding': 'gzip',
            'content-length': str(len(encoded)),
        }, stream=stream)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handle), auth=('private', 'secret'),
        cookies={'private': 'secret'}, headers={'X-Private': 'secret'}, follow_redirects=True,
    ) as client:
        arguments = dict(
            manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
            researcher_username='owned_researcher', pacer=_Pacer(), client=client,
            authorize_request=lambda: None,
        )
        collector = modules.observe_native_module_graph
        if batched:
            collector = modules.observe_native_module_graph_batch
            arguments['checkpoint'] = checkpoints.append
        if oversize:
            with pytest.raises(modules.H1ModuleResourceError) as caught:
                await collector(**arguments)
            assert str(caught.value) == 'h1_module_source_too_large'
            assert caught.value.diagnostic['target_requests_sent'] == 1
            assert 'source_sha256' not in caught.value.diagnostic
            assert 'source_bytes' not in caught.value.diagnostic
            if batched:
                assert checkpoints[-1]['status'] == 'in_flight'
                assert checkpoints[-1]['module_sources'] == []
                assert checkpoints[-1]['total_bytes'] == 0
        else:
            result = await collector(**arguments)
            graph = result['graph'] if batched else result
            assert graph['total_bytes'] == len(body) > 2 * 1024 * 1024
            assert graph['module_sources'][0]['sha256'] == hashlib.sha256(body).hexdigest()
            assert graph['target_requests_sent'] == 1
            if batched:
                assert result['complete'] and checkpoints[-1]['status'] == 'complete'
    assert sent == [RESOURCE] and stream.closed


@pytest.mark.asyncio
@pytest.mark.parametrize('change', [None, 'candidate', 'joint_count', 'joint_source_order'])
async def test_pure_completed_graph_validation_reconstructs_private_frontier(monkeypatch, change):
    snapshot = _snapshot(monkeypatch)
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(
        200, headers={'content-type': 'text/javascript'}, content=b'export const ready=1;',
    ))) as client:
        result = await modules.observe_native_module_graph_batch(
            manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
            researcher_username='owned_researcher', pacer=_Pacer(), client=client,
            authorize_request=lambda: None, checkpoint=lambda state: None,
        )
    state, graph = json.loads(json.dumps([result['state'], result['graph']]))
    if change == 'candidate':
        graph['resource_candidates'].append({
            'url': 'https://static.example.test/not-observed.js', 'resource_type': 'script', 'top_page_url': SOURCE,
        })
        material = {key: value for key, value in graph.items()
                    if key not in {'graph_sha256', 'total_bytes', 'target_requests_sent'}}
        graph['graph_sha256'] = hashlib.sha256(json.dumps(material, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    elif change == 'joint_count':
        graph['target_requests_sent'] += 1
        state['target_requests_sent'] += 1
    elif change == 'joint_source_order':
        graph['module_sources'][0]['url'] = state['module_sources'][0]['url'] = 'https://static.example.test/not-observed.js'
    kwargs = dict(manifest=_manifest(snapshot.required_basis_marker), snapshot=snapshot,
                  researcher_username='owned_researcher', state=state, graph=graph)
    if change is None:
        assert modules.validate_completed_module_graph(**kwargs) == graph
    else:
        with pytest.raises(modules.H1ModuleResourceError):
            modules.validate_completed_module_graph(**kwargs)
