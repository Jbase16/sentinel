"""Airtable identity is selected from one literal session-bound hydration pair."""

from __future__ import annotations

from copy import deepcopy
import json

import pytest

from core.foundry import h1_airtable_identity as identity


OWN_ID = "usrOwnedResearch1"
OTHER_ID = "usrOtherResearch1"
EMAIL = "research+alice@wearehackerone.com"


def _objects():
    return {"sessionUserId": OWN_ID}, {
        "isLoggedIn": True, "isPubliclyShared": False, "sessionUserId": OWN_ID,
        "rawUsers": {
            OTHER_ID: {"id": OTHER_ID, "email": "other@example.test", "isEmailVerified": True},
            OWN_ID: {"id": OWN_ID, "email": EMAIL, "isEmailVerified": False},
        },
        "supportChatSettings": {"email": "untrusted@example.test"},
    }


def _scripts(init=None, payload=None):
    first, second = _objects()
    return (
        "window.initData = " + json.dumps(first if init is None else init) + ";",
        "window.resolveLiveappDataPromise(" + json.dumps(second if payload is None else payload) + ");",
    )


def _page(init=None, payload=None, *, extra=""):
    first, second = _scripts(init, payload)
    return f"<!doctype html><html><head><script>{first}</script></head><body><script>{second}</script>{extra}</body></html>"


def test_selects_session_user_not_first_user_or_support_email():
    found = identity.airtable_hydration_identity(_page())
    assert found is not None
    assert found.email == EMAIL
    assert found.is_email_verified is False
    assert EMAIL not in repr(found)


def test_returns_verified_flag_without_changing_email():
    init, payload = _objects()
    payload["rawUsers"][OWN_ID]["isEmailVerified"] = True
    found = identity.airtable_hydration_identity(_page(init, payload))
    assert found is not None and found.is_email_verified is True
    assert found.email == EMAIL


@pytest.mark.parametrize("wrapper", [
    '<script src="https://cdn.example.test/code.js">{script}</script>',
    '<script type="application/json">{script}</script>',
    '<script type="text/plain">{script}</script>',
    '<script language="vbscript">{script}</script>',
    '<script nomodule>{script}</script>',
    '<template><script>{script}</script></template>',
    '<noscript><script>{script}</script></noscript>',
    '<textarea><script>{script}</script></textarea>',
    '<svg><script>{script}</script></svg>',
    '<!-- <script>{script}</script> -->',
])
def test_ignores_non_executable_bootstrap_text(wrapper):
    first, second = _scripts()
    extra = wrapper.format(script=first + second)
    assert identity.airtable_hydration_identity(extra) is None
    assert identity.airtable_hydration_identity(_page(extra=extra)).email == EMAIL


@pytest.mark.parametrize("wrapper", [
    '<template><template></template><script>{script}</script></template>',
    '<svg><svg></svg><script>{script}</script></svg>',
    '<math><math></math><script>{script}</script></math>',
    '<template><svg><template></template><script>{script}</script></svg></template>',
    '<template><textarea></template><script>{script}</script></textarea></template>',
    '<template><title></template><script>{script}</script></title></template>',
    '<template><noscript></template><script>{script}</script></noscript></template>',
    '<template><iframe></template><script>{script}</script></iframe></template>',
    '<template><xmp></template><script>{script}</script></xmp></template>',
    '<template><noembed></template><script>{script}</script></noembed></template>',
])
def test_nested_inert_markup_cannot_release_an_outer_context(wrapper):
    first, second = _scripts()
    extra = wrapper.format(script=first + second)
    assert identity.airtable_hydration_identity(extra) is None
    assert identity.airtable_hydration_identity(_page(extra=extra)).email == EMAIL


def test_inert_markup_nesting_is_bounded():
    parser = identity._ExecutableScripts()
    with pytest.raises(ValueError, match="inert markup nesting"):
        parser.feed("<template>" * (identity._MAX_DEPTH + 1))


def test_ignores_javascript_strings_comments_and_template_strings():
    first, second = _scripts()
    extra = (
        "<script>const example=" + json.dumps(first + second) + ";"
        + "/* " + first + second + " */\n"
        + "// " + first + second + "\n"
        + "const template=`" + first + second + "`;</script>"
    )
    assert identity.airtable_hydration_identity(extra) is None
    assert identity.airtable_hydration_identity(_page(extra=extra)).email == EMAIL


@pytest.mark.parametrize("part", [0, 1])
def test_rejects_duplicate_assignments_or_calls(part):
    duplicate = "<script>" + _scripts()[part] + "</script>"
    assert identity.airtable_hydration_identity(_page(extra=duplicate)) is None


@pytest.mark.parametrize("mutation", [
    "init_session", "payload_session", "user_id", "missing_own_user", "users_list",
    "logged_out", "logged_in_number", "public_share", "public_flag_number",
    "missing_verified", "verified_number", "email_list", "email_whitespace",
    "email_control", "email_multiple_at", "email_missing_local", "email_oversize",
])
def test_rejects_unbound_or_malformed_identity(mutation):
    init, payload = _objects()
    user = payload["rawUsers"][OWN_ID]
    if mutation == "init_session":
        init["sessionUserId"] = OTHER_ID
    elif mutation == "payload_session":
        payload["sessionUserId"] = OTHER_ID
    elif mutation == "user_id":
        user["id"] = OTHER_ID
    elif mutation == "missing_own_user":
        del payload["rawUsers"][OWN_ID]
    elif mutation == "users_list":
        payload["rawUsers"] = list(payload["rawUsers"].values())
    elif mutation == "logged_out":
        payload["isLoggedIn"] = False
    elif mutation == "logged_in_number":
        payload["isLoggedIn"] = 1
    elif mutation == "public_share":
        payload["isPubliclyShared"] = True
    elif mutation == "public_flag_number":
        payload["isPubliclyShared"] = 0
    elif mutation == "missing_verified":
        del user["isEmailVerified"]
    elif mutation == "verified_number":
        user["isEmailVerified"] = 1
    elif mutation == "email_list":
        user["email"] = [EMAIL]
    elif mutation == "email_whitespace":
        user["email"] = " " + EMAIL
    elif mutation == "email_control":
        user["email"] = "research\x00@example.test"
    elif mutation == "email_multiple_at":
        user["email"] = "research@other@example.test"
    elif mutation == "email_missing_local":
        user["email"] = "@example.test"
    else:
        user["email"] = "a" * 320 + "@example.test"
    assert identity.airtable_hydration_identity(_page(init, payload)) is None


@pytest.mark.parametrize("replacement", [
    '"sessionUserId":"first","sessionUserId":"second"',
    '"sessionUserId":NaN', '"sessionUserId":Infinity',
    '"sessionUserId":-Infinity', '"sessionUserId":1e999', 'sessionUserId:"unquoted"',
])
def test_rejects_duplicate_keys_non_json_constants_and_js_object_syntax(replacement):
    first, second = _scripts()
    bad = "window.initData={" + replacement + "};"
    page = _page().replace(first, bad)
    assert identity.airtable_hydration_identity(page) is None


@pytest.mark.parametrize("replacement", [
    "window.initData = loadUser();",
    "window.initData = JSON.parse('{}');",
    "window.initData = {} || {};",
    "if (false) { window.initData = {}; }",
    "function later() { window.initData = {}; }",
    "window['initData'] = {};",
    "window.initData += {};",
])
def test_requires_one_top_level_literal_assignment(replacement):
    first, _ = _scripts()
    assert identity.airtable_hydration_identity(_page().replace(first, replacement)) is None


@pytest.mark.parametrize("replacement", [
    "window.resolveLiveappDataPromise(loadUser());",
    "window.resolveLiveappDataPromise({}, {});",
    "window.resolveLiveappDataPromise({...other});",
    "function later(){window.resolveLiveappDataPromise({});}",
    "window['resolveLiveappDataPromise']({});",
])
def test_requires_one_top_level_literal_payload_call(replacement):
    _, second = _scripts()
    assert identity.airtable_hydration_identity(_page().replace(second, replacement)) is None


def test_duplicate_keys_inside_selected_user_are_rejected():
    page = _page().replace('"isEmailVerified": false', '"isEmailVerified": false, "email":"spoof@example.test"')
    assert identity.airtable_hydration_identity(page) is None


@pytest.mark.parametrize("extra", [
    "<script>unterminated", "<script type='text/javascript' type='application/json'></script>",
    "<script/>", "<template/>", "<plaintext>", "<script>invalid ) javascript</script>",
])
def test_rejects_incomplete_or_ambiguous_script_structure(extra):
    assert identity.airtable_hydration_identity(_page(extra=extra)) is None


@pytest.mark.parametrize("bound", [
    "MAX_AIRTABLE_IDENTITY_BYTES", "_MAX_SCRIPTS", "_MAX_SCRIPT_BYTES",
    "_MAX_AST_NODES", "_MAX_JSON_NODES", "_MAX_DEPTH", "_MAX_PARSE_SECONDS",
])
def test_bounds_fail_closed(monkeypatch, bound):
    monkeypatch.setattr(identity, bound, 1)
    if bound == "_MAX_PARSE_SECONDS":
        monkeypatch.setattr(identity, bound, 0)
    assert identity.airtable_hydration_identity(_page()) is None


def test_utf8_byte_bound_is_not_only_a_character_bound(monkeypatch):
    page = _page(extra="é" * 100)
    monkeypatch.setattr(identity, "MAX_AIRTABLE_IDENTITY_BYTES", len(page))
    assert identity.airtable_hydration_identity(page) is None


def test_missing_bootstrap_and_plain_text_echo_are_not_identity():
    assert identity.airtable_hydration_identity("<p>" + EMAIL + "</p>") is None
    assert identity.airtable_hydration_identity("".join(_scripts())) is None
    assert identity.airtable_hydration_identity(None) is None
    assert identity.airtable_hydration_identity("\ud800") is None


def test_duplicate_window_property_spelling_is_ambiguous():
    first, _ = _scripts()
    assert identity.airtable_hydration_identity(_page(extra="<script>" + first.replace(".initData", "['initData']") + "</script>")) is None


def test_nested_non_json_constant_is_rejected():
    init, payload = _objects()
    payload = deepcopy(payload)
    payload["unrelated"] = {"value": float("nan")}
    assert identity.airtable_hydration_identity(_page(init, payload)) is None


def test_nested_overflow_number_is_rejected():
    page = _page().replace('"isEmailVerified": false', '"isEmailVerified": false, "unrelated": 1e999')
    assert identity.airtable_hydration_identity(page) is None


CONFIRM_USER = 'usr' + 'A1' * 7
CONFIRM_TOKEN = 'ab12' * 16
CONFIRM_URL = f'https://staging.airtable.com/auth/verifyEmail/{CONFIRM_USER}/{CONFIRM_TOKEN}'


def _confirmation_init():
    return {
        'userId': CONFIRM_USER, 'sessionUserId': CONFIRM_USER,
        'verificationToken': CONFIRM_TOKEN, 'csrfToken': 'owned-csrf-test-token',
        'baseUrl': 'https://staging.airtable.com',
        'verifyEmailAjaxEndpointUrl': '/auth/verifyEmail',
    }


def _confirmation_page(init=None):
    return '<html><head><script>window.initData = ' + json.dumps(
        _confirmation_init() if init is None else init,
    ) + ';</script></head><body></body></html>'


def test_confirmation_selects_exact_mail_user_token_and_fixed_endpoint():
    found = identity.airtable_confirmation_bootstrap(_confirmation_page(), expected_url=CONFIRM_URL)
    assert found is not None
    assert found.user_id == CONFIRM_USER
    assert found.verification_token == CONFIRM_TOKEN
    assert found.csrf_token == 'owned-csrf-test-token'
    assert found.endpoint == '/auth/verifyEmail'
    assert all(value not in repr(found) for value in
               (found.user_id, found.verification_token, found.csrf_token))


def test_hydration_exposes_only_the_already_bound_user_id_without_repr():
    found = identity.airtable_hydration_identity(_page())
    assert found.user_id == OWN_ID
    assert OWN_ID not in repr(found)


@pytest.mark.parametrize('key,value', [
    ('userId', 'usr' + 'B2' * 7), ('sessionUserId', 'usr' + 'B2' * 7),
    ('verificationToken', '00' * 32), ('verificationToken', CONFIRM_TOKEN.upper()),
    ('baseUrl', 'https://airtable.com'), ('baseUrl', 'https://staging.airtable.com/'),
    ('verifyEmailAjaxEndpointUrl', 'https://staging.airtable.com/auth/verifyEmail'),
    ('verifyEmailAjaxEndpointUrl', '/auth/verifyEmail/'),
    ('csrfToken', ''), ('csrfToken', []), ('csrfToken', 36), ('csrfToken', ' '),
    ('csrfToken', 'test\n'), ('csrfToken', 'test\x00'), ('csrfToken', 'test\x7f'),
    ('csrfToken', 'té'), ('csrfToken', 'x' * 513),
])
def test_confirmation_rejects_unbound_or_invalid_fields(key, value):
    init = _confirmation_init()
    init[key] = value
    assert identity.airtable_confirmation_bootstrap(_confirmation_page(init), expected_url=CONFIRM_URL) is None


@pytest.mark.parametrize('key', list(_confirmation_init()))
def test_confirmation_requires_every_binding_field(key):
    init = _confirmation_init()
    del init[key]
    assert identity.airtable_confirmation_bootstrap(_confirmation_page(init), expected_url=CONFIRM_URL) is None


@pytest.mark.parametrize('url', [
    None, '', CONFIRM_URL + '/', CONFIRM_URL + '?', CONFIRM_URL + '#',
    CONFIRM_URL + '?x=1', CONFIRM_URL + '#x', CONFIRM_URL.replace('https:', 'http:'),
    CONFIRM_URL.replace('staging.', ''), CONFIRM_URL.replace('staging.', 'STAGING.'),
    CONFIRM_URL.replace('.com/', '.com:443/'), CONFIRM_URL.replace('/auth/', '/other/'),
    CONFIRM_URL.replace(CONFIRM_USER, 'usr' + 'A1' * 6),
    CONFIRM_URL.replace(CONFIRM_TOKEN, CONFIRM_TOKEN[:-1]),
    CONFIRM_URL.replace(CONFIRM_TOKEN, CONFIRM_TOKEN.upper()),
    CONFIRM_URL.replace(CONFIRM_USER, 'usr' + 'A1' * 6 + '_a'),
    CONFIRM_URL.replace(CONFIRM_USER, 'usr' + 'A1' * 6 + '%41'),
])
def test_confirmation_requires_exact_supported_mail_url(url):
    assert identity.airtable_confirmation_bootstrap(_confirmation_page(), expected_url=url) is None


@pytest.mark.parametrize('length', [1, 35, 36, 37, 512])
def test_confirmation_csrf_is_bounded_visible_ascii_not_one_assumed_length(length):
    init = _confirmation_init()
    init['csrfToken'] = 'x' * length
    assert identity.airtable_confirmation_bootstrap(_confirmation_page(init), expected_url=CONFIRM_URL) is not None


@pytest.mark.parametrize('replacement', [
    'window.initData = JSON.parse("{}");', 'window.initData = loadUser();',
    'function later() { window.initData = {}; }', 'if (false) { window.initData = {}; }',
    "window['initData'] = {};", 'window.initData += {};',
])
def test_confirmation_rejects_nonliteral_or_nonexecuted_assignment(replacement):
    assert identity.airtable_confirmation_bootstrap('<script>' + replacement + '</script>', expected_url=CONFIRM_URL) is None


@pytest.mark.parametrize('extra', [
    '<script>window.initData = {};</script>',
    '<script>window["initData"] = {};</script>',
    '<script>function later(){window.initData = {};}</script>',
    '<script>invalid ) syntax</script>', '<script>unterminated',
])
def test_confirmation_rejects_ambiguous_or_invalid_executable_scripts(extra):
    assert identity.airtable_confirmation_bootstrap(_confirmation_page() + extra, expected_url=CONFIRM_URL) is None


@pytest.mark.parametrize('wrapper', [
    '<template><template></template>{page}</template>',
    '<template><textarea></template>{page}</textarea></template>',
    '<template><title></template>{page}</title></template>',
    '<template><noscript></template>{page}</noscript></template>',
    '<svg><svg></svg>{page}</svg>', '<math><math></math>{page}</math>',
    '<!-- {page} -->',
])
def test_confirmation_ignores_nested_inert_bootstraps(wrapper):
    inert = wrapper.format(page=_confirmation_page())
    assert identity.airtable_confirmation_bootstrap(inert, expected_url=CONFIRM_URL) is None
    assert identity.airtable_confirmation_bootstrap(_confirmation_page() + inert, expected_url=CONFIRM_URL) is not None


@pytest.mark.parametrize('extra_key', [
    '"userId":"duplicate",', '"unexpected":NaN,', '"unexpected":Infinity,',
    '"unexpected":1e999,', '"unexpected":{"x":1,"x":2},',
])
def test_confirmation_rejects_non_strict_json(extra_key):
    body = _confirmation_page().replace('window.initData = {', 'window.initData = {' + extra_key)
    assert identity.airtable_confirmation_bootstrap(body, expected_url=CONFIRM_URL) is None


@pytest.mark.parametrize('bound', [
    'MAX_AIRTABLE_IDENTITY_BYTES', '_MAX_SCRIPTS', '_MAX_SCRIPT_BYTES',
    '_MAX_AST_NODES', '_MAX_JSON_NODES', '_MAX_DEPTH', '_MAX_PARSE_SECONDS',
])
def test_confirmation_shares_existing_parser_bounds(monkeypatch, bound):
    monkeypatch.setattr(identity, bound, 0)
    assert identity.airtable_confirmation_bootstrap(_confirmation_page(), expected_url=CONFIRM_URL) is None
