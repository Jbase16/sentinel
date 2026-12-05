"""Exercise the exact page hook without exposing signup payloads or tokens."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest


_SOURCE = (
    Path(__file__).resolve().parents[2]
    / "ui/Sources/Views/Ghost/GhostBrowserWindow.swift"
)


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js unavailable")
def test_krisp_wire_hook_records_only_exact_signup_post_metadata():
    source = _SOURCE.read_text(encoding="utf-8")
    method_source = source.split("public func startKrispSignupWireDiagnostic", 1)[1]
    script = method_source.split('let script = """', 1)[1].split('"""', 1)[0]
    harness = """
const events = [];
const exact = 'https://stage.api.krisp.ai/v2/auth/email/web-sign-up';
const other = 'https://api.krisp.ai/v2/auth/email/web-sign-up';
const secret = 'owned-alias-and-bearer-test-secret';
let fetchCalls = 0;
let xhrSends = 0;
let syncThrowFor = null;
global.window = {
    location: {href: 'https://stage.app.krisp.ai/sign-up'},
    webkit: {messageHandlers: {sndRecordingBridge: {
        postMessage: item => events.push(item)
    }}},
    fetch: url => {
        fetchCalls += 1;
        if (url === syncThrowFor) throw new Error('synthetic fetch failure');
        return Promise.resolve({status: 403});
    }
};
class FakeXHR {
    constructor() { this.listeners = {}; this.status = 202; }
    addEventListener(name, callback) { this.listeners[name] = callback; }
    open() {}
    send() { xhrSends += 1; this.listeners.loadend?.(); }
}
global.XMLHttpRequest = FakeXHR;
new Function(SOURCE)();
await window.fetch(exact, {
    method: 'POST', body: secret, headers: {Authorization: secret}
});
await window.fetch(other, {method: 'POST', body: secret});
await window.fetch(exact, {method: 'GET'});
const xhr = new XMLHttpRequest();
xhr.open('POST', exact);
xhr.send(secret);
if (events.length !== 4 ||
    events[0].transport_state !== 'started' ||
    events[1].transport_state !== 'response' || events[1].status !== 403 ||
    events[2].transport_state !== 'started' ||
    events[3].transport_state !== 'response' || events[3].status !== 202 ||
    events.some(item => item.url !== exact || item.method !== 'POST' ||
        !['fetch', 'xhr'].includes(item.source) ||
        Object.keys(item).sort().join(',') !==
        'action,method,source,status,transport_state,url') ||
    JSON.stringify(events).includes(secret)) {
    throw new Error('Krisp metadata-only hook contract failed');
}
window.webkit.messageHandlers.sndRecordingBridge.postMessage = () => {
    throw new Error('synthetic bridge failure');
};
await window.fetch(exact, {method: 'POST', body: secret});
const afterFailure = new XMLHttpRequest();
afterFailure.open('POST', exact);
afterFailure.send(secret);
if (fetchCalls !== 4 || xhrSends !== 2 || events.length !== 4) {
    throw new Error('diagnostic bridge failure altered original requests');
}
syncThrowFor = other;
try { await window.fetch(other, {method: 'POST'}); }
catch (_) {}
if (fetchCalls !== 5 || events.length !== 4) {
    throw new Error('nonmatching synchronous throw duplicated original fetch');
}
""".replace("SOURCE", json.dumps(script), 1)
    result = subprocess.run(
        [shutil.which("node"), "--input-type=module", "-e", harness],
        capture_output=True, text=True, check=False, timeout=10,
    )
    assert result.returncode == 0, result.stderr
