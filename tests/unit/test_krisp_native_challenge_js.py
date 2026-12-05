"""The native challenge probe starts Google SDK only and discards its token."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest


SOURCE = Path("ui/Sources/Views/Ghost/GhostBrowserWindow.swift")


def _probe_script() -> str:
    swift = SOURCE.read_text()
    method = swift.split("public func krispStageRecaptchaProbe(siteKey:", 1)[1]
    return method.split('let source = """', 1)[1].split('"""', 1)[0].replace(
        r"\(siteKey)", "A" * 40,
    )


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js unavailable")
def test_probe_executes_google_only_once_and_discards_token():
    source = _probe_script()
    harness = r"""
const vm = require('node:vm');
const source = JSON.parse(process.argv[1]);
let appended = null;
let executeCalls = 0;
let readyCalls = 0;
let targetCalls = 0;
const document = {
  baseURI: 'https://stage.app.krisp.ai/sign-up',
  documentElement: {},
  querySelectorAll: () => [],
  createElement: () => ({src: '', onload: null, onerror: null}),
  body: {appendChild: script => { appended = script; }},
};
const window = {
  fetch: () => { targetCalls++; throw Error('unexpected target call'); },
  grecaptcha: {enterprise: {
    ready: callback => { readyCalls++; callback(); },
    execute: (_key, options) => {
      executeCalls++;
      if (options.action !== 'send_email') throw Error('wrong action');
      return Promise.resolve('private-challenge-token');
    },
  }},
};
class MutationObserver {observe() {}}
const context = {window, document, MutationObserver, URL, Promise,
  encodeURIComponent};
const started = vm.runInNewContext(source, context);
if (started !== true || !appended || !appended.src.startsWith(
  'https://www.google.com/recaptcha/enterprise.js?render=')) {
  throw Error('loader path missing');
}
appended.onload();
setImmediate(() => {
  const state = window.__sndKrispRecaptchaProbe;
  if (state.loader !== 'loaded' || state.ready !== 'ready' ||
      state.execute !== 'resolved' || readyCalls !== 1 ||
      executeCalls !== 1 || targetCalls !== 0 ||
      JSON.stringify(state).includes('private-challenge-token')) {
    throw Error('probe behavior or token isolation changed');
  }
  console.log('probe-script-ok');
});
"""
    completed = subprocess.run(
        ["node", "-e", harness, json.dumps(source)],
        capture_output=True, text=True, check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.strip() == "probe-script-ok"


def test_native_probe_is_exact_page_and_session_bound():
    swift = SOURCE.read_text()
    bridge = Path("ui/Sources/Services/DriverBridgeClient.swift").read_text()
    method = swift.split("public func krispStageRecaptchaProbe(siteKey:", 1)[1]
    method = method.split("public func startKrispSignupWireDiagnostic", 1)[0]
    assert "GhostChallengeResourceDiagnostic.admitsPageProbe" in method
    assert "siteKey.range(" in method
    assert "webView.url == initialURL" in method
    assert "state.execute = 'resolved'" in method
    assert "return [\"loader\": loader, \"ready\": ready, \"execute\": execute" in method
    command = bridge.split('case "krisp_stage_recaptcha_probe":', 1)[1].split(
        'case "start_krisp_signup_wire_diagnostic":', 1,
    )[0]
    assert 'dict["session_id"] as? String == browser.eventSessionId' in command
    assert "browser.krispStageRecaptchaProbe(siteKey: siteKey)" in command
