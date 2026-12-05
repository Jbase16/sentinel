"""The native H1 readiness command reads bounded state without page actions."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest


WINDOW_SOURCE = Path("ui/Sources/Views/Ghost/GhostBrowserWindow.swift")
BRIDGE_SOURCE = Path("ui/Sources/Services/DriverBridgeClient.swift")


def _snapshot_script() -> str:
    swift = WINDOW_SOURCE.read_text()
    method = swift.split("public func h1SignupReadinessSnapshot(", 1)[1]
    return method.split('let js = """', 1)[1].split('"""', 1)[0]


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js unavailable")
@pytest.mark.parametrize("script_url,execute_present,expected_script", [
    ("https://www.google.com/recaptcha/api.js?render=public-key", True, True),
    ("https://www.google.com/recaptcha/enterprise.js?render=public-key", False, False),
])
def test_readiness_script_reports_only_counts_and_challenge_presence(
    script_url, execute_present, expected_script,
):
    harness = r"""
const vm = require('node:vm');
const [source, scriptURL, executePresent] = JSON.parse(process.argv[1]);
let targetCalls = 0;
const document = {
  baseURI: 'https://dashboard.example.test/register',
  forms: [{}],
  querySelectorAll: selector => {
    if (selector === 'script[src]') return [{src: scriptURL}];
    if (selector === 'input') return [{}, {}, {}];
    throw Error('unexpected DOM selector');
  },
};
const window = executePresent ? {grecaptcha: {execute: () => {targetCalls++;}}} : {};
const result = vm.runInNewContext(source, {
  document, window, URL,
  fetch: () => { targetCalls++; throw Error('unexpected target request'); },
});
if (targetCalls !== 0) throw Error('readiness executed target action');
console.log(JSON.stringify(result));
"""
    completed = subprocess.run(
        ["node", "-e", harness, json.dumps([
            _snapshot_script(), script_url, execute_present,
        ])],
        capture_output=True, text=True, check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == {
        "form_count": 1,
        "input_count": 3,
        "recaptcha_script_present": expected_script,
        "recaptcha_execute_present": execute_present,
    }


def test_readiness_command_is_exact_session_and_page_bound():
    swift = WINDOW_SOURCE.read_text()
    bridge = BRIDGE_SOURCE.read_text()
    method = swift.split("public func h1SignupReadinessSnapshot(", 1)[1]
    method = method.split("public func krispStageSignupDiagnostic", 1)[0]
    command = bridge.split('case "h1_signup_readiness_snapshot":', 1)[1]
    command = command.split('case "krisp_stage_recaptcha_probe":', 1)[0]

    assert "initialURL.absoluteString == expectedPageURL" in method
    assert "challengePageURL == expectedPageURL" in method
    assert "scanLockdownRequired" in method
    assert "webView.url == initialURL" in method
    assert 'dict["session_id"] as? String == browser.eventSessionId' in command
    assert "browser.h1SignupReadinessSnapshot(" in command
    assert 'case "eval":' not in bridge
