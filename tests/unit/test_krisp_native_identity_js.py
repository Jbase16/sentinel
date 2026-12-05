"""Exercise the native replay JavaScript's exact Krisp identity response boundary."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest


_SOURCE = (
    Path(__file__).resolve().parents[2]
    / "ui/Sources/Services/DriverBridgeClient.swift"
)


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js unavailable")
def test_krisp_bearer_identity_omits_cookies_and_rejects_ambiguous_responses():
    source = _SOURCE.read_text(encoding="utf-8")
    assert 'error: menderStageOwnUserJWT || krispStageUserProfileBearer' in source
    assert '"identity replay failed inside the native window"' in source
    replay_source = source.split('let js = """', 1)[1].split('"""', 1)[0]
    # Swift's multiline string emits one backslash for each source pair.
    replay_source = replay_source.replace("\\\\", "\\")
    harness = """
const replay = new Function('args', 'return (async () => {' + SOURCE + '\\n})()');
const token = 'synthetic_local_test_token_1234567890';
global.window = {
    location: {origin: 'https://stage.app.krisp.ai'},
    localStorage: {getItem: key => key === 'auth' ? token : null}
};
const args = {
    url: 'https://stage.api.krisp.ai/v2/user/profile/2', method: 'GET',
    headers: {}, body: null, maxResponseChars: 32768,
    menderStageOwnUserJwt: false, krispStageUserProfileBearer: true,
    omitCredentials: false
};
const email = 'research+alice@wearehackerone.com';
const cases = [
    ['valid', JSON.stringify({data: {email}}), true],
    ['duplicate', '{"data":{"email":"first@example.test","email":"' + email + '"}}', false],
    ['escaped-name', '{"data":{"\\\\u0065mail":"' + email + '"}}', false],
    ['oversized', JSON.stringify({data: {email}, padding: 'x'.repeat(70000)}), false]
];
for (const [name, raw, allowed] of cases) {
    global.fetch = async (url, options) => {
        if (url !== args.url || options.credentials !== 'omit' ||
            options.headers.Authorization !== `Bearer ${token}` ||
            Object.keys(options.headers).length !== 1 ||
            options.redirect !== 'manual') {
            throw new Error(name + ': request isolation failed');
        }
        return new Response(raw, {status: 200});
    };
    let outcome = null;
    try { outcome = await replay(args); }
    catch (error) {
        if (allowed) throw error;
        continue;
    }
    if (!allowed || outcome.status !== 200 ||
        outcome.body !== JSON.stringify({email}) ||
        JSON.stringify(outcome).includes(token)) {
        throw new Error(name + ': ambiguous or leaked identity response');
    }
}
""".replace("SOURCE", json.dumps(replay_source), 1)
    result = subprocess.run(
        [shutil.which("node"), "--input-type=module", "-e", harness],
        capture_output=True, text=True, check=False, timeout=10,
    )
    assert result.returncode == 0, result.stderr
