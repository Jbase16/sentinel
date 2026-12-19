"""Keep native accountless profile selections aligned with backend authority."""

import re
from pathlib import Path

from core.server.routers import anonymous_one_use as val
from core.server.routers import h1_doppler_share_effect as effect
from core.server.routers import h1_doppler_share_trial as trial


ROOT = Path(__file__).resolve().parents[2]
SCAN = (ROOT / "ui/Sources/Views/Scan/ScanControlView.swift").read_text(
    encoding="utf-8"
)
STATE = (ROOT / "ui/Sources/Models/HelixAppState.swift").read_text(
    encoding="utf-8"
)
CLIENT = (ROOT / "ui/Sources/Services/SentinelAPIClient.swift").read_text(
    encoding="utf-8"
)


def _native_constant(name: str) -> str:
    match = re.search(rf'static let {name}\s*=\s*"([^"]+)"', SCAN)
    assert match is not None, f"native accountless constant missing: {name}"
    return match.group(1)


def test_native_accountless_contract_matches_current_backend_profiles() -> None:
    assert _native_constant("shareTarget") == trial.HOME
    assert _native_constant("shareOrigin") == trial.ORIGIN
    assert _native_constant("shareCreateWorkflow") == trial._CREATE_WORKFLOW_SCAN
    assert _native_constant("shareEffectWorkflow") == effect._RACE_WORKFLOW_SCAN
    assert _native_constant("valTarget") == val._CREATE_URL
    assert _native_constant("valOrigin") == val.VAL_ORIGIN
    assert _native_constant("valRaceWorkflow") == val.RACE_WORKFLOW
    assert _native_constant("valRaceProfileWorkflow") == (
        f"{val.RACE_WORKFLOW}:{val._RACE_PROFILE_REF}"
    )


def test_native_accountless_path_suppresses_ghost_open_and_persona_payload() -> None:
    assert "behavioralOneClick?.mode.isBoundedAccountless != true" in STATE
    assert "personas: boundedAccountless ? nil : parsedPersonas" in SCAN
    assert "oob: boundedAccountless ? nil : parsedOob" in SCAN
    assert "scopeStrict: boundedAccountless ? true" in SCAN
    assert "let body = try Self.scanStartBody(" in CLIENT
    assert '"target": target, "force": !bounded, "mode": mode' in CLIENT
    assert 'body["scope_strict"] = true' in CLIENT
    assert 'name.caseInsensitiveCompare("X-HackerOne-Research")' in CLIENT
