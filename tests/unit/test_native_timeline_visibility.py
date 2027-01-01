"""The desktop exposes live audit history without the incomplete replay control."""

from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
UI_SOURCES = ROOT / "ui" / "Sources"


def test_production_desktop_does_not_mount_legacy_timeline():
    mounts = [
        str(path.relative_to(ROOT))
        for path in UI_SOURCES.rglob("*.swift")
        if re.search(r"\bSentinelTimelineView\s*\(", path.read_text())
    ]
    assert mounts == []


def test_live_audit_feed_remains_reachable():
    window = (UI_SOURCES / "Views" / "MainWindowView.swift").read_text()
    assert 'case audit = "Audit Feed"' in window
    assert "case .audit: AuditFeedView()" in window
