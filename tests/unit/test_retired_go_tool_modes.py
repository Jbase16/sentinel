"""Retired Go-backed commands stay out of ordinary Strategos selection."""

import pytest

from core.scheduler.modes import ModeRegistry, ScanMode
from core.scheduler.registry import ToolRegistry
from core.toolkit.registry import get_tool_command


@pytest.mark.parametrize("mode", list(ScanMode))
def test_go_backed_commands_are_disabled_in_every_mode(mode: ScanMode) -> None:
    go_backed = {"gobuster", "feroxbuster", "linked_crawl"}
    assert get_tool_command("linked_crawl", "https://example.invalid")[0][0].endswith(
        "feroxbuster"
    )
    assert all(ModeRegistry.get_overlay(mode)[tool].disabled for tool in go_backed)

    for intent in {meta["intent"] for meta in ToolRegistry.METADATA.values()}:
        assert go_backed.isdisjoint(ToolRegistry.get_tools_for_intent(intent, mode=mode))

    if mode == ScanMode.STANDARD:
        assert "httpx" in ToolRegistry.get_tools_for_intent(
            ToolRegistry.METADATA["httpx"]["intent"], mode=mode
        )
