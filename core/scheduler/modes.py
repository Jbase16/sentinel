#
# PURPOSE:
# This module is part of the scheduler package in SentinelForge.
# [Specific purpose based on module name: modes]
#
# KEY RESPONSIBILITIES:
# - [Automatically generated - review and enhance based on actual functionality]
#
# INTEGRATION:
# - Used by: [To be documented]
# - Depends on: [To be documented]
#

"""
core/scheduler/modes.py
Defines Scan Modes and Registry Overlays.
Allows "Bug Bounty Mode" to re-weight tools without rewriting them.
"""

from typing import Dict, Optional
from enum import Enum
from dataclasses import dataclass

class ScanMode(Enum):
    """Class ScanMode."""
    STANDARD = "standard"
    BUG_BOUNTY = "bug_bounty"
    STEALTH = "stealth"
    PASSIVE = "passive"
    OWNED_LAB = "owned_lab"

@dataclass
class ToolOverlay:
    """Modifies a tool's base definition."""
    disabled: bool = False
    cost_modifier: int = 0
    gate_modifier: Optional[list] = None
    phase_modifier: Optional[int] = None
    intent_modifier: Optional[str] = None
    
    # Priority boost (higher = chosen first)
    priority_boost: int = 0

class ModeRegistry:
    """
    Defines the Overlays for each Mode.
    """
    
    # Bug Bounty Mode: 
    # - Disable heavy/loud tools
    # - Prioritize logic/smart tools
    BUG_BOUNTY_OVERLAY: Dict[str, ToolOverlay] = {
        # Disable Heavy Artillery
        "masscan": ToolOverlay(disabled=True),
        "amass": ToolOverlay(disabled=True), # Too slow/heavy usually

        # Boost Smart Tools
        "httpx": ToolOverlay(priority_boost=10),
        "subjack": ToolOverlay(priority_boost=5), # High impact, low noise
        
        # Restrict Noisy Tools
        "nuclei_safe": ToolOverlay(cost_modifier=1),      # low severity profile
        "nuclei_mutating": ToolOverlay(cost_modifier=2),  # medium/high/critical profile
        "nuclei": ToolOverlay(cost_modifier=1),           # legacy alias
        "gobuster": ToolOverlay(disabled=True), # Brute force is boring
        "feroxbuster": ToolOverlay(disabled=True),
        "wfuzz": ToolOverlay(disabled=True),
        "jaeles": ToolOverlay(cost_modifier=1),
        "eyewitness": ToolOverlay(cost_modifier=1),
    }
    
    STEALTH_OVERLAY: Dict[str, ToolOverlay] = {
        "nmap": ToolOverlay(disabled=True), # Too loud
        "masscan": ToolOverlay(disabled=True),
        "nuclei_safe": ToolOverlay(disabled=True),
        "nuclei_mutating": ToolOverlay(disabled=True),
        "nuclei": ToolOverlay(disabled=True),
        "wfuzz": ToolOverlay(disabled=True),
        "jaeles": ToolOverlay(disabled=True),
        "eyewitness": ToolOverlay(disabled=True),
        # Only passive allowed essentially or very light active
    }

    # Keep the retired Go scanner commands out of normal mode selection.
    # linked_crawl also launches feroxbuster with a wordlist.
    BASE_OVERLAY: Dict[str, ToolOverlay] = {
        "gobuster": ToolOverlay(disabled=True),
        "feroxbuster": ToolOverlay(disabled=True),
        "linked_crawl": ToolOverlay(disabled=True),
    }

    @staticmethod
    def get_overlay(mode: ScanMode) -> Dict[str, ToolOverlay]:
        """Function get_overlay."""
        overlay: Dict[str, ToolOverlay] = dict(ModeRegistry.BASE_OVERLAY)
        # Conditional branch.
        if mode == ScanMode.BUG_BOUNTY:
            overlay.update(ModeRegistry.BUG_BOUNTY_OVERLAY)
        # Conditional branch.
        if mode == ScanMode.STEALTH:
            overlay.update(ModeRegistry.STEALTH_OVERLAY)
        return overlay
