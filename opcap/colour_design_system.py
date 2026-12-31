from __future__ import annotations

import os
import re
import shutil
import sys

# ═══════════════════════════════════════════════════════════════
# ANSI COLOUR SYSTEM
# ═══════════════════════════════════════════════════════════════


class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;214m"
    UNDER   = "\033[4m"
    BLINK   = "\033[5m"
    BG_RED  = "\033[41m"
    BG_GRN  = "\033[42m"
    BG_BLU  = "\033[44m"


_NO_COLOR: bool = bool(os.environ.get("NO_COLOR")) or not sys.stdout.isatty()


def set_no_color(value: bool) -> None:
    """Toggle ANSI colour output at runtime (used by --no-color)."""
    global _NO_COLOR
    _NO_COLOR = bool(value)


def no_color() -> bool:
    """Current colour-disabled state (kept live across modules)."""
    return _NO_COLOR


def color(text: str, *clrs: str) -> str:
    if _NO_COLOR:
        return str(text)
    return "".join(clrs) + str(text) + C.RESET


def _strip_ansi(s: str) -> str:
    """Strip ANSI escape codes to get printable length."""
    return re.sub(r"\033\[[0-9;]*m", "", s)


def clear() -> None:
    if sys.stdout.isatty():
        print("\033[H\033[2J", end="", flush=True)


def pause() -> None:
    input(color("\n[↩] Press Enter to return...", C.YELLOW))


def terminal_width() -> int:
    return shutil.get_terminal_size((80, 24)).columns
