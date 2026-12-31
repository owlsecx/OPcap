from __future__ import annotations

from pathlib import Path
from typing import Any, Dict
import os
import subprocess

from .colour_design_system import C, color
from .config import CONFIG, _APP_DIR
from .finding_model import CATEGORIES, _SEV_PENALTY
from .report_model import CaptureReport
from .ui_primitives import err, info, ok, warn

# ═══════════════════════════════════════════════════════════════
# GRADING
# ═══════════════════════════════════════════════════════════════


def _letter(score: float) -> str:
    if score >= 95: return "A+"
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    if score >= 50: return "E"
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

# what a module judges; the others say nothing
_JUDGES = {"creds": "credentials", "plaintext": "plaintext", "recon": "recon", "c2": "c2", "dns": "dns",
           "tls": "tls", "l2": "l2", "http": "transfer", "carve": "transfer"}

def compute_grade(rep: CaptureReport) -> Dict[str, Any]:
    judged = set(CATEGORIES) if "all" in rep.mods else {_JUDGES[m] for m in rep.mods if m in _JUDGES}
    counts = {sev: sum(1 for f in rep.findings if f["severity"] == sev) for sev in ("critical", "high", "medium", "low", "info", "pass")}
    if not judged or not rep.understood:
        rep.subscores = {}
        return {"score": None, "grade": "-", "scope": "nothing could be judged" if judged else "no module that judges was chosen", **counts}
    judged.add("integrity")
    subs: Dict[str, int] = {}
    for cat in CATEGORIES:
        if cat in judged:
            subs[cat] = max(0, 100 - sum(_SEV_PENALTY.get(f["severity"], 0) for f in rep.findings if f["category"] == cat))
    overall = sum(subs[c] * CATEGORIES[c][1] for c in subs) / sum(CATEGORIES[c][1] for c in subs)
    # the average of many quiet categories must not hide one bad finding
    serious = [f["severity"] for f in rep.findings if f["category"] != "integrity"]
    cap = 55 if "critical" in serious else 65 if serious.count("high") >= 4 else 75 if "high" in serious else 85 if "medium" in serious else 100
    overall = min(overall, cap)
    rep.subscores = subs
    scope = "" if "all" in rep.mods else "only " + ", ".join(CATEGORIES[c][0] for c in subs)
    return {"score": round(overall, 1), "grade": _letter(overall), "scope": scope, **counts}

def grade_text(rep: CaptureReport) -> str:
    g = rep.grade
    text = "none" if g["score"] is None else f"{g['grade']} ({g['score']}/100)"
    return text + (f" — {g['scope']}" if g["scope"] else "")

def score_bar(score: float, width: int = 20) -> str:
    filled = int(width * score / 100)
    return color("█" * filled + "░" * (width - filled), C.CYAN)

def offer_save(result: str, default_name: str, ask_first: bool = True) -> None:
    """Ask user where to save the result with full path control."""
    print()
    if ask_first:
        save_r = input(color("  [»] Save to file? [y/N]: ", C.YELLOW)).strip().lower()
        if save_r != "y":
            return
    print()
    print(color("  ┌─ Save Location", C.YELLOW + C.BOLD))
    _sd   = CONFIG.get("save_dir", str(_APP_DIR))
    _cwd  = str(Path.cwd())
    _home = str(Path.home())
    print(f"  {color('[1]', C.GREEN)} {color('Default directory', C.WHITE)}  "
          + color(f"({_sd})", C.DIM))
    print(f"  {color('[2]', C.GREEN)} {color('Current directory', C.WHITE)}  "
          + color(f"({_cwd})", C.DIM))
    print(f"  {color('[3]', C.GREEN)} {color('Home directory', C.WHITE)}     "
          + color(f"({_home})", C.DIM))
    print(f"  {color('[4]', C.GREEN)} {color('Custom path', C.WHITE)}        "
          + color("(enter full path)", C.DIM))
    print()
    loc_ch = input(color("  [»] Choose location [1]: ", C.CYAN)).strip() or "1"
    if loc_ch == "1":
        base_dir = Path(_sd).expanduser()
    elif loc_ch == "2":
        base_dir = Path.cwd()
    elif loc_ch == "3":
        base_dir = Path.home()
    elif loc_ch == "4":
        custom = input(color("  [»] Full save path (file or directory): ", C.CYAN)).strip().strip("'\"")
        if not custom:
            err("No path entered."); return
        custom_p = Path(custom).expanduser()
        if custom_p.suffix and not custom_p.is_dir():
            _write_asked(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    _write_asked(target, result)

def _write_asked(target: Path, result: str) -> None:
    """Never replaces a file without a yes."""
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def write_private(target: Path, text: str) -> None:
    """Reports can hold passwords: only for the owner."""
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as f:
        f.write(text)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        write_private(target, str(result))
        ok(f"Saved → {color(str(target.resolve()), C.CYAN)}")
        info(f"Size: {target.stat().st_size:,} bytes")
        return True
    except PermissionError:
        err(f"Permission denied: {target}")
    except OSError as e:
        err(f"OS error saving file: {e}")
    return False

def offer_clipboard(result: str) -> None:
    if not CONFIG.get("clipboard", True):
        return
    cp = input(color("  [»] Copy to clipboard? [y/N]: ", C.YELLOW)).strip().lower()
    if cp != "y":
        return
    # a packaged program carries its own libraries, which other programs must not load
    env = {k: v for k, v in os.environ.items() if k != "LD_LIBRARY_PATH"}
    if "LD_LIBRARY_PATH_ORIG" in env:
        env["LD_LIBRARY_PATH"] = env.pop("LD_LIBRARY_PATH_ORIG")
    for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
        try:
            # it stays in the background and would keep a pipe open
            subprocess.run(cmd, input=result.encode("utf-8", "replace"), check=True, timeout=5, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            continue
        ok("Copied to clipboard.")
        return
    err("Clipboard unavailable (need wl-copy, xclip, or xsel).")
