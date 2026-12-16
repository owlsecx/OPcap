from __future__ import annotations

from pathlib import Path
from typing import Any, Dict
import subprocess
import sys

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

def compute_grade(rep: CaptureReport) -> Dict[str, Any]:
    # Per-category: start at 100, subtract penalties, floor at 0
    subs: Dict[str, int] = {}
    for cat in CATEGORIES:
        score = 100
        for f in rep.findings:
            if f["category"] == cat and f["severity"] != "pass":
                score -= _SEV_PENALTY.get(f["severity"], 0)
        subs[cat] = max(0, min(100, score))
    total_w = sum(w for _, w in CATEGORIES.values()) or 1
    overall = sum(subs[c] * CATEGORIES[c][1] for c in CATEGORIES) / total_w
    letter = _letter(overall)
    # Caps
    n_crit = sum(1 for f in rep.findings if f["severity"] == "critical")
    n_high = sum(1 for f in rep.findings if f["severity"] == "high")
    if n_crit:
        order = ["F", "E", "D", "C", "B", "A", "A+"]
        cap = "E"
        if order.index(letter) > order.index(cap):
            letter = cap
    if n_high >= 4 and letter in ("A+", "A", "B"):
        letter = "C"
    rep.subscores = subs
    return {"score": round(overall, 1), "grade": letter,
            "critical": n_crit, "high": n_high,
            "medium": sum(1 for f in rep.findings if f["severity"] == "medium"),
            "low": sum(1 for f in rep.findings if f["severity"] == "low"),
            "info": sum(1 for f in rep.findings if f["severity"] == "info"),
            "pass": sum(1 for f in rep.findings if f["severity"] == "pass")}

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
            _write_file(custom_p, result)
            return
        base_dir = custom_p
    else:
        warn("Invalid choice — using default directory.")
        base_dir = Path(_sd).expanduser()
    fname_r = input(color(f"  [»] Filename [{default_name}]: ", C.CYAN)).strip()
    fname   = fname_r if fname_r else default_name
    target  = base_dir / fname
    if target.exists():
        ow = input(color(f"  [!] File exists: {target}. Overwrite? [y/N]: ", C.ORANGE)).strip().lower()
        if ow != "y":
            info("Save cancelled.")
            return
    _write_file(target, result)

def _write_file(target: Path, result: str) -> bool:
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(result), encoding="utf-8")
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
    text = result
    try:
        if sys.platform == "darwin":
            subprocess.run("pbcopy", input=text.encode(), check=True,
                           capture_output=True, timeout=5)
        elif sys.platform.startswith("linux"):
            try:
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode(), check=True, capture_output=True, timeout=5
                )
            except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                try:
                    subprocess.run(
                        ["xsel", "--clipboard", "--input"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
                except (FileNotFoundError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    subprocess.run(
                        ["wl-copy"],
                        input=text.encode(), check=True, capture_output=True, timeout=5
                    )
        elif sys.platform == "win32":
            subprocess.run("clip", input=text.encode("utf-16-le"),
                           check=True, shell=True, capture_output=True, timeout=5)
        ok("Copied to clipboard.")
    except subprocess.TimeoutExpired:
        err("Clipboard timed out.")
    except Exception as e:
        err(f"Clipboard unavailable: {e}")
