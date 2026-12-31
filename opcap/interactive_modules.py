from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional
import time

from .identity_constants import __author__, __version__, __website__
from .analysis_engine import analyse
from .capture_reader import CaptureError
from .colour_design_system import C, color, no_color
from .config import CONFIG, _APP_DIR, _CARVE_DIR, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .demo_synth import build_demo_pcap
from .exports import offer_export
from .finding_model import CATEGORIES
from .grading import grade_text
from .rendering import render_carved, render_credentials, render_dns, render_findings, render_flows, render_grade, render_http, render_meta, render_ports, render_protocols, render_remediation, render_report, render_talkers, render_tls
from .report_model import CaptureReport
from .ui_primitives import ask, confirm, err, hint, info, ok, print_header, section, wrap_print

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {"report": None, "path": ""}

def _ask_path(default: str = "") -> Optional[str]:
    d = default or _LAST.get("path") or ""
    raw = ask("Path to pcap / pcapng file", d)
    if not raw:
        err("No path given."); return None
    p = Path(raw.strip().strip("'\"")).expanduser()
    if not p.is_file():
        err(f"File not found: {p}"); return None
    return str(p)

def _run_analyse(path: str, modules: Optional[List[str]] = None) -> Optional[CaptureReport]:
    """None, with the reason on the screen, if the file cannot be read."""
    info(f"Analysing {path} …")
    t0 = time.time()
    try:
        rep = analyse(path, modules=modules, progress=not no_color())
    except (CaptureError, OSError) as e:
        err(str(e))
        return None
    _LAST["report"] = rep; _LAST["path"] = path
    ok(f"Done in {time.time()-t0:.2f}s — {rep.packets:,} packets, grade {grade_text(rep)}")
    return rep

def module_full() -> None:
    print_header("Full Offline Analysis")
    path = _ask_path()
    if not path:
        return
    carve = confirm("Carve HTTP objects to disk?", False)
    CONFIG["carve_files"] = carve
    rep = _run_analyse(path)
    if rep is None:
        return
    render_report(rep)
    offer_export(rep)

def module_quick() -> None:
    print_header("Quick Grade")
    path = _ask_path()
    if not path:
        return
    rep = _run_analyse(path)
    if rep is None:
        return
    render_meta(rep); render_grade(rep); render_findings(rep, show_pass=False)
    offer_export(rep)

def module_flows() -> None:
    print_header("Flows / Talkers / Protocols")
    path = _ask_path()
    if not path: return
    rep = _run_analyse(path, modules=["all"])
    if rep is None:
        return
    render_talkers(rep); render_flows(rep, 30); render_protocols(rep); render_ports(rep)

def module_dns() -> None:
    print_header("DNS Intelligence")
    path = _ask_path()
    if not path: return
    rep = _run_analyse(path, modules=["dns", "integrity"])
    if rep is None:
        return
    render_dns(rep, 60); render_findings(rep, ["dns"], show_pass=True)

def module_http() -> None:
    print_header("HTTP Inspector")
    path = _ask_path()
    if not path: return
    CONFIG["carve_files"] = confirm("Carve transferred objects?", CONFIG.get("carve_files", False))
    rep = _run_analyse(path, modules=["http", "carve", "creds", "integrity"])
    if rep is None:
        return
    render_http(rep, 60); render_credentials(rep); render_carved(rep)

def module_creds() -> None:
    print_header("Credential Hunter")
    path = _ask_path()
    if not path: return
    rep = _run_analyse(path, modules=["creds", "plaintext", "integrity"])
    if rep is None:
        return
    render_credentials(rep); render_findings(rep, ["credentials", "plaintext"])

def module_tls() -> None:
    print_header("TLS / SNI / JA3")
    path = _ask_path()
    if not path: return
    rep = _run_analyse(path, modules=["tls", "integrity"])
    if rep is None:
        return
    render_tls(rep, 60); render_findings(rep, ["tls"])

def module_threat() -> None:
    print_header("Threat Hunting (scans / beacons / DGA / ARP)")
    path = _ask_path()
    if not path: return
    rep = _run_analyse(path, modules=["recon", "c2", "dns", "l2", "integrity"])
    if rep is None:
        return
    render_findings(rep, ["recon", "c2", "dns", "l2"], show_pass=False)
    render_remediation(rep)

def module_demo() -> None:
    print_header("Self-Test Demo Capture")
    hint("Synthesises a pcap with FTP/Telnet/HTTP creds, DNS DGA, ARP spoof,")
    hint("port scan, C2 beacon, TLS ClientHello — then analyses it.")
    out = _APP_DIR / "demo" / "opcap-demo.pcap"
    if confirm(f"Write demo capture to {out}?", True):
        before = {k: CONFIG[k] for k in ("carve_files", "mask_secrets")}
        CONFIG["carve_files"] = True
        CONFIG["mask_secrets"] = False  # show real demo secrets
        try:
            build_demo_pcap(out)
            ok(f"Wrote {out} ({out.stat().st_size:,} bytes)")
        except OSError as e:
            err(f"Cannot write demo: {e}"); return
        try:
            rep = _run_analyse(str(out))
            if rep is not None:
                render_report(rep, verbose=True)
                offer_export(rep, label="demo")
        finally:
            CONFIG.update(before)

def module_export_last() -> None:
    print_header("Export Last Report")
    rep = _LAST.get("report")
    if not rep:
        err("No analysis in this session yet."); return
    offer_export(rep)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<22} {color(str(CONFIG[k]), C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, float):
                    nv: Any = float(v)
                elif isinstance(cur, int):
                    nv = int(v)
                else:
                    nv = v
                if isinstance(nv, (int, float)) and nv <= 0:
                    raise ValueError("must be above 0")
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OPcap")
    print()
    info(f"Version : {__version__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Carve   : {_CARVE_DIR}")
    print()
    section("What OPcap is")
    wrap_print("Strictly OFFLINE pcap/pcapng file analyzer. It never opens a "
               "network socket for capture or scanning. Hand-parses capture "
               "formats with the Python standard library (struct) — no "
               "libpcap, scapy, or dpkt required.", indent=4)
    print()
    section("Risk categories (weights)")
    for cat, (name, w) in CATEGORIES.items():
        print(f"  │ {name:<26} {color('■' * w, C.CYAN)} {w}")
    print()
    hint("Critical findings cap the grade at E, 4 high ones at D, one high at C, a medium one at B.")
    hint("Analyse only captures you are authorised to inspect.")
