from __future__ import annotations

from pathlib import Path
from typing import List, Optional
import argparse
import copy
import sys

from .identity_constants import __version__
from .analysis_engine import analyse, module_names
from .capture_reader import CaptureError
from .colour_design_system import set_no_color
from .config import CONFIG, CONFIG_PROBLEMS, _APP_DIR
from .demo_synth import build_demo_pcap
from .exports import _EXPORTERS, format_for
from .finding_model import SEVERITIES, _SEV_RANK
from .grading import write_private
from .rendering import render_findings, render_grade, render_meta, render_remediation, render_report

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OPcap --path capture.pcap                     full analysis
  OPcap -p capture.pcapng --grade               grade + findings
  OPcap -p cap.pcap --dns --http --creds        selected modules
  OPcap -p cap.pcap --format json -o out.json
  OPcap -p cap.pcap --format sarif -o findings.sarif.json
  OPcap -p cap.pcap --min-severity high --fail-on high
  OPcap --demo                                  synthesise + analyse sample
  OPcap --demo --carve --no-mask -o demo.json --format json
  OPcap -p cap.pcap --carve --carve-dir ./objects -o report.html

exit code: 0 done, 1 error or nothing that could be judged, 2 --fail-on reached or wrong option
"""

_MODULE_FLAGS = {
    "flows": "flows", "dns": "dns", "http": "http", "creds": "creds",
    "tls": "tls", "recon": "recon", "c2": "c2", "plaintext": "plaintext",
    "l2": "l2", "carve": "carve", "integrity": "integrity",
}

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            write_private(p, text)
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OPcap", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OPcap — offline PCAP/PCAPNG forensic analyzer (read-only, stdlib only)")
    parser.add_argument("-p", "--path", help="pcap / pcapng file to analyse")
    parser.add_argument("--demo", action="store_true",
                        help="generate a synthetic sample capture and analyse it")
    parser.add_argument("-g", "--grade", action="store_true", help="show grade + findings only")
    parser.add_argument("--flows", action="store_true", help="enable flows/talkers module")
    parser.add_argument("--dns", action="store_true", help="enable DNS module")
    parser.add_argument("--http", action="store_true", help="enable HTTP module")
    parser.add_argument("--creds", action="store_true", help="enable credential extraction")
    parser.add_argument("--tls", action="store_true", help="enable TLS/SNI/JA3 module")
    parser.add_argument("--recon", action="store_true", help="enable scan/sweep detection")
    parser.add_argument("--c2", action="store_true", help="enable beaconing detection")
    parser.add_argument("--plaintext", action="store_true", help="enable plaintext-protocol warnings")
    parser.add_argument("--l2", action="store_true", help="enable ARP / L2 checks")
    parser.add_argument("--carve", action="store_true", help="save objects transferred over HTTP to ~/OPcap/carved")
    parser.add_argument("--carve-dir", metavar="DIR", help="save them here instead")
    parser.add_argument("--modules", metavar="LIST",
                        help="comma-separated modules (all,flows,dns,http,creds,tls,recon,c2,plaintext,l2,carve)")
    parser.add_argument("--format", choices=list(_EXPORTERS), help="report format (default: by the name of -o)")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--min-severity", metavar="SEV", default="info",
                        choices=SEVERITIES, help="hide findings below this severity")
    parser.add_argument("--fail-on", metavar="SEV", choices=["critical", "high", "medium", "low"],
                        help="exit 2 if any finding ≥ SEV is present")
    parser.add_argument("--max-packets", type=int, help="stop after N packets")
    parser.add_argument("--no-mask", action="store_true", help="show credentials unmasked")
    parser.add_argument("--mask", action="store_true", help="force credential masking")
    parser.add_argument("--top", type=int, help="rows in top-N tables")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("-q", "--quiet", action="store_true", help="hide pass findings / extra tables")
    parser.add_argument("--version", action="version", version=f"OPcap {__version__}")
    args = parser.parse_args(argv)

    if not args.path and not args.demo:
        parser.error("nothing to do: give --path FILE or --demo")
    for name in ("top", "max_packets"):
        if getattr(args, name) is not None and getattr(args, name) < 1:
            parser.error(f"--{name.replace('_', '-')} must be at least 1")
    if args.no_color:
        set_no_color(True)
    if args.carve or args.carve_dir:
        CONFIG["carve_files"] = args.carve = True
        CONFIG["carve_dir"] = args.carve_dir or ""
    if args.no_mask:
        CONFIG["mask_secrets"] = False
    if args.mask:
        CONFIG["mask_secrets"] = True
    if args.top:
        CONFIG["top_n"] = args.top
    if args.max_packets:
        CONFIG["max_packets"] = args.max_packets
    for problem in CONFIG_PROBLEMS:
        print(f"[!] {problem}", file=sys.stderr)

    # Resolve modules. --carve is a feature flag, not a module filter.
    # Explicit --modules or analysis flags select a subset; otherwise run all.
    mods: List[str] = []
    if args.modules:
        try:
            mods = module_names(args.modules.split(","))
        except ValueError as e:
            parser.error(str(e))
    analysis_flags = ("flows", "dns", "http", "creds", "tls", "recon", "c2",
                      "plaintext", "l2")
    for flag in analysis_flags:
        if getattr(args, flag, False):
            mods.append(_MODULE_FLAGS[flag])
    if args.carve and "carve" not in mods:
        # carving rides along with a full (or http) analysis
        if not mods:
            mods = ["all"]
        elif "all" not in mods and "http" not in mods and "carve" not in mods:
            mods.append("carve")
    if not mods:
        mods = ["all"]

    # Demo path
    path = args.path
    if args.demo:
        out = _APP_DIR / "demo" / "opcap-demo.pcap"
        try:
            build_demo_pcap(out)
            print(f"[+] demo capture → {out} ({out.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write demo: {e}", file=sys.stderr); return 1
        path = str(out)

    p = Path(path).expanduser()
    if not p.is_file():
        print(f"[ERROR] file not found: {p}", file=sys.stderr); return 1

    try:
        rep = analyse(str(p), modules=mods, progress=sys.stderr.isatty() and not args.json)
    except CaptureError as e:
        print(f"[ERROR] {e}", file=sys.stderr); return 1
    except OSError as e:
        print(f"[ERROR] {e}", file=sys.stderr); return 1

    fmt = "json" if args.json else args.format or (format_for(args.output) if args.output else "")
    shown = copy.copy(rep)
    if fmt:
        shown.findings = [f for f in rep.findings if _SEV_RANK[f["severity"]] >= _SEV_RANK[args.min_severity]]
    rc = 0

    if fmt:
        fn, _ext = _EXPORTERS[fmt]
        rc = _emit(fn(shown), args.output)
    elif args.grade:
        render_meta(rep); render_grade(rep)
        render_findings(rep, show_pass=not args.quiet, min_severity=args.min_severity)
        render_remediation(rep)
    else:
        render_report(rep, verbose=not args.quiet, min_severity=args.min_severity)

    if args.fail_on:
        thr = _SEV_RANK[args.fail_on]
        bad = [f for f in rep.findings if _SEV_RANK.get(f["severity"], 0) >= thr]
        if bad:
            print(f"[FAIL] {len(bad)} finding(s) at or above {args.fail_on}", file=sys.stderr)
            return 2
    if rep.grade["score"] is None and set(mods) != {"flows"}:
        print(f"[!] No grade: {rep.grade['scope']}", file=sys.stderr)
        rc = rc or 1
    return rc
