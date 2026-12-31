from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict
from urllib.parse import quote
import csv
import html
import io
import json
import re

from .htmlkit import html_chip, html_page, html_search, html_table, html_tiles
from .identity_constants import __author__, __version__, __website__
from .colour_design_system import C, _strip_ansi, color
from .finding_model import MITRE, _SEV_RANK, fmt_ts, human_bytes, mask, plain
from .grading import grade_text, offer_clipboard, offer_save
from .protocol_decoders import IPPROTO, WELL_KNOWN, tcp_flag_str
from .report_model import CaptureReport
from .stream_creds import Flow
from .ui_primitives import err, stamp

# ═══════════════════════════════════════════════════════════════
# EXPORTS — TXT / MD / JSON / CSV / SARIF / HTML
# ═══════════════════════════════════════════════════════════════


def report_to_txt(rep: CaptureReport) -> str:
    buf = io.StringIO()
    def w(s: str = "") -> None: buf.write(_strip_ansi(s) + "\n")
    g = rep.grade
    w("=" * 70)
    w(f"OPcap Report  v{__version__}  —  {stamp()}")
    w(f"File: {rep.path}")
    w(f"Grade: {grade_text(rep)}  "
      f"C:{g.get('critical')} H:{g.get('high')} M:{g.get('medium')} L:{g.get('low')}")
    w("=" * 70)
    m = rep.meta
    w(f"\n[Metadata] format={m.get('format')} packets={m.get('packets_decoded')} "
      f"flows={m.get('flows')} truncated={m.get('truncated')}")
    for x in rep.warnings:
        w(f"  ! {x}")
    w("\n[Findings]")
    for f in sorted(rep.findings, key=lambda x: -_SEV_RANK.get(x["severity"], 0)):
        if f["severity"] == "pass":
            continue
        w(f"  [{f['severity'].upper():8}] {f['title']}")
        if f.get("detail"): w(f"           {f['detail']}")
        if f.get("fix"):    w(f"           FIX: {f['fix']}")
        if f.get("mitre"):  w(f"           MITRE: {', '.join(f['mitre'])}")
    w("\n[Top Talkers]")
    for ip, st in sorted(rep.talkers.items(), key=lambda kv: -kv[1]["bytes"])[:15]:
        w(f"  {ip:<40} {st['packets']:>8} pkts  {human_bytes(st['bytes']):>10}")
    w("\n[Credentials]")
    if not rep.credentials:
        w("  (none)")
    for c in rep.credentials:
        w(f"  {c['proto']:8} {c.get('method',''):16} user={mask(c.get('user',''))} "
          f"pass={mask(c.get('password',''))}  {c.get('peer','')}")
    w("\n[DNS Queries]")
    for e in [x for x in rep.dns_log if not x.get("qr")]:
        w(f"  {e.get('qtype','?'):6} {e.get('qname','')}")
    w("\n[HTTP]")
    for e in rep.http_log:
        w(f"  {e.get('method','?'):6} {e.get('host','')}{e.get('uri','')}  → {e.get('status') or '-'}")
    w("\n[TLS SNI / JA3]")
    for t in [x for x in rep.tls_log if x.get("kind") == "ClientHello"]:
        w(f"  {t.get('sni') or '-':40} {t.get('version_name','?'):10} {t.get('ja3_md5','')}")
    if rep.carved:
        w("\n[Carved objects]")
        for c in rep.carved:
            w(f"  {c['path']}  {c['size']} bytes  sha256 {c['sha256']}  {c['note']}")
    w("\n— end of report —")
    return buf.getvalue()

def _md(text: Any) -> str:
    """Text of a capture must stay text in the page."""
    return re.sub(r"([\\`*_\[\]<>|])", r"\\\1", str(text))

def report_to_md(rep: CaptureReport) -> str:
    g = rep.grade
    lines = [
        f"# OPcap Report",
        f"",
        f"- **Tool**: OPcap {__version__} ({__website__})",
        f"- **Generated**: {stamp()}",
        f"- **File**: `{rep.path}`",
        f"- **Grade**: **{grade_text(rep)}**",
        f"- **Findings**: critical={g.get('critical')} high={g.get('high')} "
        f"medium={g.get('medium')} low={g.get('low')}",
        f"",
        f"## Findings",
        f"",
    ]
    for f in sorted(rep.findings, key=lambda x: -_SEV_RANK.get(x["severity"], 0)):
        if f["severity"] == "pass":
            continue
        lines.append(f"### [{f['severity'].upper()}] {_md(f['title'])}")
        if f.get("detail"): lines.append(_md(f['detail']))
        if f.get("fix"): lines.append(f"\n**Remediation:** {f['fix']}")
        if f.get("mitre"):
            lines.append("\n**ATT&CK:** " + ", ".join(
                f"`{t}` {MITRE.get(t, '')}" for t in f["mitre"]))
        lines.append("")
    lines += ["## Top Talkers", "", "| Address | Packets | Bytes | Flows |",
              "|---|---:|---:|---:|"]
    for ip, st in sorted(rep.talkers.items(), key=lambda kv: -kv[1]["bytes"])[:15]:
        lines.append(f"| `{ip}` | {st['packets']} | {human_bytes(st['bytes'])} | {st['flows']} |")
    if rep.credentials:
        lines += ["", "## Credentials", "",
                  "| Proto | Method | User | Password | Peer |",
                  "|---|---|---|---|---|"]
        for c in rep.credentials:
            lines.append(f"| {c['proto']} | {c.get('method','')} | {_md(mask(c.get('user','')))} "
                         f"| {_md(mask(c.get('password','')))} | {c.get('peer','')} |")
    return "\n".join(lines) + "\n"

def report_to_json(rep: CaptureReport) -> str:
    def flow_dict(fl: Flow) -> Dict[str, Any]:
        return {"src": fl.src, "sport": fl.sport, "dst": fl.dst, "dport": fl.dport,
                "proto": IPPROTO.get(fl.proto, fl.proto), "packets": fl.packets,
                "bytes": fl.bytes, "duration": round(fl.duration(), 3),
                "flags": tcp_flag_str(fl.flags) if fl.proto == 6 else "",
                "apps": sorted(fl.apps)}
    data = {
        "tool": "OPcap", "version": __version__, "generated": stamp(),
        "path": rep.path, "meta": rep.meta, "grade": rep.grade,
        "subscores": rep.subscores, "warnings": rep.warnings,
        "findings": rep.findings,
        "talkers": [{"ip": ip, **st} for ip, st in
                    sorted(rep.talkers.items(), key=lambda kv: -kv[1]["bytes"])],
        "flows": [flow_dict(f) for f in
                  sorted(rep.flows.values(), key=lambda x: -x.bytes)],
        "protocols": dict(rep.proto_bytes),
        "ports": [{"port": p, "service": WELL_KNOWN.get(p, ""), **st}
                  for p, st in sorted(rep.port_stats.items(),
                                      key=lambda kv: -kv[1]["bytes"])],
        "dns": [{"ts": e["ts"], "src": e.get("src"), "qname": e.get("qname"),
                 "qtype": e.get("qtype"), "qr": e.get("qr"), "rcode": e.get("rcode"),
                 "answers": e.get("answers")} for e in rep.dns_log],
        "http": rep.http_log,
        "tls": [{k: v for k, v in t.items() if k != "ciphers"} for t in rep.tls_log],
        "credentials": [{"proto": c["proto"], "method": c.get("method"),
                         "user": mask(c.get("user", "")),
                         "password": mask(c.get("password", "")),
                         "peer": c.get("peer"), "flow": c.get("flow")}
                        for c in rep.credentials],
        "carved": rep.carved,
        "dhcp": rep.dhcp_log,
    }
    return json.dumps(data, indent=2, default=str, ensure_ascii=False)

def report_to_csv(rep: CaptureReport) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["severity", "category", "check", "title", "detail", "fix",
                "evidence", "mitre"])
    for f in rep.findings:
        w.writerow([f["severity"], f["category"], f["check"], f["title"],
                    f.get("detail", ""), f.get("fix", ""), f.get("evidence", ""),
                    " ".join(f.get("mitre") or [])])
    return buf.getvalue()

def report_to_sarif(rep: CaptureReport) -> str:
    """Minimal SARIF 2.1.0 for CI consumption."""
    rules = {}
    results = []
    for f in rep.findings:
        if f["severity"] == "pass":
            continue
        rid = f["check"]
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": f["title"][:80],
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f.get("detail") or f["title"]},
                "defaultConfiguration": {
                    "level": {"critical": "error", "high": "error", "medium": "warning",
                              "low": "note", "info": "note"}.get(f["severity"], "note")
                },
                "properties": {"security-severity": f["severity"],
                               "tags": ["security"] + (f.get("mitre") or [])},
            }
        results.append({
            "ruleId": rid,
            "level": rules[rid]["defaultConfiguration"]["level"],
            "message": {"text": f["title"] + ((" — " + f["detail"]) if f.get("detail") else "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": quote(Path(rep.path).name)}}}],
            "properties": {"category": f["category"], "fix": f.get("fix", ""),
                           "evidence": f.get("evidence", "")},
        })
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "OPcap", "version": __version__,
                "informationUri": f"https://{__website__}",
                "rules": list(rules.values()),
            }},
            "results": results,
            "properties": {"grade": rep.grade},
        }],
    }
    return json.dumps(sarif, indent=2)

def report_to_html(rep: CaptureReport) -> str:
    """Self-contained page; everything from the capture is escaped."""
    g, m = rep.grade, rep.meta
    chip = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}
    parts = [html_tiles([("Grade", "none" if g["score"] is None else g["grade"], g["scope"] or f"{g['score']} of 100")]
                        + [(s.capitalize(), g[s], "") for s in chip]
                        + [("Packets", f"{rep.packets:,}", human_bytes(rep.bytes)), ("Flows", f"{len(rep.flows):,}", "")])]
    parts += [f"<p>{html.escape(w)}</p>" for w in rep.warnings]

    def part(title: str, headers: list, rows: list) -> None:
        shown = rows[:2000]
        parts.append(f"<h2>{html.escape(title)}</h2>" + (html_table(headers, shown, True) if rows else "<p>none</p>"))
        if len(rows) > len(shown):
            parts.append(f"<p>{len(rows) - len(shown):,} more, see the JSON report</p>")

    order = sorted(rep.findings, key=lambda x: -_SEV_RANK.get(x["severity"], 0))
    part("Findings", ["Severity", "Finding", "Detail", "Evidence", "Fix", "ATT&CK"],
         [[(html_chip(f["severity"].upper(), chip.get(f["severity"], "info")), ""), f["title"], f["detail"], f["evidence"], f["fix"], " ".join(f["mitre"])] for f in order])
    if rep.credentials:
        part("Credentials", ["Time", "Protocol", "Method", "User", "Password", "Connection"],
             [[fmt_ts(c["ts"]), c["proto"], c["method"], mask(c["user"]), mask(c["password"]), c["peer"]] for c in rep.credentials])
    part("Talkers", ["Address", "Packets", "Bytes", "Flows"],
         [[ip, st["packets"], human_bytes(st["bytes"]), st["flows"]] for ip, st in sorted(rep.talkers.items(), key=lambda kv: -kv[1]["bytes"])])
    part("Flows", ["From", "To", "Protocol", "Application", "Packets", "Bytes", "Seconds"],
         [[f"{x.src}:{x.sport}", f"{x.dst}:{x.dport}", IPPROTO.get(x.proto, x.proto), " ".join(sorted(x.apps)), x.packets, human_bytes(x.bytes), f"{x.duration():.2f}"]
          for x in sorted(rep.flows.values(), key=lambda x: -x.bytes)])
    if rep.dns_log:
        part("DNS", ["Time", "From", "To", "Type", "Name", "Result"],
             [[fmt_ts(e["ts"]), e["src"], e["dst"], e["qtype"], e["qname"], (", ".join(e["answers"]) or e["rcode"]) if e["qr"] else "query"] for e in rep.dns_log])
    if rep.http_log:
        part("HTTP", ["Time", "Client", "Method", "Address", "Status", "User agent"],
             [[fmt_ts(e["ts"]), e["src"], e["method"], f"{e['host']}{e['uri']}", e["status"] or "-", e["user_agent"]] for e in rep.http_log])
    if rep.tls_log:
        part("TLS", ["Time", "From", "To", "Message", "Name", "Version", "JA3"],
             [[fmt_ts(t["ts"]), t["src"], t["dst"], t["kind"], t.get("sni", ""), t["version_name"], t.get("ja3_md5", "")] for t in rep.tls_log])
    if rep.carved:
        part("Carved objects", ["File", "Bytes", "SHA-256", "From", "Note"],
             [[c["path"], c["size"], c["sha256"], f"{c['host']}{c['uri']}", c["note"]] for c in rep.carved])
    return html_page("OPcap", __version__, f"{__author__} · {__website__}", "Capture report",
                     [("File", plain(rep.path)), ("Format", f"{m['format']} {m['version']}"), ("Generated", stamp())], html_search("Filter…") + "".join(parts))

_EXPORTERS = {
    "txt": (report_to_txt, ".txt"),
    "md":  (report_to_md,  ".md"),
    "json": (report_to_json, ".json"),
    "csv": (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif.json"),
    "html": (report_to_html, ".html"),
}

def format_for(name: str) -> str:
    """The format a file name asks for, or txt."""
    low = name.lower()
    if low.endswith((".sarif", ".sarif.json")):
        return "sarif"
    return next((k for k, (_, ext) in _EXPORTERS.items() if low.endswith(ext)), "txt")

def offer_export(rep: CaptureReport, label: str = "") -> None:
    if not rep.scanned:
        return
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    for i, name in enumerate(_EXPORTERS, 1):
        print(f"  {color('['+str(i)+']', C.GREEN)}  {name.upper()}")
    fmt = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    names = list(_EXPORTERS)
    if not fmt.isdigit() or not 1 <= int(fmt) <= len(names):
        err("Invalid choice."); return
    key = names[int(fmt) - 1]
    fn, ext = _EXPORTERS[key]
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"opcap-{label or Path(rep.path).stem}-{ts}{ext}"
    data = fn(rep)
    offer_save(data, base, ask_first=False)
    offer_clipboard(data)
