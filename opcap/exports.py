from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Dict
import csv
import io
import json

from .identity_constants import __version__, __website__
from .colour_design_system import C, _strip_ansi, color
from .finding_model import MITRE, _SEV_RANK, human_bytes, mask
from .grading import offer_clipboard, offer_save
from .protocol_decoders import IPPROTO, WELL_KNOWN, tcp_flag_str
from .report_model import CaptureReport
from .stream_creds import Flow
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# EXPORTS — TXT / MD / JSON / CSV / SARIF
# ═══════════════════════════════════════════════════════════════


def report_to_txt(rep: CaptureReport) -> str:
    buf = io.StringIO()
    def w(s: str = "") -> None: buf.write(_strip_ansi(s) + "\n")
    g = rep.grade
    w("=" * 70)
    w(f"OPcap Report  v{__version__}  —  {stamp()}")
    w(f"File: {rep.path}")
    w(f"Grade: {g.get('grade')} ({g.get('score')}/100)  "
      f"C:{g.get('critical')} H:{g.get('high')} M:{g.get('medium')} L:{g.get('low')}")
    w("=" * 70)
    m = rep.meta
    w(f"\n[Metadata] format={m.get('format')} packets={m.get('packets_decoded')} "
      f"flows={m.get('flows')} truncated={m.get('truncated')}")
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
    for e in [x for x in rep.dns_log if not x.get("qr")][:40]:
        w(f"  {e.get('qtype','?'):6} {e.get('qname','')}")
    w("\n[HTTP]")
    for e in rep.http_log[:40]:
        w(f"  {e.get('method','?'):6} {e.get('host','')}{e.get('uri','')}  → {e.get('status') or '-'}")
    w("\n[TLS SNI / JA3]")
    for t in [x for x in rep.tls_log if x.get("kind") == "ClientHello"][:30]:
        w(f"  {t.get('sni') or '-':40} {t.get('version_name','?'):10} {t.get('ja3_md5','')}")
    w("\n— end of report —")
    return buf.getvalue()

def report_to_md(rep: CaptureReport) -> str:
    g = rep.grade
    lines = [
        f"# OPcap Report",
        f"",
        f"- **Tool**: OPcap {__version__} ({__website__})",
        f"- **Generated**: {stamp()}",
        f"- **File**: `{rep.path}`",
        f"- **Grade**: **{g.get('grade')}** ({g.get('score')}/100)",
        f"- **Findings**: critical={g.get('critical')} high={g.get('high')} "
        f"medium={g.get('medium')} low={g.get('low')}",
        f"",
        f"## Findings",
        f"",
    ]
    for f in sorted(rep.findings, key=lambda x: -_SEV_RANK.get(x["severity"], 0)):
        if f["severity"] == "pass":
            continue
        lines.append(f"### [{f['severity'].upper()}] {f['title']}")
        if f.get("detail"): lines.append(f"{f['detail']}")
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
            lines.append(f"| {c['proto']} | {c.get('method','')} | `{mask(c.get('user',''))}` "
                         f"| `{mask(c.get('password',''))}` | {c.get('peer','')} |")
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
                    sorted(rep.talkers.items(), key=lambda kv: -kv[1]["bytes"])[:50]],
        "flows": [flow_dict(f) for f in
                  sorted(rep.flows.values(), key=lambda x: -x.bytes)[:100]],
        "protocols": dict(rep.proto_bytes),
        "ports": [{"port": p, "service": WELL_KNOWN.get(p, ""), **st}
                  for p, st in sorted(rep.port_stats.items(),
                                      key=lambda kv: -kv[1]["bytes"])[:50]],
        "dns": [{"ts": e["ts"], "src": e.get("src"), "qname": e.get("qname"),
                 "qtype": e.get("qtype"), "qr": e.get("qr"), "rcode": e.get("rcode"),
                 "answers": e.get("answers")} for e in rep.dns_log[:500]],
        "http": rep.http_log[:500],
        "tls": [{k: v for k, v in t.items() if k != "ciphers"} for t in rep.tls_log[:200]],
        "credentials": [{"proto": c["proto"], "method": c.get("method"),
                         "user": mask(c.get("user", "")),
                         "password": mask(c.get("password", "")),
                         "peer": c.get("peer"), "flow": c.get("flow")}
                        for c in rep.credentials],
        "carved": rep.carved,
        "dhcp": rep.dhcp_log[:100],
    }
    return json.dumps(data, indent=2, default=str)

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
                "artifactLocation": {"uri": Path(rep.path).name},
                "region": {"startLine": 1}}}],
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

_EXPORTERS = {
    "txt": (report_to_txt, ".txt"),
    "md":  (report_to_md,  ".md"),
    "json": (report_to_json, ".json"),
    "csv": (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif.json"),
}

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
    try:
        key = names[int(fmt) - 1]
    except (ValueError, IndexError):
        key = "txt"
    fn, ext = _EXPORTERS[key]
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"opcap-{label or Path(rep.path).stem}-{ts}{ext}"
    data = fn(rep)
    offer_save(data, base, ask_first=False)
    offer_clipboard(data)
