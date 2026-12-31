from __future__ import annotations

from .config import CONFIG_PROBLEMS
import sys
import time

from .identity_constants import __website__
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_creds, module_demo, module_dns, module_export_last, module_flows, module_full, module_http, module_quick, module_settings, module_threat, module_tls
from .ui_primitives import err, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Full Analysis",       "all modules, grade, findings, logs"),
    ("2",  C.GREEN,   "Quick Grade",         "A+…F risk score with findings"),
    ("3",  C.CYAN,    "Flows & Talkers",     "conversations, top talkers, protocols"),
    ("4",  C.CYAN,    "DNS Intelligence",    "queries, DGA / tunneling heuristics"),
    ("5",  C.CYAN,    "HTTP Inspector",      "requests, Basic/form creds, carving"),
    ("6",  C.CYAN,    "Credential Hunter",   "FTP / Telnet / HTTP / mail cleartext"),
    ("7",  C.CYAN,    "TLS / SNI / JA3",     "ClientHello fingerprints & weak suites"),
    ("8",  C.MAGENTA, "Threat Hunting",      "scans, beacons, DGA, ARP spoof"),
    ("9",  C.MAGENTA, "Demo Self-Test",      "synthesise sample pcap & analyse it"),
    ("10", C.BLUE,    "Export Last Report",  "TXT / MD / JSON / CSV / SARIF / HTML"),
    ("S",  C.YELLOW,  "Settings",            "thresholds, carve, mask, save dir"),
    ("A",  C.YELLOW,  "About",               "version & grading model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_full,
    "2":  module_quick,
    "3":  module_flows,
    "4":  module_dns,
    "5":  module_http,
    "6":  module_creds,
    "7":  module_tls,
    "8":  module_threat,
    "9":  module_demo,
    "10": module_export_last,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    for problem in CONFIG_PROBLEMS:
        warn(problem)
    if CONFIG_PROBLEMS:
        pause()
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
