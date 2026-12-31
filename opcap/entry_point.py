from __future__ import annotations

import os
import sys

from .cli_non_interactive_mode import cli_main
from .colour_design_system import C, color
from .interrupt import single_interrupt
from .main_menu import main_menu
# ENTRY POINT

def main() -> None:
    single_interrupt()
    try:
        if len(sys.argv) > 1:
            sys.exit(cli_main())
        main_menu()
    except EOFError:
        print()
    except KeyboardInterrupt:
        print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW), file=sys.stderr)
        sys.exit(130)
    except BrokenPipeError:                     # "OPcap -p FILE | head"
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(1)
