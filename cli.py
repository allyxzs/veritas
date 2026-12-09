"""Legado v3.0 — reexporta o CLI real (veritasduo.cli, v3.6).

A cópia antiga deste arquivo imprimia o banner "VERITASTRIA v3.0" e não
conhecia o campo `healed`. Não duplique o código: importe do pacote.
"""

import sys

from veritasduo.cli import main, render_verdict

__all__ = ["main", "render_verdict"]

if __name__ == "__main__":
    sys.exit(main())
