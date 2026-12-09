"""Legado v3.0 — reexporta o módulo real (veritasduo.security, v3.6).

A cópia antiga tinha só 5 regras (faltava a SEC-006). Não duplique o
scanner: importe do pacote.
"""

from veritasduo.security import SecurityShield

__all__ = ["SecurityShield"]
