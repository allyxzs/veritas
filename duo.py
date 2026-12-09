"""Legado v3.0 — reexporta o módulo real (veritasduo.duo, v3.6).

A cópia antiga nem chamava o inspetor AST. Não duplique o verificador:
importe do pacote.
"""

from veritasduo.duo import VeritasDuoVerifier

__all__ = ["VeritasDuoVerifier"]
