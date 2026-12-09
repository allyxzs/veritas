"""Legado v3.0 — reexporta o módulo real (veritasduo.orchestrator, v3.6).

A cópia antiga não tinha auto-heal nem ledger. Não duplique o orquestrador:
importe do pacote.
"""

from veritasduo.orchestrator import VeritasOrchestrator

__all__ = ["VeritasOrchestrator"]
