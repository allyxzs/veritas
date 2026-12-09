"""Legado v3.0 — reexporta o módulo real (veritasduo.models, v3.6).

A cópia antiga não tinha o status HEALED no VerdictStatus. Não duplique:
importe do pacote.
"""

from veritasduo.models import (
    AgentProposal,
    ArbitrationVerdict,
    SecurityFinding,
    SeverityLevel,
    VerdictStatus,
    VerificationReport,
)

__all__ = [
    "AgentProposal",
    "ArbitrationVerdict",
    "SecurityFinding",
    "SeverityLevel",
    "VerdictStatus",
    "VerificationReport",
]
