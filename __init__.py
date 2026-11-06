"""
VeritasDuo / VeritasTria v3.0
Dual-Core Verification, Adversarial Red-Teaming & Cryptographic Consensus Agent.
"""

from veritasduo.models import (
    AgentProposal,
    ArbitrationVerdict,
    SecurityFinding,
    SeverityLevel,
    VerdictStatus,
    VerificationReport,
)
from veritasduo.orchestrator import VeritasOrchestrator

__version__ = "3.0.0"
__all__ = [
    "AgentProposal",
    "ArbitrationVerdict",
    "SecurityFinding",
    "SeverityLevel",
    "VerdictStatus",
    "VerificationReport",
    "VeritasOrchestrator",
]
