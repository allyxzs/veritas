"""
VeritasDuo / VeritasTria v3.5
Dual-Brain & Tri-Cameral Verification, Self-Healing SAST, Adversarial Red-Teaming & Cryptographic Consensus Agent.
"""

from veritasduo.core.dual_brain import DualBrainResult, VeritasDualBrain
from veritasduo.models import (
    AgentProposal,
    ArbitrationVerdict,
    SecurityFinding,
    SeverityLevel,
    VerdictStatus,
    VerificationReport,
)
from veritasduo.orchestrator import VeritasOrchestrator

__version__ = "3.5.0"
__all__ = [
    "AgentProposal",
    "ArbitrationVerdict",
    "DualBrainResult",
    "SecurityFinding",
    "SeverityLevel",
    "VerdictStatus",
    "VerificationReport",
    "VeritasDualBrain",
    "VeritasOrchestrator",
]
