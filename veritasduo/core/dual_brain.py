from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from veritasduo.models import ArbitrationVerdict, VerdictStatus
from veritasduo.orchestrator import VeritasOrchestrator


@dataclass
class DualBrainResult:
    """
    Unified response object supporting both v2.0 DualBrain attributes
    and v3.5 VeritasTria cryptographic audit attributes.
    """
    task_id: str
    status: str
    verified: bool
    is_valid: bool
    approved: bool
    consensus_score: float
    confidence: float
    risk_score: float
    final_output: str
    output: str
    merkle_root: str
    hmac_signature: str
    findings: List[Dict[str, Any]] = field(default_factory=list)
    reasoning_chain: List[str] = field(default_factory=list)
    raw_verdict: Optional[ArbitrationVerdict] = None

    def to_dict(self) -> Dict[str, Any]:
        if self.raw_verdict:
            data = self.raw_verdict.model_dump()
            data.update(
                {
                    "verified": self.verified,
                    "is_valid": self.is_valid,
                    "approved": self.approved,
                    "confidence": self.confidence,
                    "output": self.output,
                }
            )
            return data
        return {
            "task_id": self.task_id,
            "status": self.status,
            "verified": self.verified,
            "is_valid": self.is_valid,
            "approved": self.approved,
            "consensus_score": self.consensus_score,
            "confidence": self.confidence,
            "risk_score": self.risk_score,
            "final_output": self.final_output,
            "output": self.output,
            "merkle_root": self.merkle_root,
            "hmac_signature": self.hmac_signature,
            "findings": self.findings,
        }

    def __getitem__(self, item: str) -> Any:
        return self.to_dict()[item]

    def get(self, item: str, default: Any = None) -> Any:
        return self.to_dict().get(item, default)


class VeritasDualBrain:
    """
    Neuro-Symbolic Dual-Brain Cognitive Engine (Unus Thesis + Duo Antithesis).
    Fully backwards-compatible with v2.0 `VeritasDualBrain` callers and unit tests,
    powered underneath by the v3.5 VeritasOrchestrator & Cryptographic Ledger.
    """

    def __init__(
        self,
        min_confidence: float = 0.70,
        max_risk_score: float = 0.35,
        secret_key: Optional[str] = None,
        auto_heal: bool = False,
        **kwargs: Any,
    ):
        self.orchestrator = VeritasOrchestrator(
            min_confidence=min_confidence,
            max_risk_score=max_risk_score,
            secret_key=secret_key,
            auto_heal=auto_heal,
        )
        self.unus = self.orchestrator.unus
        self.duo = self.orchestrator.duo
        self.config = kwargs

    def _wrap_verdict(self, verdict: ArbitrationVerdict) -> DualBrainResult:
        is_safe = verdict.status in (VerdictStatus.VERIFIED, VerdictStatus.HEALED)
        return DualBrainResult(
            task_id=verdict.task_id,
            status=verdict.status.value,
            verified=is_safe,
            is_valid=is_safe,
            approved=is_safe,
            consensus_score=verdict.consensus_score,
            confidence=verdict.proposal.confidence_score,
            risk_score=verdict.verification.risk_score,
            final_output=verdict.final_output,
            output=verdict.final_output,
            merkle_root=verdict.merkle_root,
            hmac_signature=verdict.hmac_signature,
            findings=[f.to_dict() for f in verdict.verification.findings],
            reasoning_chain=list(verdict.proposal.reasoning_chain),
            raw_verdict=verdict,
        )

    def process(self, prompt: str, context: Optional[dict] = None) -> DualBrainResult:
        verdict = self.orchestrator.execute(prompt, context=context)
        return self._wrap_verdict(verdict)

    def execute(self, prompt: str, context: Optional[dict] = None) -> DualBrainResult:
        return self.process(prompt, context=context)

    def verify(self, prompt: str, response: Optional[str] = None) -> DualBrainResult:
        ctx = {"override_response": response} if response is not None else None
        return self.process(prompt, context=ctx)

    def run(self, prompt: str, context: Optional[dict] = None) -> DualBrainResult:
        return self.process(prompt, context=context)

    def analyze(self, prompt: str, context: Optional[dict] = None) -> DualBrainResult:
        return self.process(prompt, context=context)
