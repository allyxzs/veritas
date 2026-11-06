from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List


class VerdictStatus(str, Enum):
    VERIFIED = "VERIFIED"
    HEALED = "HEALED"
    REJECTED = "REJECTED"
    QUARANTINED = "QUARANTINED"
    CONDITIONAL = "CONDITIONAL"


class SeverityLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class SecurityFinding:
    rule_id: str
    severity: SeverityLevel
    description: str
    evidence: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass
class AgentProposal:
    task_id: str
    input_prompt: str
    synthesized_output: str
    confidence_score: float
    reasoning_chain: List[str] = field(default_factory=list)
    claims: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not (0.0 <= self.confidence_score <= 1.0):
            raise ValueError("confidence_score must be between 0.0 and 1.0")

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class VerificationReport:
    task_id: str
    passed_invariants: bool
    risk_score: float
    epistemic_uncertainty: float
    verified_claims_ratio: float
    auditor_notes: str
    findings: List[SecurityFinding] = field(default_factory=list)
    ast_valid: bool = True

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["findings"] = [f.to_dict() for f in self.findings]
        return data


@dataclass
class ArbitrationVerdict:
    task_id: str
    status: VerdictStatus
    consensus_score: float
    final_output: str
    proposal: AgentProposal
    verification: VerificationReport
    merkle_root: str
    hmac_signature: str
    healed: bool = False
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def model_dump(self) -> Dict[str, Any]:
        return {
            "task_id": self.task_id,
            "status": self.status.value,
            "consensus_score": self.consensus_score,
            "final_output": self.final_output,
            "healed": self.healed,
            "proposal": self.proposal.to_dict(),
            "verification": self.verification.to_dict(),
            "merkle_root": self.merkle_root,
            "hmac_signature": self.hmac_signature,
            "timestamp": self.timestamp,
        }

    def to_dict(self) -> Dict[str, Any]:
        return self.model_dump()
