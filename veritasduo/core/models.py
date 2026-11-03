from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field


class EvidenceItem(BaseModel):
    category: str
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    description: str
    location: Optional[str] = None
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)


class CoreOpinion(BaseModel):
    agent_name: str
    role: str
    score: int = Field(..., ge=0, le=100, description="Trust/Safety score from 0 to 100")
    summary: str
    evidences: List[EvidenceItem] = []
    recommendations: List[str] = []


class DualVerdictReport(BaseModel):
    audit_id: str
    timestamp: str
    audit_type: str  # CODE_AUDIT, CLAIM_CHECK, OSINT_SCAN
    target: str
    alpha_inquisitor: CoreOpinion
    beta_advocatus: CoreOpinion
    final_trust_score: int
    divergence_delta: int
    verdict_status: str  # VERIFIED_TRUSTWORTHY, CAUTION_REQUIRED, COMPROMISED_OR_UNTRUSTED
    consensus_summary: str
    sha256_signature: str
    metadata: Dict[str, Any] = {}
