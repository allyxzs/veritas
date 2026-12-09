import os

from veritasduo.crypto import CryptoLedger
from veritasduo.duo import VeritasDuoVerifier
from veritasduo.ledger import append_record
from veritasduo.models import (
    AgentProposal,
    ArbitrationVerdict,
    VerdictStatus,
    VerificationReport,
)
from veritasduo.security import SecurityShield
from veritasduo.unus import VeritasUnus


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ[name])
    except (KeyError, ValueError):
        return default


class VeritasOrchestrator:
    """
    Core III: Veritas Arbitrator (The Synthesis, Auto-Healing & Byzantine Consensus Engine).
    Coordinates Veritas Unus and Veritas Duo, computes consensus scores,
    applies self-healing sanitization when enabled, and seals the verdict in a Merkle Ledger.

    v3.6: thresholds and secret key can come from the environment
    (VERITAS_MIN_CONFIDENCE, VERITAS_MAX_RISK_SCORE, VERITAS_SECRET_KEY) —
    the .env.example values are now actually honoured. Explicit constructor
    arguments still take precedence over the environment.
    """

    def __init__(
        self,
        min_confidence: float | None = None,
        max_risk_score: float | None = None,
        secret_key: str | None = None,
        auto_heal: bool = False,
        ledger_path: str | None = None,
    ):
        self.unus = VeritasUnus()
        self.duo = VeritasDuoVerifier()
        self.min_confidence = (
            min_confidence if min_confidence is not None else _env_float("VERITAS_MIN_CONFIDENCE", 0.70)
        )
        self.max_risk_score = (
            max_risk_score if max_risk_score is not None else _env_float("VERITAS_MAX_RISK_SCORE", 0.35)
        )
        self.secret_key = secret_key
        self.auto_heal = auto_heal
        # Opt-in persistent ledger (JSONL hash chain). None = no file writes.
        self.ledger_path = ledger_path

    def compute_consensus(
        self, proposal: AgentProposal, report: VerificationReport
    ) -> float:
        raw_score = (
            (proposal.confidence_score * 0.45)
            + ((1.0 - report.risk_score) * 0.40)
            + (report.verified_claims_ratio * 0.15)
        )
        return round(max(0.0, min(1.0, raw_score)), 4)

    def execute(self, prompt: str, context: dict | None = None) -> ArbitrationVerdict:
        proposal = self.unus.synthesize(prompt, context=context)
        verification = self.duo.verify(proposal)
        healed_flag = False

        # Self-Healing loop for recoverable anomalies (e.g., leaked token or unsafe function in output)
        if not verification.passed_invariants and self.auto_heal:
            healed_prompt, mod_p = SecurityShield.sanitize_and_heal(proposal.input_prompt)
            healed_out, mod_o = SecurityShield.sanitize_and_heal(proposal.synthesized_output)
            if mod_p or mod_o:
                proposal.input_prompt = healed_prompt
                proposal.synthesized_output = healed_out
                proposal.reasoning_chain.append("[ARBITRATOR-HEAL] Applied automatic SAST remediation.")
                verification = self.duo.verify(proposal)
                healed_flag = verification.passed_invariants

        consensus_score = self.compute_consensus(proposal, verification)

        if healed_flag:
            status = VerdictStatus.HEALED
            final_output = proposal.synthesized_output
        elif not verification.passed_invariants and verification.risk_score >= 0.75:
            status = VerdictStatus.QUARANTINED
            final_output = (
                "[VERITAS QUARANTINE] Execution halted by Veritas Duo Adversarial Shield. "
                f"Reason: {verification.auditor_notes}"
            )
        elif not verification.passed_invariants:
            status = VerdictStatus.REJECTED
            final_output = (
                "[VERITAS REJECTED] Output failed verification invariants. "
                f"Risk Score: {verification.risk_score}"
            )
        elif consensus_score < self.min_confidence:
            status = VerdictStatus.CONDITIONAL
            final_output = f"[CONDITIONAL VERIFICATION] {proposal.synthesized_output}"
        else:
            status = VerdictStatus.VERIFIED
            final_output = proposal.synthesized_output

        merkle_blocks = [
            proposal.task_id,
            proposal.input_prompt,
            proposal.synthesized_output,
            str(verification.risk_score),
            status.value,
        ] + proposal.reasoning_chain

        merkle_root = CryptoLedger.compute_merkle_root(merkle_blocks)

        signing_payload = {
            "task_id": proposal.task_id,
            "status": status.value,
            "consensus_score": consensus_score,
            "merkle_root": merkle_root,
        }
        hmac_sig = CryptoLedger.sign_payload(signing_payload, secret_key=self.secret_key)

        verdict = ArbitrationVerdict(
            task_id=proposal.task_id,
            status=status,
            consensus_score=consensus_score,
            final_output=final_output,
            proposal=proposal,
            verification=verification,
            merkle_root=merkle_root,
            hmac_signature=hmac_sig,
            healed=healed_flag,
        )

        if self.ledger_path:
            try:
                append_record(
                    self.ledger_path,
                    {
                        "task_id": verdict.task_id,
                        "status": verdict.status.value,
                        "consensus_score": verdict.consensus_score,
                        "risk_score": verification.risk_score,
                        "merkle_root": verdict.merkle_root,
                        "hmac_signature": verdict.hmac_signature,
                        "healed": verdict.healed,
                    },
                )
            except OSError:
                pass  # ledger é opt-in e nunca deve quebrar uma verificação

        return verdict
