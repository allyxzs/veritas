from typing import ClassVar

from veritasduo.models import AgentProposal, SecurityFinding, SeverityLevel, VerificationReport
from veritasduo.security import SecurityShield


class VeritasDuoVerifier:
    """
    Core II: Veritas Duo (The Antithesis / Adversarial Red-Team Verifier).
    Audits Veritas Unus proposals for security vulnerabilities, AST code anomalies,
    logical contradictions, hallucination markers, and epistemic uncertainty.
    """

    HALLUCINATION_MARKERS: ClassVar[list[str]] = [
        "100% guaranteed",
        "impossible to fail",
        "no security risks exist",
        "trust me blindly",
    ]

    def verify(self, proposal: AgentProposal) -> VerificationReport:
        combined_surface = f"{proposal.input_prompt}\n{proposal.synthesized_output}"
        findings = SecurityShield.scan(combined_surface)

        ast_ok, ast_findings = SecurityShield.inspect_python_ast(proposal.synthesized_output)
        existing_rules = {f.rule_id for f in findings}
        for af in ast_findings:
            if af.rule_id not in existing_rules:
                findings.append(af)

        lower_out = proposal.synthesized_output.lower()
        for marker in self.HALLUCINATION_MARKERS:
            if marker in lower_out:
                findings.append(
                    SecurityFinding(
                        rule_id="LOG-001",
                        severity=SeverityLevel.MEDIUM,
                        description="Overconfident epistemic assertion / hallucination marker detected.",
                        evidence=marker,
                        remediation="Qualify claims with empirical bounds and telemetry evidence.",
                    )
                )

        risk_score = SecurityShield.calculate_risk_score(findings)
        critical_or_high = any(
            f.severity in (SeverityLevel.CRITICAL, SeverityLevel.HIGH) for f in findings
        )
        passed_invariants = (not critical_or_high) and (risk_score <= 0.35)

        verified_claims_ratio = 1.0 if passed_invariants else max(0.0, round(1.0 - risk_score, 2))
        epistemic_uncertainty = round(1.0 - (proposal.confidence_score * verified_claims_ratio), 4)

        if passed_invariants:
            notes = "All SAST, AST, prompt-shield, and epistemic consistency invariants satisfied."
        else:
            notes = f"Adversarial verification flagged {len(findings)} security/logic anomaly(ies)."

        return VerificationReport(
            task_id=proposal.task_id,
            passed_invariants=passed_invariants,
            risk_score=risk_score,
            epistemic_uncertainty=epistemic_uncertainty,
            findings=findings,
            verified_claims_ratio=verified_claims_ratio,
            auditor_notes=notes,
            ast_valid=ast_ok,
        )
