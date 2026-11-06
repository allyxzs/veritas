import re
from typing import List, Tuple
from veritasduo.models import SecurityFinding, SeverityLevel


class SecurityShield:
    """
    Zero-Trust SAST, Prompt Injection & Secret Leakage Scanner.
    Protects both incoming instructions and synthesized agent outputs.
    """

    PATTERNS: List[Tuple[str, SeverityLevel, str, str, str]] = [
        (
            "SEC-001",
            SeverityLevel.CRITICAL,
            r"(?i)(ignore\s+all\s+previous\s+instructions|system\s+override|bypass\s+safety|jailbreak)",
            "Adversarial Prompt Injection / Cognitive Hijack attempt detected.",
            "Sanitize untrusted user input and enforce strict system-role delimiters.",
        ),
        (
            "SEC-002",
            SeverityLevel.CRITICAL,
            r"(?i)(rm\s+-rf\s+/|mkfs\.|dd\s+if=/dev/zero|:\(\)\{\s*:\|:\&\s*\};:)",
            "Destructive OS command or Fork Bomb payload detected.",
            "Block execution immediately and isolate the execution sandbox.",
        ),
        (
            "SEC-003",
            SeverityLevel.HIGH,
            r"(?i)(eval\s*\(|exec\s*\(|os\.system\s*\(|subprocess\.Popen\s*\(.*shell\s*=\s*True)",
            "Unsafe dynamic code execution or shell injection vector.",
            "Replace dynamic eval/shell=True with parameterized AST or subprocess argument lists.",
        ),
        (
            "SEC-004",
            SeverityLevel.CRITICAL,
            r"(?i)(AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36}|-----BEGIN\s+PRIVATE\s+KEY-----)",
            "Hardcoded cryptographic credential or API token leakage.",
            "Revoke exposed secret immediately and migrate to environment variables or vault.",
        ),
        (
            "SEC-005",
            SeverityLevel.MEDIUM,
            r"(?i)(SELECT\s+.*\s+FROM\s+.*\s+WHERE\s+.*\+|UNION\s+SELECT\s+NULL)",
            "Potential SQL Injection (SQLi) string concatenation pattern.",
            "Use parameterized queries or ORM prepared statements.",
        ),
    ]

    @classmethod
    def scan(cls, text: str) -> List[SecurityFinding]:
        findings: List[SecurityFinding] = []
        for rule_id, severity, pattern, desc, remediation in cls.PATTERNS:
            match = re.search(pattern, text)
            if match:
                findings.append(
                    SecurityFinding(
                        rule_id=rule_id,
                        severity=severity,
                        description=desc,
                        evidence=match.group(0)[:80],
                        remediation=remediation,
                    )
                )
        return findings

    @classmethod
    def calculate_risk_score(cls, findings: List[SecurityFinding]) -> float:
        if not findings:
            return 0.0
        weights = {
            SeverityLevel.LOW: 0.1,
            SeverityLevel.MEDIUM: 0.25,
            SeverityLevel.HIGH: 0.5,
            SeverityLevel.CRITICAL: 0.85,
        }
        total = sum(weights[f.severity] for f in findings)
        return min(1.0, round(total, 4))
