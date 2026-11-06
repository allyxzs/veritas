import ast
import re
from typing import List, Tuple
from veritasduo.models import SecurityFinding, SeverityLevel


class SecurityShield:
    """
    Zero-Trust SAST, AST Deep Inspector, Prompt Injection & Self-Healing Sanitizer.
    Protects incoming instructions, code blocks, and synthesized agent outputs.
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
            r"(?i)(\beval\s*\(|\bexec\s*\(|os\.system\s*\(|subprocess\.Popen\s*\(.*shell\s*=\s*True)",
            "Unsafe dynamic code execution or shell injection vector.",
            "Replace dynamic eval/shell=True with ast.literal_eval or parameterized subprocess lists.",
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
        (
            "SEC-006",
            SeverityLevel.HIGH,
            r"(?i)(pickle\.loads\s*\(|yaml\.load\s*\([^,)]*\)|marshal\.loads\s*\()",
            "Insecure Deserialization vector (arbitrary code execution risk).",
            "Use yaml.safe_load() or JSON schema validation instead of raw pickle/yaml.load.",
        ),
    ]

    DANGEROUS_AST_CALLS = {"eval", "exec", "compile", "__import__"}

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
    def inspect_python_ast(cls, code_snippet: str) -> Tuple[bool, List[SecurityFinding]]:
        """
        Parses Python code snippets into an Abstract Syntax Tree (AST)
        to detect dangerous calls even if obfuscated by formatting.
        """
        findings: List[SecurityFinding] = []
        try:
            tree = ast.parse(code_snippet)
        except SyntaxError:
            return True, findings

        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in cls.DANGEROUS_AST_CALLS:
                    findings.append(
                        SecurityFinding(
                            rule_id="AST-001",
                            severity=SeverityLevel.HIGH,
                            description=f"AST Inspector flagged dangerous builtin call: {node.func.id}()",
                            evidence=f"{node.func.id}(...)",
                            remediation="Use safe static parsing (e.g., ast.literal_eval).",
                        )
                    )
        return len(findings) == 0, findings

    @classmethod
    def sanitize_and_heal(cls, text: str) -> Tuple[str, bool]:
        """
        Self-Healing Auto-Remediation Engine:
        Automatically redacts leaked credentials and replaces unsafe calls with safe equivalents.
        """
        healed = text
        modified = False

        # Redact AWS, OpenAI, and GitHub tokens
        secret_pattern = r"(AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36})"
        if re.search(secret_pattern, healed):
            healed = re.sub(secret_pattern, "[REDACTED_BY_VERITAS_SHIELD]", healed)
            modified = True

        # Upgrade unsafe yaml.load(x) to yaml.safe_load(x)
        if "yaml.load(" in healed:
            healed = healed.replace("yaml.load(", "yaml.safe_load(")
            modified = True

        # Upgrade eval( to ast.literal_eval(
        if re.search(r"\beval\s*\(", healed):
            healed = re.sub(r"\beval\s*\(", "ast.literal_eval(", healed)
            modified = True

        return healed, modified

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
