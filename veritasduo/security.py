import ast
import re
from typing import ClassVar

from veritasduo.models import SecurityFinding, SeverityLevel


class SecurityShield:
    """
    Zero-Trust SAST, AST Deep Inspector, Prompt Injection & Self-Healing Sanitizer.
    Protects incoming instructions, code blocks, and synthesized agent outputs.
    """

    PATTERNS: ClassVar[list[tuple[str, SeverityLevel, str, str, str]]] = [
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
            r"(?i)(AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36}|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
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
            r"(?i)(pickle\.loads?\s*\(|yaml\.load\s*\(|marshal\.loads?\s*\()",
            "Insecure Deserialization vector (arbitrary code execution risk).",
            "Use yaml.safe_load() or JSON schema validation instead of raw pickle/yaml.load.",
        ),
    ]

    DANGEROUS_AST_CALLS: ClassVar[set[str]] = {"eval", "exec", "compile", "__import__"}

    # Dangerous dotted calls (ast.Attribute). subprocess.* only counts when
    # called with shell=True (parity with SEC-003) — plain subprocess.run([...])
    # with an argument list is legitimate and must NOT be flagged.
    DANGEROUS_AST_ATTRS: ClassVar[set[str]] = {
        "os.system",
        "os.popen",
        "os.execv",
        "os.execl",
        "os.execve",
        "os.execvp",
        "os.execlp",
        "os.execvpe",
        "os.spawnl",
        "os.spawnle",
        "os.spawnlp",
        "os.spawnv",
        "os.spawnve",
        "os.spawnvp",
        "os.spawnvpe",
        "pickle.load",
        "pickle.loads",
        "marshal.load",
        "marshal.loads",
        "yaml.load",
        "builtins.eval",
        "builtins.exec",
    }
    SHELL_TRUE_SUBPROCESS: ClassVar[set[str]] = {"subprocess.Popen", "subprocess.call", "subprocess.run", "subprocess.check_output"}

    @classmethod
    def scan(cls, text: str) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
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
    def _dotted_name(cls, node: ast.AST) -> str:
        """Resolve `a.b.c` for ast.Name / ast.Attribute chains, else ''."""
        parts: list[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            return ".".join(reversed(parts))
        return ""

    @classmethod
    def inspect_python_ast(cls, code_snippet: str) -> tuple[bool, list[SecurityFinding]]:
        """
        Parses Python code snippets into an Abstract Syntax Tree (AST)
        to detect dangerous calls even if obfuscated by formatting.

        v3.5 only saw bare builtins (eval/exec/compile/__import__). v3.6 also
        inspects dotted attribute calls (AST-002): os.system, pickle.loads,
        yaml.load, subprocess.* with shell=True, etc. Alias tracking is NOT
        done (``import os as o; o.system()`` evades the AST layer, though the
        regex layer may still catch the literal text).
        """
        findings: list[SecurityFinding] = []
        try:
            tree = ast.parse(code_snippet)
        except SyntaxError:
            return True, findings

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if isinstance(node.func, ast.Name):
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
                continue
            if isinstance(node.func, ast.Attribute):
                dotted = cls._dotted_name(node.func)
                if dotted in cls.SHELL_TRUE_SUBPROCESS:
                    shell_true = any(
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                        for kw in node.keywords
                    )
                    if not shell_true:
                        continue
                    findings.append(
                        SecurityFinding(
                            rule_id="AST-002",
                            severity=SeverityLevel.HIGH,
                            description=f"AST Inspector flagged shell injection vector: {dotted}(shell=True)",
                            evidence=f"{dotted}(..., shell=True)",
                            remediation="Use subprocess with an argument list and shell=False.",
                        )
                    )
                elif dotted in cls.DANGEROUS_AST_ATTRS:
                    findings.append(
                        SecurityFinding(
                            rule_id="AST-002",
                            severity=SeverityLevel.HIGH,
                            description=f"AST Inspector flagged dangerous call: {dotted}()",
                            evidence=f"{dotted}(...)",
                            remediation="Use a safe alternative (e.g., yaml.safe_load, json, ast.literal_eval).",
                        )
                    )
        return len(findings) == 0, findings

    @classmethod
    def sanitize_and_heal(cls, text: str) -> tuple[str, bool]:
        """
        Self-Healing Auto-Remediation Engine:
        Automatically redacts leaked credentials and replaces unsafe calls with safe equivalents.

        v3.6 completes the v3.5 healer, which left two gaps: PEM private-key
        blocks were never redacted, and exec()/os.system()/pickle.loads() had
        no remediation at all. Calls with no safe drop-in replacement are
        renamed to inert ``*_bloqueado`` stubs (syntax is preserved, the call
        can no longer execute); yaml.load/eval keep their safe equivalents.
        """
        healed = text
        modified = False

        # Redact AWS, OpenAI, and GitHub tokens
        # nosec B105 below: this is a *detection* regex for leaked secrets, not a credential.
        secret_pattern = r"(AKIA[0-9A-Z]{16}|sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{36})"  # nosec B105
        if re.search(secret_pattern, healed):
            healed = re.sub(secret_pattern, "[REDACTED_BY_VERITAS_SHIELD]", healed)
            modified = True

        # Redact PEM private-key blocks of any type (RSA, EC, OPENSSH, ENCRYPTED...)
        pem_pattern = r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"
        if re.search(pem_pattern, healed, flags=re.DOTALL):
            healed = re.sub(pem_pattern, "[REDACTED_BY_VERITAS_SHIELD]", healed, flags=re.DOTALL)
            modified = True

        # Upgrade unsafe yaml.load(x) to yaml.safe_load(x)
        if "yaml.load(" in healed:
            healed = healed.replace("yaml.load(", "yaml.safe_load(")
            modified = True

        # Upgrade eval( to ast.literal_eval(
        if re.search(r"\beval\s*\(", healed):
            healed = re.sub(r"\beval\s*\(", "ast.literal_eval(", healed)
            modified = True

        # Neutralize calls with no safe equivalent (renamed to inert stubs)
        for dangerous, inert in [
            (r"\bexec\s*\(", "exec_bloqueado("),
            (r"\bos\.system\s*\(", "os_system_bloqueado("),
            (r"\bos\.popen\s*\(", "os_popen_bloqueado("),
            (r"\bpickle\.loads?\s*\(", "pickle_loads_bloqueado("),
            (r"\bmarshal\.loads?\s*\(", "marshal_loads_bloqueado("),
        ]:
            if re.search(dangerous, healed):
                healed = re.sub(dangerous, inert, healed)
                modified = True

        return healed, modified

    @classmethod
    def calculate_risk_score(cls, findings: list[SecurityFinding]) -> float:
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
