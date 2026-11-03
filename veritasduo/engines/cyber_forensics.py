import ast
import math
import re
from collections import Counter
from typing import Dict, Any, List
from veritasduo.core.models import EvidenceItem


SECURITY_SIGNATURES = [
    (
        r"(?i)(api_key|apikey|secret|password|passwd|token|private_key)\s*=\s*['\"][^'\"]{6,}['\"]",
        "CRITICAL",
        "Credencial ou segredo hardcoded diretamente no código-fonte.",
    ),
    (
        r"\beval\s*\(",
        "CRITICAL",
        "Execução dinâmica via 'eval()' detectada — vetor clássico de Remote Code Execution (RCE).",
    ),
    (
        r"\bexec\s*\(",
        "HIGH",
        "Uso de 'exec()' detectado — permite execução arbitrária de blocos dinâmicos.",
    ),
    (
        r"subprocess\..*shell\s*=\s*True",
        "CRITICAL",
        "Chamada de subprocesso com 'shell=True' — vulnerável a Command Injection no sistema operacional.",
    ),
    (
        r"pickle\.loads?\s*\(",
        "HIGH",
        "Desserialização insegura com 'pickle' — pode executar código malicioso na leitura.",
    ),
    (
        r"hashlib\.(md5|sha1)\s*\(",
        "MEDIUM",
        "Uso de algoritmo de hash criptograficamente fraco (MD5/SHA1).",
    ),
    (
        r"verify\s*=\s*False",
        "HIGH",
        "Verificação de certificado SSL/TLS desativada ('verify=False') — risco de Man-in-the-Middle (MitM).",
    ),
]


class CyberForensicsEngine:
    """Motor de análise estática (AST), entropia de Shannon e varredura de vulnerabilidades."""

    @staticmethod
    def calculate_shannon_entropy(text: str) -> float:
        if not text:
            return 0.0
        counts = Counter(text)
        length = len(text)
        return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)

    def analyze_source(self, source_code: str, filename: str = "<memory>") -> Dict[str, Any]:
        alpha_evidences: List[EvidenceItem] = []
        beta_evidences: List[EvidenceItem] = []

        # 1. Análise AST pelo Inquisitor (Alpha)
        try:
            tree = ast.parse(source_code)
            valid_syntax = True
        except SyntaxError as exc:
            return {
                "valid_syntax": False,
                "alpha_score": 0,
                "beta_score": 0,
                "alpha_evidences": [
                    EvidenceItem(
                        category="SYNTAX",
                        severity="CRITICAL",
                        description=f"Erro fatal de sintaxe na linha {exc.lineno}: {exc.msg}",
                        location=f"{filename}:{exc.lineno}",
                        confidence=1.0,
                    )
                ],
                "beta_evidences": [],
                "stats": {},
            }

        func_count = 0
        untyped_funcs = 0
        bare_excepts = 0
        globals_used = 0
        deep_nesting = 0

        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                func_count += 1
                if node.returns is None:
                    untyped_funcs += 1
                    alpha_evidences.append(
                        EvidenceItem(
                            category="TYPE_SAFETY",
                            severity="LOW",
                            description=f"Função '{node.name}' sem anotação de tipo de retorno.",
                            location=f"Linha {node.lineno}",
                            confidence=0.95,
                        )
                    )
                if len(node.body) > 30:
                    alpha_evidences.append(
                        EvidenceItem(
                            category="COMPLEXITY",
                            severity="MEDIUM",
                            description=f"Função '{node.name}' possui {len(node.body)} instruções (acima do limite de coesão).",
                            location=f"Linha {node.lineno}",
                            confidence=0.9,
                        )
                    )
            elif isinstance(node, ast.ExceptHandler):
                if node.type is None:
                    bare_excepts += 1
                    alpha_evidences.append(
                        EvidenceItem(
                            category="ERROR_HANDLING",
                            severity="HIGH",
                            description="Captura de exceção genérica ('except:') oculta falhas reais e dificulta auditoria.",
                            location=f"Linha {node.lineno}",
                            confidence=1.0,
                        )
                    )
            elif isinstance(node, ast.Global):
                globals_used += 1
                alpha_evidences.append(
                    EvidenceItem(
                        category="STATE_MUTATION",
                        severity="MEDIUM",
                        description="Mutação de estado via 'global' compromete concorrência e determinismo.",
                        location=f"Linha {node.lineno}",
                        confidence=0.9,
                    )
                )

        # 2. Análise Adversarial / Red Team pelo Advocatus (Beta)
        lines = source_code.splitlines()
        for idx, line in enumerate(lines, start=1):
            for pattern, severity, desc in SECURITY_SIGNATURES:
                if re.search(pattern, line):
                    beta_evidences.append(
                        EvidenceItem(
                            category="SECURITY_VULN",
                            severity=severity,
                            description=desc,
                            location=f"Linha {idx}: {line.strip()[:60]}",
                            confidence=0.96,
                        )
                    )

        shannon = self.calculate_shannon_entropy(source_code)
        if shannon > 5.2:
            beta_evidences.append(
                EvidenceItem(
                    category="OBFUSCATION",
                    severity="MEDIUM",
                    description=f"Alta entropia de caracteres ({shannon} bits/char) — possível payload ofuscado ou chave embutida.",
                    location="Arquivo completo",
                    confidence=0.75,
                )
            )

        # Cálculo de Scores (100 = perfeitamente confiável/seguro)
        alpha_penalty = (untyped_funcs * 4) + (bare_excepts * 18) + (globals_used * 12)
        beta_penalty = sum(
            30 if e.severity == "CRITICAL" else (18 if e.severity == "HIGH" else 8)
            for e in beta_evidences
        )

        alpha_score = max(0, 100 - alpha_penalty)
        beta_score = max(0, 100 - beta_penalty)

        return {
            "valid_syntax": valid_syntax,
            "alpha_score": alpha_score,
            "beta_score": beta_score,
            "alpha_evidences": alpha_evidences,
            "beta_evidences": beta_evidences,
            "stats": {
                "lines": len(lines),
                "functions": func_count,
                "untyped_functions": untyped_funcs,
                "bare_excepts": bare_excepts,
                "globals": globals_used,
                "shannon_entropy": shannon,
            },
        }
