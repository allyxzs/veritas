import re
from urllib.parse import urlparse
from typing import Dict, Any, List
from veritasduo.core.models import EvidenceItem

HIGH_RISK_TLDS = {".tk", ".xyz", ".top", ".gq", ".ml", ".cf", ".zip", ".mov"}
PHISHING_KEYWORDS = {"login", "secure", "update", "verify", "account", "bank", "auth", "wallet", "confirm"}


class OSINTThreatEngine:
    """Motor OSINT para inspeção forense de URLs, domínios, endereços IP e artefatos."""

    def inspect_indicator(self, indicator: str) -> Dict[str, Any]:
        alpha_evidences: List[EvidenceItem] = []
        beta_evidences: List[EvidenceItem] = []

        alpha_score = 85
        beta_score = 85

        parsed = urlparse(indicator if "://" in indicator else f"http://{indicator}")
        host = (parsed.hostname or indicator).lower()
        path_and_query = f"{parsed.path}?{parsed.query}".lower()

        # Inquisitor (Alpha): Estrutura de rede, protocolo e anatomia do indicador
        if indicator.startswith("http://"):
            alpha_score -= 20
            alpha_evidences.append(
                EvidenceItem(
                    category="TRANSPORT_SECURITY",
                    severity="MEDIUM",
                    description="Protocolo HTTP não criptografado detectado (ausência de TLS/HTTPS).",
                    location=indicator,
                    confidence=1.0,
                )
            )
        elif indicator.startswith("https://"):
            alpha_evidences.append(
                EvidenceItem(
                    category="TRANSPORT_SECURITY",
                    severity="LOW",
                    description="Esquema HTTPS presente no indicador.",
                    location=indicator,
                    confidence=1.0,
                )
            )

        if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", host):
            alpha_score -= 30
            alpha_evidences.append(
                EvidenceItem(
                    category="RAW_IP_HOST",
                    severity="HIGH",
                    description=f"O alvo utiliza endereço IP direto ({host}) em vez de domínio registrado com DNS reverso.",
                    location=host,
                    confidence=0.98,
                )
            )

        # Advocatus (Beta): Heurística anti-phishing, typosquatting e parâmetros suspeitos
        for tld in HIGH_RISK_TLDS:
            if host.endswith(tld):
                beta_score -= 35
                beta_evidences.append(
                    EvidenceItem(
                        category="HIGH_RISK_TLD",
                        severity="HIGH",
                        description=f"Domínio utiliza TLD frequentemente associado a campanhas efêmeras de phishing/malware ({tld}).",
                        location=host,
                        confidence=0.9,
                    )
                )

        matched_keywords = [kw for kw in PHISHING_KEYWORDS if kw in host or kw in path_and_query]
        if len(matched_keywords) >= 2:
            beta_score -= 30
            beta_evidences.append(
                EvidenceItem(
                    category="SOCIAL_ENGINEERING_URI",
                    severity="HIGH",
                    description=f"Múltiplas iscas semânticas de credenciais na URI: {', '.join(matched_keywords)}.",
                    location=indicator,
                    confidence=0.92,
                )
            )

        if "@" in indicator:
            beta_score -= 40
            beta_evidences.append(
                EvidenceItem(
                    category="URI_OBFUSCATION",
                    severity="CRITICAL",
                    description="Caractere '@' presente na URL — técnica clássica para mascarar o verdadeiro host de destino.",
                    location=indicator,
                    confidence=0.99,
                )
            )

        return {
            "alpha_score": max(0, min(100, alpha_score)),
            "beta_score": max(0, min(100, beta_score)),
            "alpha_evidences": alpha_evidences,
            "beta_evidences": beta_evidences,
            "stats": {
                "host": host,
                "scheme": parsed.scheme,
                "matched_phishing_terms": matched_keywords,
            },
        }
