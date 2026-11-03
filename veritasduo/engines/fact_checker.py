import re
from typing import Dict, Any, List
from veritasduo.core.models import EvidenceItem

SENSATIONALIST_MARKERS = [
    r"(?i)\b(urgente|bomba|100% garantido|segredo revelado|mídia esconde|milagroso|choque|imperdível)\b",
    r"!{2,}",
    r"\b[A-ZÁÉÍÓÚÂÊÔÃÕÇ]{6,}\b.*\b[A-ZÁÉÍÓÚÂÊÔÃÕÇ]{6,}\b",
]

ABSOLUTE_CLAIMS = [
    r"(?i)\b(nunca falha|impossível dar errado|todos os cientistas|cura definitiva|risco zero|dobrar.*velocidade)\b"
]

EVIDENCE_MARKERS = [
    r"(?i)\b(segundo estudo|doi:| fonte:|relatório|dados de|universidade|instituto|estatística|cve-\d{4}-\d+)\b"
]


class FactCheckEngine:
    """Motor dialético para avaliação de alegações, notícias, textos e consistência semântica."""

    def evaluate_claim(self, claim_text: str) -> Dict[str, Any]:
        alpha_evidences: List[EvidenceItem] = []
        beta_evidences: List[EvidenceItem] = []

        alpha_score = 75
        beta_score = 80

        # Inquisitor (Alpha): Busca lastro factual, referências, números e estrutura objetiva
        has_sources = any(re.search(p, claim_text) for p in EVIDENCE_MARKERS)
        if has_sources:
            alpha_score += 15
            alpha_evidences.append(
                EvidenceItem(
                    category="EMPIRICAL_ANCHOR",
                    severity="LOW",
                    description="O texto apresenta marcadores de citação, fontes ou identificadores técnicos verificáveis.",
                    confidence=0.88,
                )
            )
        else:
            alpha_score -= 15
            alpha_evidences.append(
                EvidenceItem(
                    category="MISSING_SOURCE",
                    severity="MEDIUM",
                    description="Nenhuma fonte primária, documento técnico ou métrica rastreável foi citada na afirmação.",
                    confidence=0.92,
                )
            )

        # Advocatus (Beta): Caça manipulação emocional, clickbait, hipérboles e links suspeitos
        for pattern in SENSATIONALIST_MARKERS:
            if re.search(pattern, claim_text):
                beta_score -= 22
                beta_evidences.append(
                    EvidenceItem(
                        category="RHETORICAL_MANIPULATION",
                        severity="HIGH",
                        description="Detectada linguagem apelativa/sensacionalista típica de engenharia social ou desinformação.",
                        confidence=0.91,
                    )
                )

        for pattern in ABSOLUTE_CLAIMS:
            if re.search(pattern, claim_text):
                beta_score -= 25
                beta_evidences.append(
                    EvidenceItem(
                        category="LOGICAL_FALLACY",
                        severity="HIGH",
                        description="Uso de generalização absoluta ou promessa irrealista ('100% garantido', 'risco zero').",
                        confidence=0.94,
                    )
                )

        urls = re.findall(r"https?://[^\s]+", claim_text)
        if urls:
            for u in urls:
                if re.search(r"(\d{1,3}\.){3}\d{1,3}|\.(tk|xyz|top|gq|cf)(/|$)", u.lower()):
                    beta_score -= 35
                    beta_evidences.append(
                        EvidenceItem(
                            category="SUSPICIOUS_LINK",
                            severity="CRITICAL",
                            description=f"URL embutida utiliza IP direto ou TLD de alto risco para phishing: {u}",
                            confidence=0.97,
                        )
                    )

        return {
            "alpha_score": max(0, min(100, alpha_score)),
            "beta_score": max(0, min(100, beta_score)),
            "alpha_evidences": alpha_evidences,
            "beta_evidences": beta_evidences,
            "stats": {
                "word_count": len(claim_text.split()),
                "Embedded_urls": len(urls),
                "has_empirical_anchors": has_sources,
            },
        }
