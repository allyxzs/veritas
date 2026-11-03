import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path
from veritasduo.core.models import CoreOpinion, DualVerdictReport
from veritasduo.engines import CyberForensicsEngine, FactCheckEngine, OSINTThreatEngine
from veritasduo.memory.ledger import CryptographicLedger


class VeritasDualBrain:
    """
    Cérebro Dual-Core do VeritasDuo.
    Coordena o Núcleo Alpha (Inquisitor) e o Núcleo Beta (Advocatus),
    calcula o consenso dialético e registra o veredito assinado no Ledger.
    """

    def __init__(self) -> None:
        self.forensics = CyberForensicsEngine()
        self.fact_checker = FactCheckEngine()
        self.osint = OSINTThreatEngine()
        self.ledger = CryptographicLedger()

    @staticmethod
    def _compute_verdict_status(score: int) -> str:
        if score >= 80:
            return "VERIFIED_TRUSTWORTHY"
        if score >= 50:
            return "CAUTION_REQUIRED"
        return "COMPROMISED_OR_UNTRUSTED"

    def _synthesize(
        self,
        audit_type: str,
        target: str,
        alpha: CoreOpinion,
        beta: CoreOpinion,
        metadata: dict,
    ) -> DualVerdictReport:
        audit_id = f"VD-{uuid.uuid4().hex[:8].upper()}"
        timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")

        # Ponderação: O núcleo Beta (Segurança/Red Team) tem peso ligeiramente maior quando encontra falhas críticas
        final_score = int(round((alpha.score * 0.45) + (beta.score * 0.55)))
        divergence = abs(alpha.score - beta.score)
        status = self._compute_verdict_status(final_score)

        consensus_summary = (
            f"Consenso Dual-Core atingido (Score Final: {final_score}/100 | Divergência Alpha/Beta: {divergence} pts). "
            f"Status: {status}."
        )

        raw_payload = f"{audit_id}|{timestamp}|{audit_type}|{target}|{final_score}|{status}"
        signature = hashlib.sha256(raw_payload.encode("utf-8")).hexdigest()

        report = DualVerdictReport(
            audit_id=audit_id,
            timestamp=timestamp,
            audit_type=audit_type,
            target=target,
            alpha_inquisitor=alpha,
            beta_advocatus=beta,
            final_trust_score=final_score,
            divergence_delta=divergence,
            verdict_status=status,
            consensus_summary=consensus_summary,
            sha256_signature=signature,
            metadata=metadata,
        )

        self.ledger.append_record(report)
        return report

    def audit_code_file(self, file_path: str) -> DualVerdictReport:
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Arquivo '{file_path}' não encontrado.")

        source = path.read_text(encoding="utf-8")
        res = self.forensics.analyze_source(source, filename=str(path))

        alpha = CoreOpinion(
            agent_name="Veritas-Inquisitor (Core Alpha)",
            role="Análise Estrutural AST, Tipagem e Coesão",
            score=res["alpha_score"],
            summary=f"Analisadas {res['stats'].get('lines', 0)} linhas e {res['stats'].get('functions', 0)} funções.",
            evidences=res["alpha_evidences"],
            recommendations=[
                "Adicionar Type Hints explícitos em todas as assinaturas de funções.",
                "Substituir blocos 'except:' genéricos por exceções específicas e logs estruturados.",
            ],
        )

        beta = CoreOpinion(
            agent_name="Veritas-Advocatus (Core Beta)",
            role="Red Team, Caça a Segredos, RCE e Entropia",
            score=res["beta_score"],
            summary=f"Entropia de Shannon medida em {res['stats'].get('shannon_entropy', 0)} bits/char com {len(res['beta_evidences'])} alertas de segurança.",
            evidences=res["beta_evidences"],
            recommendations=[
                "Remover imediatamente chaves de API do código e migrar para variáveis de ambiente (.env).",
                "Eliminar chamadas 'eval()', 'exec()' e 'shell=True' em subprocessos.",
            ],
        )

        return self._synthesize("CODE_AUDIT", str(path), alpha, beta, res["stats"])

    def verify_claim(self, claim_text: str) -> DualVerdictReport:
        res = self.fact_checker.evaluate_claim(claim_text)

        alpha = CoreOpinion(
            agent_name="Veritas-Inquisitor (Core Alpha)",
            role="Verificação de Fontes, Dados e Lastro Empírico",
            score=res["alpha_score"],
            summary="Avaliação de citações, referências verificáveis e densidade informacional.",
            evidences=res["alpha_evidences"],
            recommendations=["Exigir links para dados primários, DOI ou documentação oficial."],
        )

        beta = CoreOpinion(
            agent_name="Veritas-Advocatus (Core Beta)",
            role="Detecção de Desinformação, Viés, Clickbait e Phishing",
            score=res["beta_score"],
            summary="Inspeção adversarial contra engenharia social, hipérboles e links maliciosos.",
            evidences=res["beta_evidences"],
            recommendations=["Desconfiar de promessas absolutas, urgência artificial e domínios atípicos."],
        )

        return self._synthesize("CLAIM_CHECK", claim_text[:120], alpha, beta, res["stats"])

    def inspect_osint(self, indicator: str) -> DualVerdictReport:
        res = self.osint.inspect_indicator(indicator)

        alpha = CoreOpinion(
            agent_name="Veritas-Inquisitor (Core Alpha)",
            role="Anatomia de Rede, Protocolo e Host",
            score=res["alpha_score"],
            summary=f"Inspeção técnica do host '{res['stats']['host']}' e protocolo '{res['stats']['scheme']}'.",
            evidences=res["alpha_evidences"],
            recommendations=["Validar certificados TLS e registros WHOIS/DNS antes de interagir."],
        )

        beta = CoreOpinion(
            agent_name="Veritas-Advocatus (Core Beta)",
            role="Detecção de Phishing, Typosquatting e IoCs",
            score=res["beta_score"],
            summary=f"Termos sensíveis detectados na URI: {len(res['stats']['matched_phishing_terms'])}.",
            evidences=res["beta_evidences"],
            recommendations=["Bloquear indicador no firewall/proxy se não houver justificativa operacional."],
        )

        return self._synthesize("OSINT_SCAN", indicator, alpha, beta, res["stats"])
