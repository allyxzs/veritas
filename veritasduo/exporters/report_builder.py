from pathlib import Path
from veritasduo.config import settings
from veritasduo.core.models import DualVerdictReport


def export_report(report: DualVerdictReport, fmt: str = "html") -> str:
    """Exporta o relatório Dual-Core em HTML (Dashboard Dark), Markdown ou JSON."""
    out_dir = Path(settings.reports_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    fmt = fmt.lower().strip()

    if fmt == "json":
        file_path = out_dir / f"{report.audit_id}.json"
        file_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        return str(file_path)

    if fmt == "md":
        file_path = out_dir / f"{report.audit_id}.md"
        md = [
            f"# ⚖️ Relatório Oficial VeritasDuo — `{report.audit_id}`",
            f"- **Data/Hora (UTC):** {report.timestamp}",
            f"- **Tipo de Auditoria:** `{report.audit_type}`",
            f"- **Alvo:** `{report.target}`",
            f"- **Veritas Trust Score:** **{report.final_trust_score}/100** (`{report.verdict_status}`)",
            f"- **Assinatura SHA-256:** `{report.sha256_signature}`",
            "",
            f"## 🔵 {report.alpha_inquisitor.agent_name} (Score: {report.alpha_inquisitor.score}/100)",
            f"{report.alpha_inquisitor.summary}",
            "### Evidências Alpha:",
        ]
        for ev in report.alpha_inquisitor.evidences:
            md.append(f"- **[{ev.severity}] {ev.category}**: {ev.description} ({ev.location or 'Geral'})")

        md.extend(
            [
                "",
                f"## 🔴 {report.beta_advocatus.agent_name} (Score: {report.beta_advocatus.score}/100)",
                f"{report.beta_advocatus.summary}",
                "### Evidências Beta (Red Team):",
            ]
        )
        for ev in report.beta_advocatus.evidences:
            md.append(f"- **[{ev.severity}] {ev.category}**: {ev.description} ({ev.location or 'Geral'})")

        file_path.write_text("\n".join(md), encoding="utf-8")
        return str(file_path)

    # Default: HTML Dark Mode Dashboard
    file_path = out_dir / f"{report.audit_id}.html"
    alpha_items = "".join(
        f"<li><strong>[{e.severity}] {e.category}:</strong> {e.description} <em>({e.location or 'N/A'})</em></li>"
        for e in report.alpha_inquisitor.evidences
    ) or "<li>Nenhuma anomalia estrutural registrada.</li>"

    beta_items = "".join(
        f"<li><strong>[{e.severity}] {e.category}:</strong> {e.description} <em>({e.location or 'N/A'})</em></li>"
        for e in report.beta_advocatus.evidences
    ) or "<li>Nenhuma vulnerabilidade adversarial detectada.</li>"

    html_content = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<title>VeritasDuo Report — {report.audit_id}</title>
<style>
  body {{ background: #0f172a; color: #f8fafc; font-family: 'Segoe UI', system-ui, sans-serif; margin: 2rem; }}
  .container {{ max-width: 980px; margin: auto; }}
  .header {{ background: #1e293b; padding: 1.5rem; border-radius: 12px; border-left: 6px solid #6366f1; }}
  .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem; margin-top: 1.5rem; }}
  .card {{ background: #1e293b; padding: 1.25rem; border-radius: 10px; }}
  .alpha {{ border-top: 4px solid #38bdf8; }}
  .beta {{ border-top: 4px solid #f43f5e; }}
  .score {{ font-size: 2rem; font-weight: bold; color: #38bdf8; }}
  code {{ background: #090d16; padding: 2px 6px; border-radius: 4px; color: #a5b4fc; }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>⚖️ VERITASDUO v2.0 — Relatório de Consenso Dual-Core</h1>
    <p><strong>ID:</strong> <code>{report.audit_id}</code> | <strong>Alvo:</strong> <code>{report.target}</code></p>
    <p><strong>Trust Score Final:</strong> <span class="score">{report.final_trust_score}/100</span> — <code>{report.verdict_status}</code></p>
    <p><small>Assinatura SHA-256: <code>{report.sha256_signature}</code></small></p>
  </div>
  <div class="grid">
    <div class="card alpha">
      <h2>🔵 {report.alpha_inquisitor.agent_name}</h2>
      <p><strong>Score Alpha:</strong> {report.alpha_inquisitor.score}/100</p>
      <p>{report.alpha_inquisitor.summary}</p>
      <ul>{alpha_items}</ul>
    </div>
    <div class="card beta">
      <h2>🔴 {report.beta_advocatus.agent_name}</h2>
      <p><strong>Score Beta:</strong> {report.beta_advocatus.score}/100</p>
      <p>{report.beta_advocatus.summary}</p>
      <ul>{beta_items}</ul>
    </div>
  </div>
</div>
</body>
</html>"""
    file_path.write_text(html_content, encoding="utf-8")
    return str(file_path)
