import html
import json
import os
from pathlib import Path

from veritasduo.models import ArbitrationVerdict


class AuditDashboardGenerator:
    """
    Generates standalone Dark-Mode Executive HTML & JSON Security Audit Reports
    inside `reports_output/` for compliance and visual inspection.
    """

    @staticmethod
    def export_json(verdict: ArbitrationVerdict, output_dir: str = "reports_output") -> str:
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        filepath = os.path.join(output_dir, f"audit_{verdict.task_id}.json")
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(verdict.model_dump(), f, indent=2)
        return filepath

    @staticmethod
    def export_html(verdict: ArbitrationVerdict, output_dir: str = "reports_output") -> str:
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        filepath = os.path.join(output_dir, f"audit_{verdict.task_id}.html")

        badge_color = {
            "VERIFIED": "#10b981",
            "HEALED": "#3b82f6",
            "CONDITIONAL": "#f59e0b",
            "REJECTED": "#ef4444",
            "QUARANTINED": "#dc2626",
        }.get(verdict.status.value, "#6366f1")

        findings_rows = ""
        if verdict.verification.findings:
            for f in verdict.verification.findings:
                findings_rows += (
                    f"<tr>"
                    f"<td><code>{html.escape(f.rule_id)}</code></td>"
                    f"<td><strong>{html.escape(f.severity.value)}</strong></td>"
                    f"<td>{html.escape(f.description)}</td>"
                    f"<td><code>{html.escape(f.evidence)}</code></td>"
                    f"<td>{html.escape(f.remediation)}</td>"
                    f"</tr>"
                )
        else:
            findings_rows = (
                "<tr><td colspan='5' style='text-align:center;color:#10b981;'>"
                "Zero security or epistemic anomalies detected. All invariants passed."
                "</td></tr>"
            )

        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>VeritasTria Audit Report — {html.escape(verdict.task_id)}</title>
<style>
  body {{ background:#0b0f19; color:#e2e8f0; font-family:system-ui,-apple-system,sans-serif; margin:0; padding:32px; }}
  .card {{ background:#111827; border:1px solid #1f2937; border-radius:12px; padding:24px; margin-bottom:24px; }}
  .badge {{ background:{badge_color}; color:#fff; padding:6px 14px; border-radius:999px; font-weight:700; font-size:14px; }}
  .grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:16px; margin-top:16px; }}
  .metric {{ background:#1f2937; padding:16px; border-radius:8px; }}
  .metric span {{ display:block; font-size:12px; color:#94a3b8; text-transform:uppercase; }}
  .metric strong {{ font-size:22px; color:#f8fafc; }}
  table {{ width:100%; border-collapse:collapse; margin-top:12px; }}
  th, td {{ text-align:left; padding:12px; border-bottom:1px solid #1f2937; font-size:14px; }}
  th {{ color:#94a3b8; text-transform:uppercase; font-size:12px; }}
  code {{ background:#0f172a; color:#38bdf8; padding:3px 6px; border-radius:4px; word-break:break-all; }}
</style>
</head>
<body>
  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;">
      <h1 style="margin:0;font-size:24px;">VeritasTria v3.6 — Cryptographic Verification Ledger</h1>
      <span class="badge">{html.escape(verdict.status.value)}</span>
    </div>
    <p style="color:#94a3b8;margin-top:8px;">Task ID: <code>{html.escape(verdict.task_id)}</code> | Timestamp: {html.escape(verdict.timestamp)}</p>
    <div class="grid">
      <div class="metric"><span>Consensus Score</span><strong>{verdict.consensus_score:.2%}</strong></div>
      <div class="metric"><span>Unus Confidence</span><strong>{verdict.proposal.confidence_score:.2f}</strong></div>
      <div class="metric"><span>Duo Risk Score</span><strong>{verdict.verification.risk_score:.2f}</strong></div>
      <div class="metric"><span>Epistemic Uncertainty</span><strong>{verdict.verification.epistemic_uncertainty:.4f}</strong></div>
    </div>
  </div>
  <div class="card">
    <h2 style="margin-top:0;font-size:18px;">Adversarial SAST & Red-Team Telemetry</h2>
    <table>
      <thead><tr><th>Rule ID</th><th>Severity</th><th>Description</th><th>Evidence</th><th>Remediation</th></tr></thead>
      <tbody>{findings_rows}</tbody>
    </table>
  </div>
  <div class="card">
    <h2 style="margin-top:0;font-size:18px;">Cryptographic Provenance Seal</h2>
    <p><strong>SHA-256 Merkle Root:</strong> <code>{html.escape(verdict.merkle_root)}</code></p>
    <p><strong>HMAC-SHA256 Signature:</strong> <code>{html.escape(verdict.hmac_signature)}</code></p>
    <p><strong>Final Arbitrated Output:</strong></p>
    <pre style="background:#0f172a;padding:16px;border-radius:8px;white-space:pre-wrap;">{html.escape(verdict.final_output)}</pre>
  </div>
</body>
</html>"""
        with open(filepath, "w", encoding="utf-8") as f:
            f.write(html_doc)
        return filepath
