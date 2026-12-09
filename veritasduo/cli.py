import argparse
import json
import sys

from veritasduo.orchestrator import VeritasOrchestrator
from veritasduo.reporting import AuditDashboardGenerator


def render_verdict(verdict) -> None:
    border = "=" * 78
    print(border)
    print("  VERITASTRIA v3.6 — DUAL-BRAIN VERIFICATION & CRYPTOGRAPHIC AUDIT LEDGER")
    print(border)
    print(f"  Task ID         : {verdict.task_id}")
    print(f"  Verdict Status  : [{verdict.status.value}] (Healed: {verdict.healed})")
    print(f"  Consensus Score : {verdict.consensus_score:.2%}")
    print(f"  Unus Confidence : {verdict.proposal.confidence_score:.2f}")
    print(f"  Duo Risk Score  : {verdict.verification.risk_score:.2f}")
    print(f"  Uncertainty     : {verdict.verification.epistemic_uncertainty:.4f}")
    print(f"  Merkle Root     : {verdict.merkle_root}")
    print(f"  HMAC Signature  : {verdict.hmac_signature}")
    print("-" * 78)

    if verdict.verification.findings:
        print("  [!] ADVERSARIAL RED-TEAM FINDINGS:")
        for f in verdict.verification.findings:
            print(f"      * [{f.rule_id}] ({f.severity.value}): {f.description}")
            print(f"        Remediation: {f.remediation}")
        print("-" * 78)

    print(f"  FINAL OUTPUT:\n  {verdict.final_output}")
    print(border)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="veritas",
        description="VeritasTria v3.6 (Unus + Duo + DualBrain): Autonomous AI Verification & Security Agent",
    )
    parser.add_argument(
        "prompt",
        nargs="?",
        default="Verify microservice zero-trust deployment architecture.",
        help="Input prompt or instruction to synthesize and verify.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output raw cryptographic verdict in JSON format.",
    )
    parser.add_argument(
        "--heal",
        action="store_true",
        help="Enable Self-Healing SAST auto-remediation for recoverable anomalies.",
    )
    parser.add_argument(
        "--report",
        action="store_true",
        help="Generate HTML & JSON executive audit reports inside reports_output/.",
    )
    args = parser.parse_args(argv)

    orchestrator = VeritasOrchestrator(auto_heal=args.heal)
    verdict = orchestrator.execute(args.prompt)

    if args.report:
        html_path = AuditDashboardGenerator.export_html(verdict)
        json_path = AuditDashboardGenerator.export_json(verdict)
        if not args.json:
            print(f"[+] Executive Audit Reports saved to: {html_path} & {json_path}")

    if args.json:
        print(json.dumps(verdict.model_dump(), indent=2))
    else:
        render_verdict(verdict)

    return 0


if __name__ == "__main__":
    sys.exit(main())
