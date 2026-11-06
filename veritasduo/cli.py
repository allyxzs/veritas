import argparse
import json
import sys
from veritasduo.orchestrator import VeritasOrchestrator


def render_verdict(verdict) -> None:
    border = "=" * 78
    print(border)
    print("  VERITASTRIA v3.0 — DUAL-CORE VERIFICATION & CRYPTOGRAPHIC AUDIT LEDGER")
    print(border)
    print(f"  Task ID         : {verdict.task_id}")
    print(f"  Verdict Status  : [{verdict.status.value}]")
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
        description="VeritasTria (Unus + Duo): Dual-Core AI Verification & Security Agent",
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
    args = parser.parse_args(argv)

    orchestrator = VeritasOrchestrator()
    verdict = orchestrator.execute(args.prompt)

    if args.json:
        print(json.dumps(verdict.model_dump(), indent=2))
    else:
        render_verdict(verdict)

    return 0


if __name__ == "__main__":
    sys.exit(main())
