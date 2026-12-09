"""
VERITAS v3.6 — Command-line entry point (standard library only).

v3.5 shipped a main.py that could never run: it imported typer, rich and
uvicorn (none installed, none in requirements.txt) plus four modules that
did not exist (veritasduo.config, veritasduo.core.plugin_loader,
veritasduo.exporters.report_builder, veritasduo.api.server). Every command
— verify-code, verify-claim, osint, ledger, plugins, serve, chat — died on
`ModuleNotFoundError` before doing anything.

v3.6 rebuilds the same surface on top of the real v3.5 engine, with zero
new dependencies. The old FastAPI server (`serve`) and plugin system do not
exist in this runtime and are documented as removed, not faked.

Usage:
    python main.py verify-code <arquivo.py> [--json]
    python main.py verify-claim "texto ou afirmação" [--json] [--record]
    python main.py osint <url|domínio|ip> [--json]
    python main.py ledger [--verify] [--path <ledger.jsonl>]
    python main.py chat
    python main.py --version
"""

import argparse
import json
import sys
from pathlib import Path

from veritasduo.core.dual_brain import VeritasDualBrain
from veritasduo.ledger import list_records, verify_chain
from veritasduo.osint import inspect_osint
from veritasduo.security import SecurityShield

__version__ = "3.6.0"
DEFAULT_LEDGER_PATH = "reports_output/ledger.jsonl"


def _print_verdict(result) -> None:
    border = "=" * 78
    print(border)
    print(f"  VERITASTRIA v3.6 — DUAL-BRAIN VERIFICATION (task {result.task_id})")
    print(border)
    print(f"  Status          : [{result.status}] (Healed: {result.raw_verdict.healed})")
    print(f"  Consensus Score : {result.consensus_score:.2%}")
    print(f"  Confiança Unus  : {result.confidence:.2f}")
    print(f"  Risk Score Duo  : {result.risk_score:.2f}")
    print(f"  Merkle Root     : {result.merkle_root}")
    print(f"  HMAC Signature  : {result.hmac_signature}")
    print("-" * 78)
    if result.findings:
        print("  [!] FINDINGS:")
        for f in result.findings:
            print(f"      * [{f['rule_id']}] ({f['severity']}): {f['description']}")
            print(f"        Remediation: {f['remediation']}")
        print("-" * 78)
    print(f"  FINAL OUTPUT:\n  {result.final_output}")
    print(border)


def cmd_verify_code(args) -> int:
    """SAST scan of a Python file: regex rules + AST deep inspector."""
    path = Path(args.file)
    if not path.is_file():
        print(f"Erro: arquivo não encontrado: {args.file}", file=sys.stderr)
        return 2
    try:
        code = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"Erro: não consegui ler {args.file}: {exc}", file=sys.stderr)
        return 2

    findings = SecurityShield.scan(code)
    ast_ok, ast_findings = SecurityShield.inspect_python_ast(code)
    seen = {f.rule_id for f in findings}
    for af in ast_findings:
        if af.rule_id not in seen:
            findings.append(af)
            seen.add(af.rule_id)

    risk = SecurityShield.calculate_risk_score(findings)
    critical_or_high = any(f.severity.value in ("CRITICAL", "HIGH") for f in findings)

    if args.json:
        print(json.dumps({
            "file": str(path),
            "ast_valid": ast_ok,
            "risk_score": risk,
            "findings": [f.to_dict() for f in findings],
        }, indent=2, ensure_ascii=False))
    else:
        print(f"VeritasTria v3.6 — SAST scan: {path}")
        print(f"AST válido: {ast_ok} | Risk score: {risk:.2f} | Achados: {len(findings)}")
        for f in findings:
            print(f"  * [{f.rule_id}] ({f.severity.value}): {f.description}")
            print(f"    Evidência: {f.evidence}")
            print(f"    Correção: {f.remediation}")
        if not findings:
            print("  Nenhuma anomalia detectada.")

    return 1 if critical_or_high else 0


def cmd_verify_claim(args) -> int:
    brain = VeritasDualBrain(auto_heal=args.heal)
    if args.record:
        brain.orchestrator.ledger_path = args.ledger
    result = brain.process(args.claim)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        _print_verdict(result)
        if args.record:
            print(f"[+] Veredicto registrado no ledger: {args.ledger}")
    return 0 if result.verified else 1


def cmd_osint(args) -> int:
    result = inspect_osint(args.indicator)
    if args.json:
        print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"VeritasTria v3.6 — OSINT offline (sem rede): {result.indicator}")
        print(f"Tipo: {result.kind} | Risco: {result.risk_score:.2f} | Veredicto: {result.verdict}")
        for flag in result.flags:
            print(f"  * {flag}")
        if not result.flags:
            print("  Nenhum sinal suspeito detectado (heurística local — investigue antes de confiar).")
    return 0 if result.verdict == "LOW" else 1


def cmd_ledger(args) -> int:
    if args.verify:
        ok, msg = verify_chain(args.path)
        print(f"[{'OK' if ok else 'FALHOU'}] {msg}")
        return 0 if ok else 1
    records = list_records(args.path)
    if not records:
        print(f"O ledger {args.path} ainda não possui registros. Use verify-claim --record para criar o primeiro.")
        return 0
    print(f"VeritasTria v3.6 — Ledger ({len(records)} registro(s), {args.path})")
    for r in records:
        print(
            f"  #{r.get('task_id', '?')[:14]} | {r.get('status', '?'):12s} | "
            f"consenso {r.get('consensus_score', 0):.2%} | risco {r.get('risk_score', 0):.2f} | "
            f"chain {str(r.get('chain_hash', ''))[:12]}…"
        )
    return 0


def cmd_chat(_args) -> int:
    brain = VeritasDualBrain()
    print("VeritasTria v3.6 — Console Dialético (digite 'sair' para encerrar)")
    while True:
        try:
            text = input("Veritas > ").strip()
        except (KeyboardInterrupt, EOFError):
            print()
            break
        if text.lower() in {"sair", "exit", "quit"}:
            break
        if not text:
            continue
        if text.startswith(("http://", "https://")):
            result = inspect_osint(text)
            detail = "; ".join(result.flags) if result.flags else "sem sinais suspeitos"
            print(f"[{result.verdict}] risco {result.risk_score:.2f} — {detail}")
        else:
            _print_verdict(brain.process(text))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veritas",
        description="VeritasTria v3.6 — Dual-Brain Verification, Self-Healing SAST & Cryptographic Audit (stdlib only)",
    )
    parser.add_argument("--version", action="version", version=f"VeritasTria {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_code = sub.add_parser("verify-code", help="Auditoria SAST de um arquivo Python (regras + inspetor AST)")
    p_code.add_argument("file", help="Caminho do arquivo .py para auditar")
    p_code.add_argument("--json", action="store_true", help="Saída em JSON")
    p_code.set_defaults(func=cmd_verify_code)

    p_claim = sub.add_parser("verify-claim", help="Verificação dialética DualBrain de um texto/afirmação")
    p_claim.add_argument("claim", help="Texto, notícia ou afirmação para verificar")
    p_claim.add_argument("--json", action="store_true", help="Saída em JSON")
    p_claim.add_argument("--heal", action="store_true", help="Ativar auto-cura (Self-Healing SAST)")
    p_claim.add_argument("--record", action="store_true", help="Registrar o veredicto no ledger")
    p_claim.add_argument("--ledger", default=DEFAULT_LEDGER_PATH, help="Caminho do ledger JSONL")
    p_claim.set_defaults(func=cmd_verify_claim)

    p_osint = sub.add_parser("osint", help="Inspeção heurística offline de URL, domínio ou IP (sem rede)")
    p_osint.add_argument("indicator", help="URL, domínio ou IP para inspecionar")
    p_osint.add_argument("--json", action="store_true", help="Saída em JSON")
    p_osint.set_defaults(func=cmd_osint)

    p_ledger = sub.add_parser("ledger", help="Listar o ledger hash-chain ou verificar sua integridade")
    p_ledger.add_argument("--verify", action="store_true", help="Verificar a integridade da cadeia SHA-256")
    p_ledger.add_argument("--path", default=DEFAULT_LEDGER_PATH, help="Caminho do ledger JSONL")
    p_ledger.set_defaults(func=cmd_ledger)

    p_chat = sub.add_parser("chat", help="Console interativo: Alpha e Beta debatem sua entrada")
    p_chat.set_defaults(func=cmd_chat)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
