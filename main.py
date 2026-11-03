import typer
import uvicorn
from typing import Optional
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.columns import Columns

from veritasduo.config import settings
from veritasduo.core.dual_brain import VeritasDualBrain
from veritasduo.core.plugin_loader import discover_plugins
from veritasduo.exporters.report_builder import export_report

app = typer.Typer(
    help="⚖️ VERITASDUO v2.0 — Dual-Core Autonomous Verification, OSINT & Code Security Engine"
)
console = Console()


def _render_dual_report(report, export_fmt: Optional[str] = None) -> None:
    status_color = (
        "green"
        if report.final_trust_score >= 80
        else ("yellow" if report.final_trust_score >= 50 else "red")
    )

    console.print(
        Panel(
            f"[bold cyan]⚖️ VERITASDUO v2.0 — CONSENSO DUAL-CORE ({report.audit_id})[/bold cyan]\n"
            f"[bold]Tipo:[/bold] {report.audit_type} | [bold]Alvo:[/bold] {report.target}\n"
            f"[bold]Trust Score Final:[/bold] [{status_color}]{report.final_trust_score}/100 ({report.verdict_status})[/{status_color}] "
            f"| [bold]Divergência Alpha/Beta:[/bold] {report.divergence_delta} pts\n"
            f"[dim]Assinatura SHA-256: {report.sha256_signature}[/dim]",
            border_style="cyan",
        )
    )

    alpha_panel = Panel(
        f"[bold blue]🔵 {report.alpha_inquisitor.agent_name}[/bold blue]\n"
        f"[italic]{report.alpha_inquisitor.role}[/italic]\n"
        f"[bold]Score Alpha:[/bold] {report.alpha_inquisitor.score}/100\n\n"
        + (
            "\n".join(
                f"• [{e.severity}] {e.description} ({e.location or 'Geral'})"
                for e in report.alpha_inquisitor.evidences
            )
            or "✨ Nenhuma anomalia estrutural detectada."
        ),
        border_style="blue",
    )

    beta_panel = Panel(
        f"[bold red]🔴 {report.beta_advocatus.agent_name}[/bold red]\n"
        f"[italic]{report.beta_advocatus.role}[/italic]\n"
        f"[bold]Score Beta:[/bold] {report.beta_advocatus.score}/100\n\n"
        + (
            "\n".join(
                f"• [{e.severity}] {e.description} ({e.location or 'Geral'})"
                for e in report.beta_advocatus.evidences
            )
            or "🛡️ Nenhuma ameaça adversarial detectada."
        ),
        border_style="red",
    )

    console.print(Columns([alpha_panel, beta_panel], equal=True, expand=True))

    if export_fmt:
        saved_path = export_report(report, fmt=export_fmt)
        console.print(f"\n[bold green]💾 Relatório exportado com sucesso em:[/bold green] [underline]{saved_path}[/underline]")


@app.command("verify-code")
def verify_code(
    file_path: str = typer.Argument(..., help="Caminho do arquivo de código para auditoria Dual-Core"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="Exportar laudo (html, md, json)"),
):
    """Executa auditoria Dual-Core (AST + Red Team Security) em um arquivo de código."""
    brain = VeritasDualBrain()
    try:
        report = brain.audit_code_file(file_path)
    except FileNotFoundError as exc:
        console.print(f"[bold red]Erro:[/bold red] {exc}")
        raise typer.Exit(code=1)
    _render_dual_report(report, export_fmt=export)


@app.command("verify-claim")
def verify_claim(
    claim: str = typer.Argument(..., help="Texto, notícia ou afirmação para Fact-Checking dialético"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="Exportar laudo (html, md, json)"),
):
    """Analisa uma afirmação confrontando o núcleo Inquisitor (Evidências) e Advocatus (Ceticismo/Viés)."""
    brain = VeritasDualBrain()
    report = brain.verify_claim(claim)
    _render_dual_report(report, export_fmt=export)


@app.command("osint")
def osint_scan(
    indicator: str = typer.Argument(..., help="URL, domínio ou IP para inspeção forense OSINT"),
    export: Optional[str] = typer.Option(None, "--export", "-e", help="Exportar laudo (html, md, json)"),
):
    """Inspeciona indicadores OSINT (URLs, IPs, domínios) em busca de phishing e IoCs."""
    brain = VeritasDualBrain()
    report = brain.inspect_osint(indicator)
    _render_dual_report(report, export_fmt=export)


@app.command("ledger")
def show_ledger(
    verify: bool = typer.Option(False, "--verify", "-v", help="Verifica a integridade criptográfica SHA-256 de todos os blocos"),
):
    """Exibe o Ledger Imutável (SQLite Hash-Chain) e valida se houve adulteração."""
    brain = VeritasDualBrain()
    records = brain.ledger.list_records()
    if not records:
        console.print("[yellow]O Ledger do VeritasDuo ainda não possui blocos registrados.[/yellow]")
        return

    table = Table(title="⛓️ VeritasDuo Cryptographic Ledger (Hash-Chained Audit Log)")
    table.add_column("ID", justify="right")
    table.add_column("Audit ID", style="cyan")
    table.add_column("Tipo")
    table.add_column("Alvo")
    table.add_column("Alpha / Beta / Final", justify="center")
    table.add_column("Status")
    table.add_column("Chain Hash (Prefixo)", style="dim")

    for r in records:
        table.add_row(
            str(r["id"]),
            r["audit_id"],
            r["audit_type"],
            r["target"][:32],
            f"{r['alpha_score']} / {r['beta_score']} / [bold]{r['final_score']}[/bold]",
            r["verdict_status"],
            r["chain_hash"][:16] + "...",
        )
    console.print(table)

    if verify:
        ok, msg = brain.ledger.verify_chain_integrity()
        color = "green" if ok else "red"
        console.print(Panel(f"[bold {color}]{msg}[/bold {color}]", title="Verificação Anti-Tamper SHA-256"))


@app.command("plugins")
def list_plugins():
    """Lista os plugins modulares carregados pelo VeritasDuo."""
    found = discover_plugins()
    for p in found:
        console.print(f"🔌 [bold cyan]{p['name']}[/bold cyan] v{p['version']} — {p['description']} (por {p['author']})")


@app.command("serve")
def serve_api(
    host: str = typer.Option(settings.api_host, help="Host da API"),
    port: int = typer.Option(settings.api_port, help="Porta da API"),
):
    """Inicia o servidor REST API do VeritasDuo (FastAPI + Uvicorn)."""
    console.print(f"[bold green]🚀 Iniciando VeritasDuo REST API em http://{host}:{port}/docs[/bold green]")
    uvicorn.run("veritasduo.api.server:api_app", host=host, port=port, reload=False)


@app.command("chat")
def interactive_debate():
    """Abre o console interativo onde Alpha e Beta debatem qualquer entrada sua em tempo real."""
    brain = VeritasDualBrain()
    console.print(
        Panel(
            "[bold cyan]⚖️ Console Dialético VERITASDUO[/bold cyan]\n"
            "Envie uma afirmação, URL ou dúvida técnica. Os núcleos [bold blue]Alpha[/bold blue] e [bold red]Beta[/bold red] irão debater.\n"
            "Digite [bold]'sair'[/bold] para encerrar.",
            border_style="cyan",
        )
    )
    while True:
        try:
            text = console.input("[bold cyan]VeritasDuo > [/bold cyan]").strip()
            if text.lower() in {"sair", "exit", "quit"}:
                break
            if not text:
                continue
            if text.startswith("http://") or text.startswith("https://"):
                rep = brain.inspect_osint(text)
            else:
                rep = brain.verify_claim(text)
            _render_dual_report(rep)
        except (KeyboardInterrupt, EOFError):
            break


if __name__ == "__main__":
    app()
