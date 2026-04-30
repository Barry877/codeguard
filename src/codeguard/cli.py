"""CLI entry point for CodeGuard."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import click
from dotenv import load_dotenv
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from .orchestrator import Orchestrator
from .reporter import ReportGenerator, SEVERITY_ICONS
from .token_tracker import new_session

console = Console()


@click.group()
@click.version_option(version="1.0.0", prog_name="codeguard")
def main():
    """CodeGuard - Multi-Agent AI Code Security & Quality Guardian.

    Uses three specialized AI agents (Security, Quality, Performance)
    with cross-validation to audit your codebase.
    """


@main.command()
@click.argument("repo", type=click.Path(exists=True))
@click.option(
    "-o", "--output", default="./codeguard-report",
    help="Output path prefix for report files.",
)
@click.option(
    "-f", "--format", "formats", multiple=True,
    type=click.Choice(["html", "markdown", "sarif", "all"]),
    default=["all"],
    help="Report output formats.",
)
@click.option("--env-file", type=click.Path(exists=True), help="Path to .env file.")
def scan(repo: str, output: str, formats: tuple[str], env_file: str | None):
    """Scan a repository with multi-agent AI analysis."""
    if env_file:
        load_dotenv(env_file)
    else:
        load_dotenv()

    repo_path = Path(repo).resolve()

    console.print(
        Panel.fit(
            f"[bold cyan]CodeGuard v1.0.0[/bold cyan]\n"
            f"Repository: {repo_path}\n"
            f"Agents: Security, Quality, Performance",
            title="Multi-Agent Code Audit",
        )
    )

    new_session(str(repo_path))

    with console.status("[bold green]Scanning repository...[/bold green]"):
        orch = Orchestrator(str(repo_path))

    console.print("[bold]Phase 1/3:[/bold] Running multi-agent parallel analysis...")
    report = orch.run()

    # Terminal summary
    meta = report["meta"]
    summary = report["summary"]

    console.print(f"\n[bold green]Scan complete.[/bold green]")
    console.print(f"Files: {meta['files_scanned']} | Lines: {meta['lines_scanned']:,} | Languages: {', '.join(meta['languages'])}")

    table = Table(title="Findings by Severity")
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = summary["by_severity"].get(sev, 0)
        table.add_row(f"{SEVERITY_ICONS.get(sev, '')} {sev}", str(count))
    table.add_row("[bold]Total[/bold]", f"[bold]{meta['total_findings']}[/bold]")
    console.print(table)

    # Top risky files
    if summary["risk_heatmap"]:
        risk_table = Table(title="Top Risk Files")
        risk_table.add_column("File")
        risk_table.add_column("Issues")
        risk_table.add_column("Avg Risk")
        for item in summary["risk_heatmap"][:10]:
            risk_table.add_row(
                item["file"],
                str(item["finding_count"]),
                f"{item['avg_risk_score']:.0f}/100",
            )
        console.print(risk_table)

    # Generate reports
    if "all" in formats:
        formats = ("html", "markdown", "sarif")

    gen = ReportGenerator(report)
    for fmt in formats:
        path = f"{output}.{fmt}"
        getattr(gen, f"to_{fmt}")(path)
        console.print(f"[green]✓[/green] Report saved: {path}")

    # Token summary
    from .token_tracker import get_session
    console.print(f"\n[dim]{get_session().summary()}[/dim]")


@main.command()
def demo():
    """Run CodeGuard on bundled demo code."""
    demo_path = Path(__file__).parent.parent.parent / "demo"
    if not demo_path.exists():
        console.print("[red]Demo directory not found.[/red]")
        sys.exit(1)
    # Invoke scan on demo directory
    ctx = click.get_current_context()
    ctx.invoke(
        scan,
        repo=str(demo_path),
        output="./codeguard-demo-report",
        formats=["all"],
        env_file=None,
    )


if __name__ == "__main__":
    main()
