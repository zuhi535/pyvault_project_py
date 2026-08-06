from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Optional

import typer
from rich import print
from rich.table import Table

from .scanner import scan

app = typer.Typer(add_completion=False)


def _run_scan(
    path: Path,
    out_json: Optional[Path],
    out_csv: Optional[Path],
    severity: str,
    no_gitignore: bool,
    entropy_threshold: float,
) -> None:
    findings = scan(path, use_gitignore=not no_gitignore, severity_min=severity, entropy_threshold=entropy_threshold)

    table = Table(title="Secrets Scanner — találatok")
    table.add_column("Severity", style="bold")
    table.add_column("Kind", no_wrap=True)
    table.add_column("File", overflow="fold")
    table.add_column("Line", justify="right", no_wrap=True)
    table.add_column("Preview", overflow="fold")
    table.add_column("FP", style="dim", no_wrap=True)

    for f in findings:
        table.add_row(f.severity, f.kind, f.path, str(f.line), f.preview, f.fingerprint)

    print(table)
    print(f"[dim]Összes találat: {len(findings)}[/dim]")

    if out_json:
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(
            json.dumps([f.to_dict() for f in findings], ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        print(f"[green]JSON mentve:[/green] {out_json}")

    if out_csv:
        out_csv.parent.mkdir(parents=True, exist_ok=True)
        with out_csv.open("w", newline="", encoding="utf-8") as fp:
            w = csv.DictWriter(
                fp,
                fieldnames=["severity", "kind", "path", "line", "preview", "fingerprint", "confidence"],
            )
            w.writeheader()
            for f in findings:
                w.writerow(
                    {
                        "severity": f.severity,
                        "kind": f.kind,
                        "path": f.path,
                        "line": f.line,
                        "preview": f.preview,
                        "fingerprint": f.fingerprint,
                        "confidence": f.confidence,
                    }
                )
        print(f"[green]CSV mentve:[/green] {out_csv}")


@app.callback(invoke_without_command=True)
def main_callback(
    ctx: typer.Context,
    path: Optional[Path] = typer.Argument(
        None,
        help="Könyvtár (repo/mappa) gyökere. Használhatod így is: `secretscan .`",
    ),
    out_json: Optional[Path] = typer.Option(None, help="JSON riport kimenet"),
    out_csv: Optional[Path] = typer.Option(None, help="CSV riport kimenet"),
    severity: str = typer.Option("low", help="Minimum severity: low|medium|high"),
    no_gitignore: bool = typer.Option(False, help="Ne vedd figyelembe a .gitignore-t"),
    entropy_threshold: float = typer.Option(4.2, help="Entropy threshold a heuristikához (base64ish)"),
):
    '''
    Secrets scanner.

    Használat:
      - `secretscan .`  (egyszerű mód)
      - `secretscan scan .`  (explicit subcommand)
    '''
    if ctx.invoked_subcommand is None:
        if path is None:
            typer.echo(ctx.get_help())
            raise typer.Exit(code=0)
        _run_scan(path, out_json, out_csv, severity, no_gitignore, entropy_threshold)


@app.command("scan")
def scan_cmd(
    path: Path = typer.Argument(..., help="Könyvtár (repo/mappa) gyökere"),
    out_json: Optional[Path] = typer.Option(None, help="JSON riport kimenet"),
    out_csv: Optional[Path] = typer.Option(None, help="CSV riport kimenet"),
    severity: str = typer.Option("low", help="Minimum severity: low|medium|high"),
    no_gitignore: bool = typer.Option(False, help="Ne vedd figyelembe a .gitignore-t"),
    entropy_threshold: float = typer.Option(4.2, help="Entropy threshold a heuristikához (base64ish)"),
):
    _run_scan(path, out_json, out_csv, severity, no_gitignore, entropy_threshold)


def main() -> None:
    app(prog_name="secretscan")


if __name__ == "__main__":
    main()
