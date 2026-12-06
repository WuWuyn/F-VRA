import json
from pathlib import Path
from typing import Optional

import typer
import yaml

from pyshare.cli.output.display import print_scan_result
from pyshare.core.models import OutputFormat, ScanResult, Verdict
from pyshare.reachability.service import (
    load_package_report_summaries,
    load_package_source_summaries,
    query,
    read_vulnerable_targets,
)

app = typer.Typer(help="Check whether a project can reach supplied vulnerable functions.")


@app.callback(invoke_without_command=True)
def scan(
    cve: str = typer.Option(..., "--cve", help="CVE ID to include in the report"),
    project: Path = typer.Option(Path("."), "--project", help="Project root (default: current dir)"),
    portfolio: Optional[Path] = typer.Option(
        None, "--portfolio", exists=True, dir_okay=False, help="YAML file with multiple project paths",
    ),
    vf: Optional[list[str]] = typer.Option(None, "--vf", help="Qualified vulnerable function (repeatable)"),
    vf_file: Optional[Path] = typer.Option(
        None, "--vf-file", exists=True, dir_okay=False, help="JSON or JSONL file with vulnerable function names",
    ),
    package_source: Optional[list[str]] = typer.Option(
        None, "--package-source", metavar="ROOT=PATH",
        help="Local package source directory or Python file (repeatable)",
    ),
    package_report: Optional[list[str]] = typer.Option(
        None, "--package-report", metavar="ROOT=PATH", help="Package call graph JSON report (repeatable)",
    ),
    explain: bool = typer.Option(False, "--explain", help="Include a call chain when found"),
    fmt: OutputFormat = typer.Option(OutputFormat.table, "--format"),
    output: Optional[Path] = typer.Option(None, "--output", help="Write JSON results to a file"),
    fail_on: bool = typer.Option(False, "--fail-on-affected", help="Exit with code 1 if any project is reachable"),
):
    if fmt == OutputFormat.sarif:
        raise typer.BadParameter("choose table or json", param_hint="--format")
    if output is not None and fmt != OutputFormat.json:
        raise typer.BadParameter("requires --format json", param_hint="--output")

    projects = _resolve_projects(project, portfolio)
    targets = {target.strip() for target in vf or [] if target.strip()}
    if vf_file is not None:
        try:
            file_targets = read_vulnerable_targets(vf_file)
        except (OSError, ValueError) as exc:
            raise typer.BadParameter(str(exc), param_hint="--vf-file") from exc
        if not file_targets:
            raise typer.BadParameter("file contains no vulnerable function names", param_hint="--vf-file")
        targets.update(file_targets)
    if not targets:
        typer.echo("Supply vulnerable function names with --vf or --vf-file to run reachability.", err=True)

    try:
        summaries = load_package_report_summaries(package_report or [])
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc), param_hint="--package-report") from exc
    try:
        source_summaries = load_package_source_summaries(package_source or [])
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc), param_hint="--package-source") from exc
    if summaries.keys() & source_summaries.keys():
        raise typer.BadParameter("supply a source or a report for each package root")
    summaries.update(source_summaries)

    results: list[ScanResult] = []
    for proj in projects:
        try:
            result = query(
                cve_id=cve, project=proj, vf="", explain=explain, summaries=summaries, vulnerabilities=targets,
            )
        except OSError as exc:
            raise typer.BadParameter(str(exc), param_hint="--portfolio" if portfolio else "--project") from exc
        results.append(result)

    if fmt == OutputFormat.table:
        for result in results:
            print_scan_result(result, explain=explain)
    elif fmt == OutputFormat.json:
        rows = [_to_dict(result, explain=explain) for result in results]
        payload = json.dumps(rows[0] if len(rows) == 1 else rows, indent=2)
        if output is None:
            typer.echo(payload)
        else:
            try:
                output.write_text(payload + "\n", encoding="utf-8")
            except OSError as exc:
                raise typer.BadParameter(str(exc), param_hint="--output") from exc

    if fail_on and any(result.verdict == Verdict.REACHABLE for result in results):
        raise typer.Exit(1)


def _resolve_projects(project: Path, portfolio: Optional[Path]) -> list[Path]:
    if portfolio is None:
        return [project]
    try:
        data = yaml.safe_load(portfolio.read_text(encoding="utf-8-sig"))
        projects = [Path(row["path"]) for row in data["projects"]]
    except (OSError, yaml.YAMLError, KeyError, TypeError) as exc:
        raise typer.BadParameter(
            "expected YAML with a projects list containing path fields", param_hint="--portfolio",
        ) from exc
    if not projects:
        raise typer.BadParameter("portfolio contains no projects", param_hint="--portfolio")
    return projects


def _to_dict(result: ScanResult, *, explain: bool) -> dict:
    data = {
        "cve_id":        result.cve_id,
        "project":       str(result.project),
        "verdict":       result.verdict.value,
        "vf":            result.vf,
        "entry_points":  result.entry_points,
        "hit_set":       result.hit_set,
        "query_time_ms": result.query_time_ms,
        "llm_invoked":   result.llm_invoked,
    }
    if explain:
        data["call_chain"] = result.call_chain
    return data
