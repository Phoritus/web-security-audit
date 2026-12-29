"""Command-line entry point."""

import ssl
from datetime import date, timedelta
from enum import StrEnum
from importlib.metadata import version
from pathlib import Path
from typing import Annotated, NoReturn

import typer
import yaml
from pydantic import ValidationError

from wsa.authorisation import Authorisation, NotAuthorised
from wsa.compare import compare as compare_results
from wsa.config import Config, ConfigError, load_yaml
from wsa.evaluate import Answers
from wsa.evaluate import evaluate as evaluate_result
from wsa.reporters.html import render_html
from wsa.reporters.text import comparison_as_text, evaluation_as_text
from wsa.scan import ScanResult
from wsa.scan import scan as run_scan
from wsa.scope import InvalidTarget, Target

app = typer.Typer(no_args_is_help=True, help="Audit your own website.")

OutputOption = Annotated[
    Path | None, typer.Option("--output", "-o", help="Write to this file instead of the screen.")
]


class ReportFormat(StrEnum):
    HTML = "html"
    JSON = "json"


class CompareFormat(StrEnum):
    TEXT = "text"
    JSON = "json"
    HTML = "html"


def _print_version(requested: bool) -> None:
    if requested:
        typer.echo(version("web-security-audit"))
        raise typer.Exit


@app.callback()
def main(
    _version: Annotated[
        bool,
        typer.Option(
            "--version", callback=_print_version, is_eager=True, help="Show the version and exit."
        ),
    ] = False,
) -> None:
    pass


@app.command()
def scan(
    url: Annotated[str, typer.Argument(help="The site to audit, such as http://localhost:3000.")],
    auth: Annotated[
        Path | None,
        typer.Option(help="The authorisation file. Every site except localhost needs one."),
    ] = None,
    output: OutputOption = None,
    html: Annotated[
        Path | None, typer.Option(help="Also write a report for people to this HTML file.")
    ] = None,
    config_file: Annotated[
        Path | None, typer.Option("--config", help="Read settings from this YAML file.")
    ] = None,
    ca_file: Annotated[
        Path | None,
        typer.Option(
            exists=True,
            dir_okay=False,
            help="Also trust this certificate authority, for a local HTTPS site.",
        ),
    ] = None,
) -> None:
    """Run a passive audit of a site you own or have permission to test."""
    try:
        target = Target.parse(url)
        config = load_yaml(config_file, Config) if config_file else Config()
        if config.target is not None and Target.parse(config.target) != target:
            _refuse(f"The settings file is for another site: {config.target}")
    except (InvalidTarget, ConfigError) as error:
        _refuse(str(error))
    if not target.is_local and auth is None:
        _refuse(
            "Every site except localhost needs an authorisation file. "
            "If you own this site, create one with 'wsa init' and add --auth authorisation.yaml."
        )

    try:
        authorisation = load_yaml(auth, Authorisation) if auth else None
        result = run_scan(target, config, authorisation=authorisation, ca_file=ca_file)
    except ConfigError as error:
        _refuse(str(error))
    except NotAuthorised as error:
        _refuse(f"No request was sent. {error}")
    except ssl.SSLError:
        _refuse("The --ca-file is not a valid PEM certificate.")
    if html is not None:
        _write(render_html(result), html)
    if output is not None or html is None:
        _write(result.model_dump_json(indent=2), output)
    if not result.reached:
        typer.echo("The site could not be reached, so nothing was tested.", err=True)
        raise typer.Exit(1)


@app.command()
def init(
    output: Annotated[
        Path, typer.Option("--output", "-o", help="Where to save the authorisation file.")
    ] = Path("authorisation.yaml"),
) -> None:
    """Create an authorisation file for a site that you own."""
    try:
        target = Target.parse(typer.prompt("Address of your site, such as https://example.com"))
    except InvalidTarget as error:
        _refuse(str(error))
    if target.is_local:
        typer.echo("A site on this computer needs no authorisation file.")
        return
    if not typer.confirm(f"Do you own {target.host}, and may you test it?"):
        _refuse("Get written permission from the owner first. No file was created.")
    days = typer.prompt("For how many days is this valid?", default=90, type=int)

    today = date.today()
    fields = {
        "type": "own_site",
        "policy_read_on": today,
        "expires_on": today + timedelta(days=max(days, 0)),
        "in_scope": [target.host],
        "out_of_scope": [],
        "automated_tools_allowed": True,
        "requests_per_second": 1,
        "publication": "ask_first",
    }
    try:
        with output.open("x", encoding="utf-8") as file:
            file.write(yaml.safe_dump(fields, sort_keys=False))
    except FileExistsError:
        _refuse(f"{output} exists already. Choose another name with --output.")
    typer.echo(f"Created {output}. This records your statement. It does not prove ownership.")
    typer.echo(f"Next: wsa scan {target.url} --auth {output} --html report.html")


@app.command()
def report(
    results: Annotated[Path, typer.Argument(help="A JSON result from 'wsa scan'.")],
    format: Annotated[ReportFormat, typer.Option(help="The kind of report.")] = ReportFormat.HTML,
    output: OutputOption = None,
) -> None:
    """Turn a scan result into a report for people."""
    scan_result = _load_result(results)
    if format is ReportFormat.HTML:
        _write(render_html(scan_result), output)
    else:
        _write(scan_result.model_dump_json(indent=2), output)


@app.command()
def compare(
    before: Annotated[Path, typer.Argument(help="The JSON result from before the fix.")],
    after: Annotated[Path, typer.Argument(help="The JSON result from after the fix.")],
    format: Annotated[CompareFormat, typer.Option(help="How to show it.")] = CompareFormat.TEXT,
    output: OutputOption = None,
) -> None:
    """Show what was fixed, what is new and what is still open."""
    after_result = _load_result(after)
    changes = compare_results(_load_result(before), after_result)
    match format:
        case CompareFormat.TEXT:
            _write(comparison_as_text(changes), output)
        case CompareFormat.JSON:
            _write(changes.model_dump_json(indent=2), output)
        case CompareFormat.HTML:
            _write(render_html(after_result, changes), output)


@app.command()
def evaluate(
    results: Annotated[Path, typer.Argument(help="A JSON result from 'wsa scan'.")],
    expected: Annotated[
        Path, typer.Option(help="A YAML list of known problems, written before the scan.")
    ],
) -> None:
    """Measure a scan against a list of known problems."""
    try:
        answers = load_yaml(expected, Answers)
    except ConfigError as error:
        _refuse(str(error))
    typer.echo(evaluation_as_text(evaluate_result(_load_result(results), answers)))


def _load_result(path: Path) -> ScanResult:
    try:
        return ScanResult.model_validate_json(path.read_bytes())
    except (OSError, ValidationError):
        _refuse(f"{path} is not a result from 'wsa scan'.")


def _write(text: str, output: Path | None) -> None:
    if output is None:
        typer.echo(text)
        return
    try:
        output.write_text(text + "\n", encoding="utf-8")
    except OSError as error:
        _refuse(f"Cannot write {output}: {error.strerror}")
    typer.echo(f"Written to {output}", err=True)


def _refuse(message: str) -> NoReturn:
    typer.echo(message, err=True)
    raise typer.Exit(2)
