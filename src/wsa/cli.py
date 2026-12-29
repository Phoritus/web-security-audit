"""Command-line entry point."""

import ssl
from importlib.metadata import version
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from wsa.config import Config, ConfigError, load_yaml
from wsa.scan import scan as run_scan
from wsa.scope import InvalidTarget, Target

app = typer.Typer(no_args_is_help=True, help="Audit your own website.")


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
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the JSON result to this file.")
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
    if not target.is_local:
        _refuse(
            "Every site except localhost needs an authorisation file. "
            "This version cannot read one yet, so no request was sent."
        )

    try:
        result = run_scan(target, config, ca_file=ca_file)
    except ssl.SSLError:
        _refuse("The --ca-file is not a valid PEM certificate.")
    report = result.model_dump_json(indent=2)
    if output is None:
        typer.echo(report)
    else:
        output.write_text(report + "\n", encoding="utf-8")
        typer.echo(f"Result written to {output}")
    if not result.reached:
        typer.echo("The site could not be reached, so nothing was tested.", err=True)
        raise typer.Exit(1)


def _refuse(message: str) -> NoReturn:
    typer.echo(message, err=True)
    raise typer.Exit(2)
