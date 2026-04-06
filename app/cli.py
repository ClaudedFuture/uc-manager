"""
cli.py — Typer-based command-line interface for the UC lifecycle manager.

Entry point: main.py calls app.cli.app()
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path
from typing import Optional

import typer
import yaml
from dotenv import load_dotenv
import os

from app import display

# Load .env before anything else so env vars are available
load_dotenv()

_app = typer.Typer(
    name="uc-manager",
    help="Splunk Use Case Lifecycle Manager — analyse, score, improve, and deploy Splunk UCs.",
    add_completion=False,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_config(config_path: Path) -> dict:
    if not config_path.exists():
        typer.echo(f"Config file not found: {config_path}", err=True)
        raise typer.Exit(1)
    with config_path.open() as f:
        return yaml.safe_load(f) or {}


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def _build_clients(cfg: dict) -> tuple:
    """Build (llm_client, splunk_client) from config and env vars."""
    from app.clients.llm_client import LLMClient

    prompts_dir = Path(cfg.get("prompts_dir", "app/prompts"))
    provider = cfg.get("llm", {}).get("provider", "groq")

    # Warn if the expected API key env var is missing
    _key_env_map = {
        "groq":      ["LLama-Free", "GROQ_API_KEY"],
        "anthropic": ["ANTHROPIC_API_KEY"],
        "openai":    ["OPENAI_API_KEY"],
    }
    required_vars = _key_env_map.get(provider, [])
    if required_vars and not any(os.environ.get(v) for v in required_vars):
        display.print_warning(
            f"No API key found for provider '{provider}'. "
            f"Set one of: {', '.join(required_vars)}"
        )

    llm = LLMClient.from_config(cfg, prompts_dir)

    splunk_cfg = cfg.get("splunk", {})
    splunk_url = splunk_cfg.get("base_url") or os.environ.get("SPLUNK_BASE_URL", "")
    splunk_token = os.environ.get("SPLUNK_TOKEN", "")
    splunk_user = os.environ.get("SPLUNK_USERNAME", "") or splunk_cfg.get("username", "")
    splunk_pass = os.environ.get("SPLUNK_PASSWORD", "")

    splunk = None
    if splunk_url and (splunk_token or (splunk_user and splunk_pass)):
        try:
            from app.clients.splunk_client import SplunkClient
            splunk = SplunkClient(
                base_url=splunk_url,
                username=splunk_user or None,
                password=splunk_pass or None,
                token=splunk_token or None,
                verify_ssl=splunk_cfg.get("verify_ssl", False),
            )
        except Exception as exc:
            display.print_warning(f"Could not initialise Splunk client: {exc}")
    else:
        if splunk_url:
            display.print_warning("Splunk URL configured but no credentials found — Splunk steps will be skipped.")

    return llm, splunk


def _load_schema(cfg: dict) -> dict:
    """Load and merge CIM schema files from the schema/ directory."""
    import json
    schema_dir = Path(cfg.get("schema_dir", "schema"))
    merged: dict = {}
    if schema_dir.exists():
        for json_file in sorted(schema_dir.glob("*.json")):
            try:
                data = json.loads(json_file.read_text(encoding="utf-8"))
                merged[json_file.stem] = data
            except Exception as exc:
                display.print_warning(f"Could not load schema {json_file.name}: {exc}")
    return merged


def _find_uc_folders(base_dir: Path) -> list[Path]:
    """Return all UC folders (those containing settings.json) under base_dir."""
    return sorted(
        f for f in base_dir.iterdir()
        if f.is_dir() and (f / "settings.json").exists()
    )


def _parse_steps(steps_str: str) -> list[int]:
    """Parse a comma-separated step list like '1,2,5' into [1, 2, 5]."""
    try:
        return [int(s.strip()) for s in steps_str.split(",") if s.strip()]
    except ValueError as exc:
        typer.echo(f"Invalid --steps value '{steps_str}': {exc}", err=True)
        raise typer.Exit(1)


def _run_for_uc(
    uc_folder: Path,
    steps: list[int] | None,
    cfg: dict,
    force: bool,
    dry_run: bool,
    llm,
    splunk,
    schema: dict,
    approval_mode: str,
) -> int:
    """Run the pipeline for a single UC. Returns exit code."""
    from app.models.uc_context import UCContext
    from app.runner import PipelineRunner

    try:
        ctx = UCContext.from_folder(
            uc_folder,
            schema=schema,
            llm=llm,
            splunk=splunk,
            dry_run=dry_run,
        )
    except (FileNotFoundError, ValueError) as exc:
        display.print_step_error(0, "load", str(exc))
        return 1

    runner = PipelineRunner(
        context=ctx,
        force=force,
        dry_run=dry_run,
        approval_mode=approval_mode,
        stop_on_error=cfg.get("stop_on_error", True),
    )
    summary = runner.run(steps)

    if summary.get("failed"):
        return 1
    if summary.get("aborted"):
        return 1
    return 0


# ---------------------------------------------------------------------------
# CLI commands
# ---------------------------------------------------------------------------

@_app.command(name="run")
def run_command(
    uc: Optional[str] = typer.Option(None, "--uc", help="UC folder name or ID, e.g. UC001"),
    all_ucs: bool = typer.Option(False, "--all-ucs", help="Run for every UC folder in the working directory"),
    steps: Optional[str] = typer.Option(None, "--steps", help="Comma-separated step numbers, e.g. 1,2,5"),
    from_step: Optional[int] = typer.Option(None, "--from-step", help="Start from this step number (inclusive)"),
    force: bool = typer.Option(False, "--force", help="Re-run steps even if already completed"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Plan only — no LLM calls, Splunk queries, or file writes"),
    config: Path = typer.Option(Path("config.yaml"), "--config", help="Path to config.yaml"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging"),
    approve_readme: bool = typer.Option(False, "--approve-readme", help="Apply a previously staged README change"),
    approve_implementation: bool = typer.Option(False, "--approve-implementation", help="Apply a previously staged SPL change"),
    schema_discover: bool = typer.Option(False, "--schema-discover", help="Pull field schemas from Splunk API"),
) -> None:
    """
    Run the UC lifecycle pipeline.

    Examples:

      python main.py --uc UC001                        Run all steps for UC001

      python main.py --uc UC001 --steps 1,2,5          Run specific steps

      python main.py --uc UC001 --from-step 5          Resume from step 5

      python main.py --uc UC001 --force                Re-run even if cached

      python main.py --all-ucs --steps 1,2,3           Batch across all UCs

      python main.py --uc UC001 --dry-run              Plan only

      python main.py --uc UC001 --approve-readme       Apply staged README

      python main.py --uc UC001 --approve-implementation  Apply staged SPL
    """
    _configure_logging(verbose)
    cfg = _load_config(config)
    llm, splunk = _build_clients(cfg)
    schema = _load_schema(cfg)
    approval_mode = cfg.get("approval_mode", "interactive")

    base_dir = Path(cfg.get("base_dir", "."))

    # ----------------------------------------------------------------
    # schema-discover mode
    # ----------------------------------------------------------------
    if schema_discover:
        if splunk is None:
            display.print_warning("Splunk client not configured. Cannot discover schema.")
            raise typer.Exit(1)
        _do_schema_discover(splunk, cfg)
        raise typer.Exit(0)

    # ----------------------------------------------------------------
    # Determine step list
    # ----------------------------------------------------------------
    step_list: list[int] | None = None
    if steps:
        step_list = _parse_steps(steps)
    elif from_step is not None:
        step_list = list(range(from_step, 14))

    # ----------------------------------------------------------------
    # Determine UC folder(s)
    # ----------------------------------------------------------------
    if all_ucs:
        uc_folders = _find_uc_folders(base_dir)
        if not uc_folders:
            display.print_warning("No UC folders found in the current directory.")
            raise typer.Exit(1)
    elif uc:
        candidate = base_dir / uc
        if not candidate.exists():
            # Try searching for a folder that starts with the given ID
            matches = [f for f in _find_uc_folders(base_dir) if f.name.startswith(uc)]
            if not matches:
                display.print_step_error(0, "load", f"UC folder not found: {uc}")
                raise typer.Exit(1)
            candidate = matches[0]
        uc_folders = [candidate]
    else:
        typer.echo("Specify --uc <ID> or --all-ucs.", err=True)
        raise typer.Exit(1)

    # ----------------------------------------------------------------
    # Staged approval helpers
    # ----------------------------------------------------------------
    if approve_readme or approve_implementation:
        for folder in uc_folders:
            from app.models.uc_context import UCContext
            from app.runner import PipelineRunner
            try:
                ctx = UCContext.from_folder(folder, schema=schema, llm=llm, splunk=splunk)
            except Exception as exc:
                display.print_step_error(0, "load", str(exc))
                continue
            runner = PipelineRunner(ctx, approval_mode="interactive")
            if approve_readme:
                runner.apply_staged_readme()
            if approve_implementation:
                runner.apply_staged_implementation()
        raise typer.Exit(0)

    # ----------------------------------------------------------------
    # Run pipeline
    # ----------------------------------------------------------------
    exit_code = 0
    for folder in uc_folders:
        code = _run_for_uc(
            uc_folder=folder,
            steps=step_list,
            cfg=cfg,
            force=force,
            dry_run=dry_run,
            llm=llm,
            splunk=splunk,
            schema=schema,
            approval_mode=approval_mode,
        )
        if code != 0:
            exit_code = code

    raise typer.Exit(exit_code)


# ---------------------------------------------------------------------------
# Schema discovery helper
# ---------------------------------------------------------------------------

def _do_schema_discover(splunk, cfg: dict) -> None:
    import json
    schema_dir = Path(cfg.get("schema_dir", "schema"))
    schema_dir.mkdir(exist_ok=True)
    datamodels = cfg.get("discover_datamodels", ["Authentication", "Network_Traffic", "Endpoint"])
    for dm in datamodels:
        display.print_info(f"Discovering schema for {dm}…")
        fields = splunk.get_datamodel_fields(dm)
        out_path = schema_dir / f"{dm}.json"
        out_path.write_text(json.dumps(fields, indent=2), encoding="utf-8")
        display.print_success(f"  → {len(fields)} fields written to {out_path}")


# ---------------------------------------------------------------------------
# Module-level app object (imported by main.py)
# ---------------------------------------------------------------------------

app = _app
