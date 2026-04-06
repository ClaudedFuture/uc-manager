"""
display.py — Rich terminal output helpers and interactive approval gates.

All user-facing rendering goes through this module so the rest of the code
stays free of Rich imports and formatting concerns.
"""

from __future__ import annotations

import difflib
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich import box
from rich.text import Text

console = Console()

# Colour palette
_COLOUR_STEP    = "bold cyan"
_COLOUR_OK      = "bold green"
_COLOUR_WARN    = "bold yellow"
_COLOUR_ERROR   = "bold red"
_COLOUR_INFO    = "dim white"
_COLOUR_HEADING = "bold white"


# ---------------------------------------------------------------------------
# General output helpers
# ---------------------------------------------------------------------------

def print_header(title: str) -> None:
    console.print(Panel(f"[{_COLOUR_HEADING}]{title}[/]", expand=False))


def print_step_start(step_number: int, step_name: str) -> None:
    console.rule(f"[{_COLOUR_STEP}] Step {step_number} — {step_name}")


def print_step_done(step_number: int, step_name: str) -> None:
    console.print(f"[{_COLOUR_OK}]✔[/] Step {step_number} ({step_name}) completed")


def print_step_skipped(step_number: int, step_name: str) -> None:
    console.print(
        f"[{_COLOUR_INFO}]– Step {step_number} ({step_name}) skipped (already completed)[/]"
    )


def print_step_error(step_number: int, step_name: str, error: str) -> None:
    console.print(f"[{_COLOUR_ERROR}]✖ Step {step_number} ({step_name}) failed:[/] {error}")


def print_warning(message: str) -> None:
    console.print(f"[{_COLOUR_WARN}]⚠  {message}[/]")


def print_info(message: str) -> None:
    console.print(f"[{_COLOUR_INFO}]{message}[/]")


def print_success(message: str) -> None:
    console.print(f"[{_COLOUR_OK}]{message}[/]")


# ---------------------------------------------------------------------------
# Structured output tables
# ---------------------------------------------------------------------------

def print_score_table(dimensions: dict[str, float], overall_score: float, grade: str) -> None:
    table = Table(title="UC Score", box=box.ROUNDED)
    table.add_column("Dimension", style="cyan")
    table.add_column("Score", justify="right")

    for dim, score in dimensions.items():
        colour = _score_colour(score, 10)
        table.add_row(dim.replace("_", " ").title(), f"[{colour}]{score:.1f}/10[/]")

    table.add_section()
    overall_colour = _score_colour(overall_score, 10)
    table.add_row(
        "[bold]Overall[/bold]",
        f"[{overall_colour}][bold]{overall_score:.1f}/10  (Grade: {grade})[/bold][/]",
    )
    console.print(table)


def print_suggestions_table(suggestions: list[dict[str, Any]]) -> None:
    table = Table(title="Improvement Suggestions", box=box.SIMPLE_HEAD)
    table.add_column("#", width=3)
    table.add_column("Priority", width=8)
    table.add_column("Category", width=14)
    table.add_column("Title")
    table.add_column("Risk", width=8)

    for i, sug in enumerate(suggestions, 1):
        priority = sug.get("priority", "medium")
        risk = sug.get("risk", "low")
        table.add_row(
            str(i),
            f"[{_priority_colour(priority)}]{priority}[/]",
            sug.get("category", ""),
            sug.get("title", ""),
            f"[{_risk_colour(risk)}]{risk}[/]",
        )
    console.print(table)


def print_test_results_table(test_results: list[dict[str, Any]]) -> None:
    table = Table(title="Live Test Results", box=box.SIMPLE_HEAD)
    table.add_column("Suggestion", style="cyan")
    table.add_column("Status", width=8)
    table.add_column("Rows", justify="right", width=8)
    table.add_column("Duration", width=10)
    table.add_column("Error / Notes")

    for tr in test_results:
        status = tr.get("status", "error")
        status_colour = {"pass": "green", "fail": "yellow", "error": "red"}.get(status, "white")
        duration = tr.get("run_duration_seconds")
        dur_str = f"{float(duration):.1f}s" if duration else "—"
        error = tr.get("error") or ""
        table.add_row(
            tr.get("suggestion_title", tr.get("suggestion_id", "")),
            f"[{status_colour}]{status}[/]",
            str(tr.get("result_count", 0)),
            dur_str,
            error[:80],
        )
    console.print(table)


def print_field_warnings(warnings: list[str]) -> None:
    if not warnings:
        return
    table = Table(title="Field Analysis Warnings", box=box.MINIMAL)
    table.add_column("Warning", style="yellow")
    for w in warnings:
        table.add_row(w)
    console.print(table)


# ---------------------------------------------------------------------------
# Diff display
# ---------------------------------------------------------------------------

def print_unified_diff(old_text: str, new_text: str, old_label: str = "old", new_label: str = "new") -> None:
    diff_lines = list(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=old_label,
            tofile=new_label,
        )
    )
    if not diff_lines:
        console.print("[dim]No changes.[/dim]")
        return

    diff_text = "".join(diff_lines)
    console.print(Syntax(diff_text, "diff", theme="monokai", line_numbers=False))


# ---------------------------------------------------------------------------
# Approval gates
# ---------------------------------------------------------------------------

def approval_gate_readme(
    old_readme: str,
    proposed_readme: str,
    changes_summary: list[str],
) -> str:
    """
    Display a unified diff of the proposed README rewrite and ask for approval.

    Returns
    -------
    str
        One of: "approved" | "edited" | "skipped"
    """
    console.print()
    console.rule("[bold yellow] README Rewrite — Approval Required")
    console.print()

    if changes_summary:
        console.print("[bold]Changes:[/bold]")
        for item in changes_summary:
            console.print(f"  • {item}")
        console.print()

    print_unified_diff(old_readme, proposed_readme, old_label="README.md (current)", new_label="README.md (proposed)")
    console.print()

    return _prompt_choice(
        "Apply README changes?",
        choices={"a": ("approve", "Approve"), "e": ("edit", "Open in $EDITOR"), "s": ("skipped", "Skip")},
        default="s",
    )


def approval_gate_spl(
    old_spl: str,
    new_spl: str,
    change_manifest: list[dict[str, Any]],
) -> str:
    """
    Display a unified diff of the proposed SPL changes and ask for approval.

    Returns
    -------
    str
        One of: "approved" | "skipped"
    """
    console.print()
    console.rule("[bold yellow] SPL Implementation — Approval Required")
    console.print()

    if change_manifest:
        console.print("[bold]Patches to apply:[/bold]")
        for item in change_manifest:
            console.print(f"  • [{item.get('priority', '')}] {item.get('title', '')} (segment {item.get('segment_index', '?')})")
        console.print()

    print_unified_diff(old_spl, new_spl, old_label="search.spl (current)", new_label="search.spl (proposed)")
    console.print()

    return _prompt_choice(
        "Apply SPL changes?",
        choices={"a": ("approved", "Approve"), "s": ("skipped", "Skip")},
        default="s",
    )


def open_in_editor(text: str, suffix: str = ".md") -> str:
    """Open *text* in $EDITOR and return the saved content."""
    editor = os.environ.get("EDITOR", "notepad" if os.name == "nt" else "vi")
    with tempfile.NamedTemporaryFile(mode="w", suffix=suffix, delete=False, encoding="utf-8") as f:
        f.write(text)
        tmp_path = f.name
    try:
        subprocess.run([editor, tmp_path], check=True)
        return Path(tmp_path).read_text(encoding="utf-8")
    finally:
        Path(tmp_path).unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _prompt_choice(
    question: str,
    choices: dict[str, tuple[str, str]],
    default: str,
) -> str:
    """
    Display *question* with labelled choices and read a single-key response.

    *choices* maps keystroke → (return_value, label).
    """
    choice_labels = "/".join(
        f"[bold]{k}[/bold]={label}" for k, (_, label) in choices.items()
    )
    console.print(f"{question} ({choice_labels}): ", end="")

    while True:
        try:
            key = console.input("").strip().lower()
        except (EOFError, KeyboardInterrupt):
            key = default

        if not key:
            key = default

        if key in choices:
            value, label = choices[key]
            console.print(f"  → {label}")
            return value

        console.print(f"  Invalid choice. Enter one of: {list(choices.keys())}")


def _score_colour(score: float, maximum: float) -> str:
    ratio = score / maximum if maximum else 0
    if ratio >= 0.8:
        return "green"
    if ratio >= 0.6:
        return "yellow"
    return "red"


def _priority_colour(priority: str) -> str:
    return {"critical": "red", "high": "red", "medium": "yellow", "low": "green"}.get(
        priority.lower(), "white"
    )


def _risk_colour(risk: str) -> str:
    return {"high": "red", "medium": "yellow", "low": "green"}.get(risk.lower(), "white")
