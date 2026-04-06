"""
runner.py — Pipeline orchestrator for the UC lifecycle manager.

Responsibilities
----------------
1. Load the step registry (step number → step class).
2. For each requested step (in order):
   a. Check the state file — skip if already completed and not --force.
   b. Instantiate the step with the context.
   c. Call step.run() (or step.run(ctx=context) for steps that require it).
   d. Persist the output to the state file and to context.step_outputs.
   e. Handle approval gates (Step 04, Step 09) by calling display helpers.
   f. On StepError, mark the step as failed and (optionally) continue.
3. Return a summary dict.
"""

from __future__ import annotations

import inspect
import logging
from pathlib import Path
from typing import Any

from app.models.uc_context import UCContext
from app.state import StateManager
from app import display

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Step registry
# ---------------------------------------------------------------------------

def _build_step_registry() -> dict[int, type]:
    """Import step classes lazily and return a {step_number: class} dict."""
    from app.steps.step01_field_analysis import Step01FieldAnalysis
    from app.steps.step02_technical_summary import Step02TechnicalSummary
    from app.steps.step03_consistency_check import Step03ConsistencyCheck
    from app.steps.step04_readme_rewrite import Step04ReadmeRewrite
    from app.steps.step05_logic_analysis import Step05LogicAnalysis
    from app.steps.step06_uc_scoring import Step06UCScoring
    from app.steps.step07_improvement_suggestions import Step07ImprovementSuggestions
    from app.steps.step08_live_testing import Step08LiveTesting
    from app.steps.step09_implementation import Step09Implementation
    from app.steps.step10_attack_simulation import Step10AttackSimulation
    from app.steps.step11_schedule_validation import Step11ScheduleValidation
    from app.steps.step12_threshold_baselining import Step12ThresholdBaselining
    from app.steps.step13_regression_report import Step13RegressionReport

    return {
        1: Step01FieldAnalysis,
        2: Step02TechnicalSummary,
        3: Step03ConsistencyCheck,
        4: Step04ReadmeRewrite,
        5: Step05LogicAnalysis,
        6: Step06UCScoring,
        7: Step07ImprovementSuggestions,
        8: Step08LiveTesting,
        9: Step09Implementation,
        10: Step10AttackSimulation,
        11: Step11ScheduleValidation,
        12: Step12ThresholdBaselining,
        13: Step13RegressionReport,
    }


_STEP_NAMES: dict[int, str] = {
    1: "Field Analysis",
    2: "Technical Summary",
    3: "Consistency Check",
    4: "README Rewrite",
    5: "Logic Analysis",
    6: "UC Scoring",
    7: "Improvement Suggestions",
    8: "Live Testing",
    9: "Implementation",
    10: "Attack Simulation Script",
    11: "Schedule Validation",
    12: "Threshold Baselining",
    13: "Regression Report",
}

# Steps that have approval gates
_APPROVAL_STEPS: set[int] = {4, 9}

# Steps that require a live Splunk connection
_SPLUNK_STEPS: set[int] = {8, 12, 13}


# ---------------------------------------------------------------------------
# Pipeline runner
# ---------------------------------------------------------------------------

class PipelineRunner:
    """
    Orchestrates the execution of pipeline steps for a single UCContext.

    Parameters
    ----------
    context:
        Fully initialised UCContext for the use case to process.
    force:
        If True, re-run steps even if they are already marked completed.
    dry_run:
        If True, skip all LLM calls, Splunk submissions, and file writes.
        Steps that require these operations are marked as skipped.
    approval_mode:
        "interactive" — prompt the user at approval gates.
        "staged"      — write pending files and exit with code 2.
    stop_on_error:
        If True (default), abort the pipeline on first step failure.
    """

    def __init__(
        self,
        context: UCContext,
        force: bool = False,
        dry_run: bool = False,
        approval_mode: str = "interactive",
        stop_on_error: bool = True,
    ) -> None:
        self.context = context
        self.force = force
        self.dry_run = dry_run
        self.approval_mode = approval_mode
        self.stop_on_error = stop_on_error

        self._state = StateManager(context.state_path, context.use_case_id)
        self._registry = _build_step_registry()

        # Pre-load cached step outputs so skipped steps are still available
        # to later steps via get_prior_output().
        self._state.load_all_outputs_into_context(context)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run(self, steps: list[int] | None = None) -> dict[str, Any]:
        """
        Execute the requested pipeline steps in order.

        Parameters
        ----------
        steps:
            Ordered list of step numbers to run.  If None, all 13 steps run.

        Returns
        -------
        dict with keys:
            completed   – list of step numbers that finished successfully
            skipped     – list of step numbers that were skipped
            failed      – list of step numbers that failed
            aborted     – bool, True if stop_on_error halted the pipeline
        """
        if steps is None:
            steps = sorted(self._registry.keys())

        completed: list[int] = []
        skipped: list[int] = []
        failed: list[int] = []
        aborted = False

        display.print_header(
            f"UC Lifecycle Pipeline — {self.context.use_case_id}  ({self.context.use_case_name})"
        )

        for step_num in steps:
            step_cls = self._registry.get(step_num)
            if step_cls is None:
                display.print_warning(f"Unknown step number {step_num} — skipping.")
                skipped.append(step_num)
                continue

            step_name = _STEP_NAMES.get(step_num, f"Step{step_num:02d}")

            # Skip if already done and not forcing a re-run
            if not self.force and self._state.is_completed(step_num):
                display.print_step_skipped(step_num, step_name)
                skipped.append(step_num)
                continue

            # Skip Splunk steps when no client is configured
            if step_num in _SPLUNK_STEPS and self.context.splunk is None:
                display.print_warning(
                    f"Step {step_num} ({step_name}) requires Splunk — skipping (no Splunk client)."
                )
                self._state.set_status(step_num, "skipped")
                skipped.append(step_num)
                continue

            if self.dry_run and step_num in _SPLUNK_STEPS | {4, 9}:
                display.print_info(f"[dry-run] Step {step_num} ({step_name}) would run here.")
                skipped.append(step_num)
                continue

            # ---- Execute ----
            display.print_step_start(step_num, step_name)
            self._state.set_status(step_num, "running")

            try:
                output = self._execute_step(step_num, step_cls)
            except Exception as exc:  # noqa: BLE001
                logger.exception("Step %d failed", step_num)
                self._state.set_status(step_num, "failed")
                display.print_step_error(step_num, step_name, str(exc))
                failed.append(step_num)
                if self.stop_on_error:
                    aborted = True
                    break
                continue

            # ---- Persist output ----
            if output:
                self._state.set_output(step_num, output)
                self.context.step_outputs[step_num] = output

            # ---- Approval gate ----
            approval_result = self._handle_approval(step_num, output or {})
            if approval_result == "skipped":
                self._state.set_status(step_num, "skipped")
                skipped.append(step_num)
                continue
            if approval_result == "staged":
                self._state.set_status(step_num, "awaiting_approval")
                display.print_info(
                    f"Step {step_num} output staged for review. "
                    "Re-run with --approve-readme or --approve-implementation to apply."
                )
                # Continue to next step without marking as completed
                continue

            self._state.set_status(step_num, "completed")
            display.print_step_done(step_num, step_name)
            completed.append(step_num)

        return {"completed": completed, "skipped": skipped, "failed": failed, "aborted": aborted}

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _execute_step(self, step_num: int, step_cls: type) -> dict[str, Any]:
        """Instantiate and run a step, handling both run() and run(ctx=) signatures."""
        step_instance = step_cls(self.context)

        run_method = step_instance.run
        sig = inspect.signature(run_method)
        params = list(sig.parameters.keys())

        # Steps 08, 09, 12, 13 accept a 'ctx' positional argument
        if params and params[0] not in ("self",) and len(params) >= 1:
            result = run_method(self.context)
        else:
            result = run_method()

        return result or {}

    def _handle_approval(self, step_num: int, output: dict[str, Any]) -> str:
        """
        Handle approval gates for steps 04 and 09.

        Returns
        -------
        str
            "approved" | "skipped" | "staged" | "none" (no gate needed)
        """
        if step_num not in _APPROVAL_STEPS:
            return "none"

        if self.dry_run:
            return "none"

        if step_num == 4:
            return self._approval_step04(output)
        if step_num == 9:
            return self._approval_step09(output)
        return "none"

    def _approval_step04(self, output: dict[str, Any]) -> str:
        """README rewrite approval gate."""
        proposed = output.get("proposed_readme", "")
        if not proposed:
            return "none"  # LLM said no rewrite needed

        old_readme = self.context.readme_text
        changes = output.get("changes_summary", [])

        if self.approval_mode == "staged":
            staged_path = self.context.uc_folder / ".pending_readme.md"
            staged_path.write_text(proposed, encoding="utf-8")
            display.print_info(f"Staged README written to {staged_path}")
            return "staged"

        decision = display.approval_gate_readme(old_readme, proposed, changes)

        if decision == "edit":
            edited = display.open_in_editor(proposed, suffix=".md")
            proposed = edited
            decision = "approved"

        if decision == "approved":
            backup = self.context.readme_path.with_suffix(".bak.md")
            self.context.readme_path.rename(backup)
            self.context.readme_path.write_text(proposed, encoding="utf-8")
            self.context.readme_text = proposed
            display.print_success(f"README updated. Backup at {backup.name}")
            return "approved"

        display.print_info("README rewrite skipped.")
        return "skipped"

    def _approval_step09(self, output: dict[str, Any]) -> str:
        """SPL implementation approval gate."""
        new_spl = output.get("new_spl", "")
        manifest = output.get("change_manifest", [])

        if not manifest:
            display.print_info("No SPL patches to apply.")
            return "none"

        old_spl = self.context.spl_raw

        if self.approval_mode == "staged":
            staged_path = self.context.uc_folder / ".pending_search.spl"
            staged_path.write_text(new_spl, encoding="utf-8")
            display.print_info(f"Staged SPL written to {staged_path}")
            return "staged"

        decision = display.approval_gate_spl(old_spl, new_spl, manifest)

        if decision == "approved":
            # Step09 already wrote the file to disk — update in-memory context
            self.context.spl_raw = new_spl
            display.print_success("SPL implementation applied.")
            return "approved"

        display.print_info("SPL implementation skipped.")
        return "skipped"

    # ------------------------------------------------------------------
    # Staged approval helpers (called via --approve-readme / --approve-implementation)
    # ------------------------------------------------------------------

    def apply_staged_readme(self) -> bool:
        """Apply a previously staged README from .pending_readme.md."""
        pending = self.context.uc_folder / ".pending_readme.md"
        if not pending.exists():
            display.print_warning("No staged README found.")
            return False
        proposed = pending.read_text(encoding="utf-8")
        backup = self.context.readme_path.with_suffix(".bak.md")
        self.context.readme_path.rename(backup)
        self.context.readme_path.write_text(proposed, encoding="utf-8")
        pending.unlink()
        self._state.set_status(4, "completed")
        display.print_success(f"Staged README applied. Backup at {backup.name}")
        return True

    def apply_staged_implementation(self) -> bool:
        """Apply a previously staged SPL from .pending_search.spl."""
        pending = self.context.uc_folder / ".pending_search.spl"
        if not pending.exists():
            display.print_warning("No staged SPL found.")
            return False
        new_spl = pending.read_text(encoding="utf-8")
        backup = self.context.spl_path.with_suffix(".bak.spl")
        import shutil
        shutil.copy2(self.context.spl_path, backup)
        self.context.spl_path.write_text(new_spl, encoding="utf-8")
        self.context.spl_raw = new_spl
        pending.unlink()
        self._state.set_status(9, "completed")
        display.print_success(f"Staged SPL applied. Backup at {backup.name}")
        return True
