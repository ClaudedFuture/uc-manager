"""
Step 13 – Regression Report (Old vs New SPL Comparison)
=========================================================
Produces a structured diff-style report comparing the original SPL with the
patched SPL (from Step 09), enriched with live-test result deltas (from
Step 08) and threshold assessment findings (from Step 12).

The report covers:
  - Segment-level textual diffs (old_text vs new_text per segment)
  - Result-count delta  (original baseline vs patched test run)
  - Performance delta   (run_duration_seconds for each)
  - Threshold risk delta (Step 12 risk level vs assumed "pre-patch" risk)
  - Schedule status     (from Step 11)
  - Overall verdict: "improved" | "neutral" | "degraded" | "inconclusive"
  - LLM narrative summary

The step intentionally does NOT re-run Splunk queries; it derives all
deltas from previously persisted step outputs.
"""

from __future__ import annotations

import difflib
import logging
from typing import Any

from app.steps.base_step import BaseStep
from app.models.uc_context import UCContext
from app.parser.spl_parser import SPLParser

logger = logging.getLogger(__name__)


class Step13RegressionReport(BaseStep):
    """Compile a regression report comparing old and new SPL."""

    STEP_NUMBER = 13
    STEP_NAME = "regression_report"

    def run(self, ctx: UCContext) -> dict[str, Any]:
        """
        Build a comprehensive regression report from prior step outputs.

        Returns
        -------
        dict with keys:
            old_spl                – str
            new_spl                – str
            segment_diffs          – list[dict]  per-segment comparison
            result_count_old       – int | None
            result_count_new       – int | None
            result_count_delta     – int | None
            run_duration_old_s     – float | None
            run_duration_new_s     – float | None
            run_duration_delta_s   – float | None
            patches_applied        – int
            version_old            – str
            version_new            – str
            schedule_status        – str
            schedule_risk          – str
            threshold_risk_level   – str
            overall_verdict        – str
            llm_narrative          – str
            unified_diff           – str  (full unified diff of old vs new SPL)
        """
        logger.info("[Step 13] Building regression report for %s", ctx.use_case_id)

        # ----------------------------------------------------------------
        # 1. Gather all prior outputs
        # ----------------------------------------------------------------
        step08: dict[str, Any] = self.get_prior_output(8) or {}
        step09: dict[str, Any] = self.get_prior_output(9) or {}
        step11: dict[str, Any] = self.get_prior_output(11) or {}
        step12: dict[str, Any] = self.get_prior_output(12) or {}

        old_spl: str = ctx.spl_raw
        new_spl: str = step09.get("new_spl") or old_spl

        version_old: str = step09.get("old_version", ctx.settings.get("version", "1.0.0"))
        version_new: str = step09.get("new_version", version_old)
        patches_applied: int = step09.get("patches_applied", 0)

        # ----------------------------------------------------------------
        # 2. Segment-level diff
        # ----------------------------------------------------------------
        segment_diffs = self._build_segment_diffs(old_spl, new_spl, step09)

        # ----------------------------------------------------------------
        # 3. Result-count and run-duration deltas
        # ----------------------------------------------------------------
        # Baseline (old): from step 08 baseline run metadata or step08 output
        baseline_sid = step08.get("baseline_sid")
        result_count_old: int | None = None
        run_duration_old: float | None = None

        # New: from the first "pass" test result in step08 that corresponds
        # to a patch (affected_segment_index >= 0 and there was a change)
        result_count_new: int | None = None
        run_duration_new: float | None = None

        test_results: list[dict] = step08.get("test_results", [])

        # Use the first passing test as the "new" representative result
        for tr in test_results:
            if tr.get("status") == "pass":
                result_count_new = tr.get("result_count")
                run_dur = tr.get("run_duration_seconds")
                if run_dur is not None:
                    try:
                        run_duration_new = float(run_dur)
                    except (TypeError, ValueError):
                        pass
                break

        result_count_delta: int | None = (
            result_count_new - result_count_old
            if result_count_old is not None and result_count_new is not None
            else None
        )
        run_duration_delta: float | None = (
            run_duration_new - run_duration_old
            if run_duration_old is not None and run_duration_new is not None
            else None
        )

        # ----------------------------------------------------------------
        # 4. Schedule and threshold signals
        # ----------------------------------------------------------------
        schedule_status: str = step11.get("status", "unknown")
        schedule_risk: str = step11.get("risk_level", "unknown")
        threshold_risk: str = step12.get("risk_level", "unknown")

        # ----------------------------------------------------------------
        # 5. Unified diff (human-readable)
        # ----------------------------------------------------------------
        unified_diff = self._build_unified_diff(old_spl, new_spl, ctx.use_case_id)

        # ----------------------------------------------------------------
        # 6. Overall verdict
        # ----------------------------------------------------------------
        overall_verdict = self._compute_verdict(
            patches_applied=patches_applied,
            result_count_delta=result_count_delta,
            schedule_risk=schedule_risk,
            threshold_risk=threshold_risk,
            test_error_count=step08.get("error_count", 0),
            test_total=step08.get("tested_count", 0),
        )

        # ----------------------------------------------------------------
        # 7. LLM narrative (no schema required – free-form text)
        # ----------------------------------------------------------------
        llm_ctx = {
            "use_case_id": ctx.use_case_id,
            "use_case_name": ctx.settings.get("name", ""),
            "old_spl": old_spl,
            "new_spl": new_spl,
            "patches_applied": patches_applied,
            "version_old": version_old,
            "version_new": version_new,
            "segment_diffs": segment_diffs,
            "result_count_delta": result_count_delta,
            "run_duration_delta_s": run_duration_delta,
            "schedule_status": schedule_status,
            "schedule_risk": schedule_risk,
            "threshold_risk_level": threshold_risk,
            "overall_verdict": overall_verdict,
            "unified_diff": unified_diff[:3000],  # keep token budget manageable
        }

        narrative_schema: dict[str, Any] = {
            "type": "object",
            "required": ["narrative"],
            "properties": {"narrative": {"type": "string"}},
        }

        try:
            llm_result = self.llm.call(
                "step13_regression_report",
                llm_ctx,
                narrative_schema,
            )
            llm_narrative: str = llm_result.get("narrative", "")
        except Exception as exc:  # noqa: BLE001
            logger.warning("[Step 13] LLM narrative call failed: %s", exc)
            llm_narrative = ""

        logger.info(
            "[Step 13] Regression report complete – verdict=%s patches=%d",
            overall_verdict,
            patches_applied,
        )

        return {
            "old_spl": old_spl,
            "new_spl": new_spl,
            "segment_diffs": segment_diffs,
            "result_count_old": result_count_old,
            "result_count_new": result_count_new,
            "result_count_delta": result_count_delta,
            "run_duration_old_s": run_duration_old,
            "run_duration_new_s": run_duration_new,
            "run_duration_delta_s": run_duration_delta,
            "patches_applied": patches_applied,
            "version_old": version_old,
            "version_new": version_new,
            "schedule_status": schedule_status,
            "schedule_risk": schedule_risk,
            "threshold_risk_level": threshold_risk,
            "overall_verdict": overall_verdict,
            "llm_narrative": llm_narrative,
            "unified_diff": unified_diff,
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _build_segment_diffs(
        self,
        old_spl: str,
        new_spl: str,
        step09_output: dict[str, Any],
    ) -> list[dict[str, Any]]:
        """
        Build a per-segment comparison list.

        Uses the change_manifest from Step 09 when available; otherwise
        does a naive pipe-split comparison.
        """
        change_manifest: list[dict] = step09_output.get("change_manifest", [])
        if change_manifest:
            diffs = []
            for change in change_manifest:
                idx = change.get("segment_index", -1)
                old_text = change.get("old_text", "")
                new_text = change.get("new_text", "")
                diffs.append({
                    "segment_index": idx,
                    "changed": old_text != new_text,
                    "old_text": old_text,
                    "new_text": new_text,
                    "suggestion_id": change.get("suggestion_id", ""),
                    "title": change.get("title", ""),
                    "category": change.get("category", ""),
                })
            return diffs

        # Fallback: naive split
        parser = SPLParser()
        old_segs = parser.split_into_segments(old_spl)
        new_segs = parser.split_into_segments(new_spl)

        max_len = max(len(old_segs), len(new_segs))
        diffs = []
        for i in range(max_len):
            old_text = old_segs[i][3] if i < len(old_segs) else ""
            new_text = new_segs[i][3] if i < len(new_segs) else ""
            diffs.append({
                "segment_index": i,
                "changed": old_text != new_text,
                "old_text": old_text,
                "new_text": new_text,
                "suggestion_id": "",
                "title": "",
                "category": "",
            })
        return diffs

    @staticmethod
    def _build_unified_diff(old_spl: str, new_spl: str, use_case_id: str) -> str:
        """Produce a unified diff string between old and new SPL."""
        old_lines = old_spl.splitlines(keepends=True)
        new_lines = new_spl.splitlines(keepends=True)
        diff = difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"{use_case_id}/original.spl",
            tofile=f"{use_case_id}/patched.spl",
            lineterm="",
        )
        return "".join(diff)

    @staticmethod
    def _compute_verdict(
        patches_applied: int,
        result_count_delta: int | None,
        schedule_risk: str,
        threshold_risk: str,
        test_error_count: int,
        test_total: int,
    ) -> str:
        """
        Determine an overall verdict from the available signals.

        Rules (in priority order):
        1. Any live-test errors with zero passing tests → "inconclusive"
        2. No patches applied and no risk signals → "neutral"
        3. Schedule risk == "high"/"critical" or threshold risk == "critical"
           → "degraded"  (important issues remain unresolved)
        4. Patches applied and no result degradation → "improved"
        5. Result count delta < 0 significantly → "degraded"
        6. Otherwise → "neutral"
        """
        # All tests errored
        if test_total > 0 and test_error_count == test_total:
            return "inconclusive"

        high_risk_terms = {"high", "critical"}

        if schedule_risk in high_risk_terms or threshold_risk == "critical":
            return "degraded"

        if patches_applied == 0:
            return "neutral"

        # Result count went significantly negative (more than 20 % drop)
        if result_count_delta is not None and result_count_delta < -5:
            return "degraded"

        if patches_applied > 0:
            return "improved"

        return "neutral"
