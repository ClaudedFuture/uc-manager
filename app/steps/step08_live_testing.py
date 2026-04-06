"""
Step 08 – Live Testing via loadjob-based Incremental Splunk Execution
======================================================================
For each suggestion produced by Step 07 that carries a non-empty
``proposed_spl_snippet`` and a valid ``affected_segment_index``, this step:

1. Reconstructs a testable SPL string:
   - If affected_segment_index == 0  → full re-run replacing segment 0 with
     the snippet (no loadjob needed).
   - If affected_segment_index > 0   → reuses the baseline search SID
     (stored in ctx or Step 01 output) via ``| loadjob <sid>`` and appends
     only the segments from the injection point onward, with the targeted
     segment replaced by the snippet.

2. Submits the reconstructed SPL to Splunk via
   ``self.splunk.submit_search(spl, earliest, latest)``.

3. Polls to completion with ``self.splunk.wait_for_job(sid)``.

4. Fetches up to ``SAMPLE_RESULT_LIMIT`` result rows.

5. Records timing, result count, messages, and a sample of rows.

6. Extends the baseline job TTL so later steps can keep re-using it.

The step returns a ``test_results`` list – one entry per suggestion tested –
plus a ``baseline_sid`` that downstream steps can use.
"""

from __future__ import annotations

import logging
from typing import Any

from app.steps.base_step import BaseStep
from app.models.uc_context import UCContext
from app.parser.spl_parser import SPLParser

logger = logging.getLogger(__name__)

SAMPLE_RESULT_LIMIT: int = 50
# How many seconds to keep baseline job alive after we're done with it
BASELINE_TTL_EXTENSION: int = 3600


class Step08LiveTesting(BaseStep):
    """Execute each suggested SPL change against a live Splunk instance."""

    STEP_NUMBER = 8
    STEP_NAME = "live_testing"

    def run(self, ctx: UCContext) -> dict[str, Any]:
        """
        Run incremental Splunk tests for every actionable suggestion from
        Step 07 and return structured test results.

        Returns
        -------
        dict with keys:
            baseline_sid   – str | None  (original full-query SID)
            test_results   – list[dict]  one entry per tested suggestion
            tested_count   – int
            passed_count   – int
            error_count    – int
        """
        logger.info("[Step 08] Starting live testing for %s", ctx.use_case_id)

        # ----------------------------------------------------------------
        # 1. Load necessary prior context
        # ----------------------------------------------------------------
        step07_output: dict[str, Any] = self.get_prior_output(7) or {}
        suggestions: list[dict] = step07_output.get("suggestions", [])

        # The baseline SID may have been saved during an earlier run of
        # step 01 (field-analysis or initial parse) or directly on the
        # context object.
        baseline_sid: str | None = getattr(ctx, "baseline_sid", None)
        if baseline_sid is None:
            step01_output = self.get_prior_output(1) or {}
            baseline_sid = step01_output.get("baseline_sid") or step01_output.get("sid")

        # Parse the original SPL into segments
        parser = SPLParser()
        # split_into_segments returns list[tuple[int, str, str, str]]
        # index 0 = position, 1 = command, 2 = args, 3 = raw_text
        raw_segments: list[tuple[int, str, str, str]] = parser.split_into_segments(ctx.spl_raw)

        schedule: dict = ctx.settings.get("schedule", {})
        earliest: str = schedule.get("earliest", "-60m")
        latest: str = schedule.get("latest", "now")

        # ----------------------------------------------------------------
        # 2. If we have no baseline SID yet, run the original query once to
        #    obtain one (segments[0] must be the initial search command).
        # ----------------------------------------------------------------
        if baseline_sid is None and raw_segments:
            logger.info("[Step 08] No baseline SID found – running original SPL to create one")
            baseline_sid = self._run_baseline(ctx.spl_raw, earliest, latest)

        # Keep the baseline job alive for the duration of this step + beyond
        if baseline_sid:
            try:
                self.splunk.extend_job_ttl(baseline_sid, BASELINE_TTL_EXTENSION)
            except Exception as exc:  # noqa: BLE001
                logger.warning("[Step 08] Could not extend baseline job TTL: %s", exc)

        # ----------------------------------------------------------------
        # 3. Test each actionable suggestion
        # ----------------------------------------------------------------
        test_results: list[dict] = []
        passed_count = 0
        error_count = 0

        actionable = [
            s for s in suggestions
            if s.get("proposed_spl_snippet", "").strip()
            and isinstance(s.get("affected_segment_index"), int)
            and s["affected_segment_index"] >= 0
        ]

        logger.info("[Step 08] %d actionable suggestions to test", len(actionable))

        for suggestion in actionable:
            result_entry = self._test_suggestion(
                suggestion=suggestion,
                raw_segments=raw_segments,
                baseline_sid=baseline_sid,
                full_spl=ctx.spl_raw,
                earliest=earliest,
                latest=latest,
            )
            test_results.append(result_entry)

            if result_entry["status"] == "pass":
                passed_count += 1
            elif result_entry["status"] == "error":
                error_count += 1

        logger.info(
            "[Step 08] Testing complete – %d tested, %d passed, %d errors",
            len(test_results),
            passed_count,
            error_count,
        )

        return {
            "baseline_sid": baseline_sid,
            "test_results": test_results,
            "tested_count": len(test_results),
            "passed_count": passed_count,
            "error_count": error_count,
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _run_baseline(self, spl: str, earliest: str, latest: str) -> str | None:
        """Submit the original SPL and return the resulting SID."""
        try:
            sid: str = self.splunk.submit_search(spl, earliest, latest)
            self.splunk.wait_for_job(sid)
            logger.debug("[Step 08] Baseline SID: %s", sid)
            return sid
        except Exception as exc:  # noqa: BLE001
            logger.error("[Step 08] Failed to create baseline job: %s", exc)
            return None

    def _reconstruct_spl(
        self,
        raw_segments: list[tuple[int, str, str, str]],
        affected_index: int,
        snippet: str,
        baseline_sid: str | None,
    ) -> str:
        """
        Build the test SPL string.

        Strategy
        --------
        - affected_index == 0 → replace segment 0's raw_text with snippet;
          join all segments with `` | ``.
        - affected_index > 0  → start from ``| loadjob <baseline_sid>`` then
          append segments[affected_index:] with segment[affected_index]'s
          raw_text replaced by snippet.
        """
        if not raw_segments:
            return snippet

        if affected_index == 0:
            # Full re-run: replace first segment with snippet, keep the rest
            parts: list[str] = [snippet]
            for seg in raw_segments[1:]:
                parts.append(seg)
            return " | ".join(parts)

        # Incremental via loadjob
        if not baseline_sid:
            # Fall back to full re-run if we have no baseline
            logger.warning(
                "[Step 08] No baseline SID for incremental test of segment %d – "
                "falling back to full re-run",
                affected_index,
            )
            parts = [raw_segments[0]]
            for i, seg in enumerate(raw_segments[1:], start=1):
                parts.append(snippet if i == affected_index else seg)
            return " | ".join(parts)

        # Build loadjob prefix + tail
        tail_parts: list[str] = [f"loadjob {baseline_sid}"]
        for i, seg in enumerate(raw_segments):
            if i < affected_index:
                continue  # those results are already in baseline_sid
            raw_text = snippet if i == affected_index else seg
            tail_parts.append(raw_text)
        return " | ".join(tail_parts)

    def _test_suggestion(
        self,
        suggestion: dict[str, Any],
        raw_segments: list[tuple[int, str, str, str]],
        baseline_sid: str | None,
        full_spl: str,
        earliest: str,
        latest: str,
    ) -> dict[str, Any]:
        """
        Execute a single suggestion's SPL variant and return a result dict.
        """
        sug_id: str = suggestion.get("id", "UNKNOWN")
        affected_index: int = suggestion["affected_segment_index"]
        snippet: str = suggestion["proposed_spl_snippet"].strip()

        entry: dict[str, Any] = {
            "suggestion_id": sug_id,
            "suggestion_title": suggestion.get("title", ""),
            "affected_segment_index": affected_index,
            "status": "error",
            "sid": None,
            "result_count": 0,
            "run_duration_seconds": None,
            "messages": [],
            "sample_rows": [],
            "reconstructed_spl": "",
            "error": None,
        }

        try:
            reconstructed_spl = self._reconstruct_spl(
                raw_segments, affected_index, snippet, baseline_sid
            )
            entry["reconstructed_spl"] = reconstructed_spl

            logger.debug(
                "[Step 08] Submitting test SPL for %s (segment %d): %.120s…",
                sug_id,
                affected_index,
                reconstructed_spl,
            )

            sid: str = self.splunk.submit_search(reconstructed_spl, earliest, latest)
            entry["sid"] = sid

            job_meta: dict[str, Any] = self.splunk.wait_for_job(sid)
            result_count: int = int(job_meta.get("resultCount", 0))
            run_duration = job_meta.get("runDuration")
            messages: list = job_meta.get("messages", [])

            entry["result_count"] = result_count
            entry["run_duration_seconds"] = run_duration
            entry["messages"] = messages

            # Fetch a sample of rows for human review
            if result_count > 0:
                rows = self.splunk.get_results(sid, SAMPLE_RESULT_LIMIT)
                entry["sample_rows"] = rows

            # Determine pass/fail:
            # An error-level message from Splunk is treated as a failure.
            has_splunk_error = any(
                str(m.get("type", "")).lower() == "error"
                for m in messages
                if isinstance(m, dict)
            )
            entry["status"] = "fail" if has_splunk_error else "pass"

        except Exception as exc:  # noqa: BLE001
            logger.error("[Step 08] Error testing suggestion %s: %s", sug_id, exc)
            entry["error"] = str(exc)
            entry["status"] = "error"

        return entry
