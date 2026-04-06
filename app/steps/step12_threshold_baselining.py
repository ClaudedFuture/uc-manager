"""
Step 12 – Threshold Baselining (Splunk Percentile Query + LLM Assessment)
==========================================================================
Queries Splunk for the statistical distribution of the key metric used by
this use case's thresholds (e.g. ``failure_count``, ``bytes_out``,
``event_count``) over a configurable look-back period, then asks the LLM
whether the configured thresholds are appropriately calibrated.

Workflow
--------
1. Identify the baseline metric name from the use-case's threshold settings
   (highest-confidence key inferred from the threshold dict).
2. Build a Splunk percentile SPL that runs the ORIGINAL (or patched) search
   over a longer look-back window (default: 30 days) and computes:
   p50, p75, p90, p95, p99, max, avg, stdev of the metric.
3. Submit the job and wait for results.
4. Feed the distribution data to the LLM along with the configured
   threshold values for a qualitative assessment.

Percentile SPL template
-----------------------
The percentile query appends the following to the baseline SPL
(which already produces one row per entity per time window):

    | stats
        perc50(<metric>) as p50
        perc75(<metric>) as p75
        perc90(<metric>) as p90
        perc95(<metric>) as p95
        perc99(<metric>) as p99
        max(<metric>) as max_val
        avg(<metric>) as avg_val
        stdev(<metric>) as stdev_val
        count as sample_size

This is submitted as a separate Splunk search with ``earliest=-30d``.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from app.steps.base_step import BaseStep
from app.models.uc_context import UCContext

logger = logging.getLogger(__name__)

# Default look-back window for baselining
BASELINE_LOOKBACK: str = "-30d"
BASELINE_LATEST: str = "now"

_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["assessment", "threshold_evaluations", "risk_level"],
    "properties": {
        "assessment": {"type": "string"},
        "risk_level": {
            "type": "string",
            "enum": ["none", "low", "medium", "high", "critical"],
        },
        "threshold_evaluations": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["threshold_name", "configured_value", "verdict", "rationale"],
                "properties": {
                    "threshold_name": {"type": "string"},
                    "configured_value": {},
                    "recommended_value": {},
                    "verdict": {
                        "type": "string",
                        "enum": ["appropriate", "too_low", "too_high", "uncertain"],
                    },
                    "rationale": {"type": "string"},
                },
            },
        },
        "overall_recommendation": {"type": "string"},
    },
}

# Heuristic: which threshold-dict keys are metric names (vs. time windows etc.)
_METRIC_KEY_PATTERNS = [
    re.compile(r".*count.*", re.I),
    re.compile(r".*bytes.*", re.I),
    re.compile(r".*mb.*", re.I),
    re.compile(r".*transfer.*", re.I),
    re.compile(r".*events.*", re.I),
    re.compile(r".*failures.*", re.I),
    re.compile(r".*attempts.*", re.I),
    re.compile(r".*requests.*", re.I),
]


class Step12ThresholdBaselining(BaseStep):
    """Run a percentile query on the key metric and assess thresholds."""

    STEP_NUMBER = 12
    STEP_NAME = "threshold_baselining"

    def run(self, ctx: UCContext) -> dict[str, Any]:
        """
        Execute baselining query and return LLM-assessed threshold evaluation.

        Returns
        -------
        dict with keys:
            metric_name          – str  (the field being baselined)
            baseline_spl         – str  (the full percentile query submitted)
            baseline_sid         – str | None
            distribution         – dict  (p50, p75, p90, p95, p99, max, avg, stdev, sample_size)
            configured_thresholds – dict
            llm_assessment       – str
            threshold_evaluations – list[dict]
            risk_level           – str
            overall_recommendation – str | None
        """
        logger.info("[Step 12] Starting threshold baselining for %s", ctx.use_case_id)

        thresholds: dict = ctx.settings.get("thresholds", {})

        # Use the patched SPL if available
        step09_output: dict[str, Any] = self.get_prior_output(9) or {}
        current_spl: str = step09_output.get("new_spl") or ctx.spl_raw

        # ----------------------------------------------------------------
        # 1. Identify primary metric field
        # ----------------------------------------------------------------
        metric_name: str = self._infer_metric_name(thresholds, current_spl)
        logger.debug("[Step 12] Inferred metric field: %s", metric_name)

        # ----------------------------------------------------------------
        # 2. Build and submit percentile query
        # ----------------------------------------------------------------
        percentile_suffix = self._build_percentile_suffix(metric_name)
        baseline_spl: str = f"{current_spl} {percentile_suffix}"

        distribution: dict[str, Any] = {}
        baseline_sid: str | None = None

        try:
            baseline_sid = self.splunk.submit_search(
                baseline_spl, BASELINE_LOOKBACK, BASELINE_LATEST
            )
            job_meta: dict[str, Any] = self.splunk.wait_for_job(baseline_sid)
            result_count: int = int(job_meta.get("resultCount", 0))

            if result_count > 0:
                rows: list[dict] = self.splunk.get_results(baseline_sid, 1)
                if rows:
                    raw_row = rows[0]
                    distribution = self._extract_distribution(raw_row)

            logger.debug("[Step 12] Distribution: %s", distribution)

        except Exception as exc:  # noqa: BLE001
            logger.error("[Step 12] Splunk percentile query failed: %s", exc)
            distribution = {}

        # ----------------------------------------------------------------
        # 3. LLM assessment
        # ----------------------------------------------------------------
        llm_ctx = {
            "use_case_id": ctx.use_case_id,
            "use_case_name": ctx.settings.get("name", ""),
            "severity": ctx.settings.get("severity", ""),
            "metric_name": metric_name,
            "configured_thresholds": thresholds,
            "distribution": distribution,
            "baseline_lookback": BASELINE_LOOKBACK,
            "has_distribution_data": bool(distribution),
        }

        llm_result: dict[str, Any] = self.llm.call(
            "step12_threshold_baselining",
            llm_ctx,
            _RESPONSE_SCHEMA,
        )

        logger.info(
            "[Step 12] Done – risk_level=%s",
            llm_result.get("risk_level", "unknown"),
        )

        return {
            "metric_name": metric_name,
            "baseline_spl": baseline_spl,
            "baseline_sid": baseline_sid,
            "distribution": distribution,
            "configured_thresholds": thresholds,
            "llm_assessment": llm_result.get("assessment", ""),
            "threshold_evaluations": llm_result.get("threshold_evaluations", []),
            "risk_level": llm_result.get("risk_level", "unknown"),
            "overall_recommendation": llm_result.get("overall_recommendation"),
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _infer_metric_name(thresholds: dict, spl: str) -> str:
        """
        Guess the primary numeric metric field from threshold keys and SPL.

        Strategy:
        1. Match threshold keys against known metric-name patterns (regex).
        2. Prefer keys that also appear in the SPL string.
        3. Fall back to the first numeric-valued threshold key.
        4. Ultimate fallback: ``"count"``.
        """
        candidates: list[str] = []

        for key, val in thresholds.items():
            if not isinstance(val, (int, float)):
                continue
            key_lower = key.lower()
            # Strip tier suffixes like _medium, _high, _critical
            base_key = re.sub(r"_(low|medium|high|critical|min|max)$", "", key_lower)
            # Check against heuristic patterns
            for pattern in _METRIC_KEY_PATTERNS:
                if pattern.match(base_key):
                    candidates.append(base_key)
                    break

        if not candidates:
            # Fallback: first numeric threshold key stripped of tier suffix
            for key, val in thresholds.items():
                if isinstance(val, (int, float)):
                    base = re.sub(r"_(low|medium|high|critical|min|max)$", "", key.lower())
                    return base
            return "count"

        # Prefer a candidate that appears in the SPL
        spl_lower = spl.lower()
        for cand in candidates:
            if cand in spl_lower:
                return cand

        return candidates[0]

    @staticmethod
    def _build_percentile_suffix(metric: str) -> str:
        """Return the ``| stats ...`` clause to append to the search SPL."""
        return (
            f"| stats "
            f"perc50({metric}) as p50 "
            f"perc75({metric}) as p75 "
            f"perc90({metric}) as p90 "
            f"perc95({metric}) as p95 "
            f"perc99({metric}) as p99 "
            f"max({metric}) as max_val "
            f"avg({metric}) as avg_val "
            f"stdev({metric}) as stdev_val "
            f"count as sample_size"
        )

    @staticmethod
    def _extract_distribution(row: dict) -> dict[str, Any]:
        """
        Convert a Splunk result row (all strings) into a typed distribution
        dict with float values where possible.
        """
        keys = ["p50", "p75", "p90", "p95", "p99", "max_val", "avg_val", "stdev_val", "sample_size"]
        dist: dict[str, Any] = {}
        for k in keys:
            raw = row.get(k)
            if raw is None:
                continue
            try:
                dist[k] = float(raw)
            except (ValueError, TypeError):
                dist[k] = raw
        return dist
