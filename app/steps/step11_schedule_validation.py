"""
Step 11 – Schedule Validation (Cron + Time-Window Overlap/Gap Analysis)
========================================================================
Validates that the use case's cron schedule and SPL time-window parameters
(``earliest`` / ``latest``) are internally consistent and do not introduce:

  - **Gaps**: periods where events could fall outside every scheduled
    search window (events that will never be searched).
  - **Overlaps**: periods where two consecutive search runs both cover
    the same time, leading to potential duplicate alerts.

Algorithm
---------
For a cron schedule with interval I (minutes) and a search window
[earliest_offset, latest_offset] (both expressed as negative-minute offsets
from "now"):

  window_width  = latest_offset_minutes - earliest_offset_minutes   (should be > 0)
  run_interval  = I  (minutes between cron fires)

  overlap_minutes = window_width - run_interval   if window_width > run_interval
  gap_minutes     = run_interval - window_width   if window_width < run_interval
  perfect         = window_width == run_interval

The step also asks the LLM for a qualitative assessment and recommendations.

Notes
-----
- Offset strings are parsed from the SPL relative-time notation:
  e.g. ``-10m`` → 10, ``-2h`` → 120, ``-1d`` → 1440.
- ``latest=now`` is treated as offset 0.
- Cron intervals are computed from the cron expression via a simple
  heuristic (only minute-granularity fields are supported; complex
  expressions fall back to LLM assessment only).
"""

from __future__ import annotations

import logging
import re
from typing import Any

from app.steps.base_step import BaseStep
from app.models.uc_context import UCContext

logger = logging.getLogger(__name__)

_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["assessment", "recommendations", "risk_level"],
    "properties": {
        "assessment": {"type": "string"},
        "recommendations": {
            "type": "array",
            "items": {"type": "string"},
        },
        "risk_level": {
            "type": "string",
            "enum": ["none", "low", "medium", "high", "critical"],
        },
        "suggested_earliest": {"type": "string"},
        "suggested_latest": {"type": "string"},
        "suggested_cron": {"type": "string"},
    },
}


class Step11ScheduleValidation(BaseStep):
    """Analyse cron schedule vs. SPL time window for gaps and overlaps."""

    STEP_NUMBER = 11
    STEP_NAME = "schedule_validation"

    def run(self, ctx: UCContext) -> dict[str, Any]:
        """
        Compute overlap/gap metrics and get an LLM assessment.

        Returns
        -------
        dict with keys:
            cron_expression        – str
            earliest               – str
            latest                 – str
            run_interval_minutes   – float | None
            window_width_minutes   – float | None
            overlap_minutes        – float  (0 if no overlap)
            gap_minutes            – float  (0 if no gap)
            status                 – "gap" | "overlap" | "perfect" | "unknown"
            llm_assessment         – str
            recommendations        – list[str]
            risk_level             – str
            suggested_earliest     – str | None
            suggested_latest       – str | None
            suggested_cron         – str | None
        """
        logger.info("[Step 11] Validating schedule for %s", ctx.use_case_id)

        schedule: dict = ctx.settings.get("schedule", {})
        cron_expr: str = schedule.get("cron", "")
        earliest: str = schedule.get("earliest", "")
        latest: str = schedule.get("latest", "now")

        # ----------------------------------------------------------------
        # 1. Parse numeric offsets
        # ----------------------------------------------------------------
        earliest_minutes = self._parse_relative_time_to_minutes(earliest)
        latest_minutes = self._parse_relative_time_to_minutes(latest)

        # Convert to absolute offsets from now (positive = minutes back)
        # e.g. earliest="-10m" → 10,  latest="now" → 0
        if earliest_minutes is not None and latest_minutes is not None:
            window_width: float | None = earliest_minutes - latest_minutes
        else:
            window_width = None

        # ----------------------------------------------------------------
        # 2. Compute cron interval
        # ----------------------------------------------------------------
        run_interval: float | None = self._cron_to_minutes(cron_expr)

        # ----------------------------------------------------------------
        # 3. Overlap / gap arithmetic
        # ----------------------------------------------------------------
        overlap_minutes: float = 0.0
        gap_minutes: float = 0.0
        status: str = "unknown"

        if window_width is not None and run_interval is not None and window_width > 0:
            if window_width > run_interval:
                overlap_minutes = window_width - run_interval
                status = "overlap"
            elif window_width < run_interval:
                gap_minutes = run_interval - window_width
                status = "gap"
            else:
                status = "perfect"

        logger.debug(
            "[Step 11] cron=%s earliest=%s latest=%s interval=%.1f window=%.1f "
            "status=%s overlap=%.1f gap=%.1f",
            cron_expr,
            earliest,
            latest,
            run_interval or 0,
            window_width or 0,
            status,
            overlap_minutes,
            gap_minutes,
        )

        # ----------------------------------------------------------------
        # 4. LLM qualitative assessment
        # ----------------------------------------------------------------
        llm_ctx = {
            "use_case_id": ctx.use_case_id,
            "use_case_name": ctx.settings.get("name", ""),
            "severity": ctx.settings.get("severity", ""),
            "cron_expression": cron_expr,
            "earliest": earliest,
            "latest": latest,
            "run_interval_minutes": run_interval,
            "window_width_minutes": window_width,
            "overlap_minutes": overlap_minutes,
            "gap_minutes": gap_minutes,
            "status": status,
        }

        llm_result: dict[str, Any] = self.llm.call(
            "step11_schedule_validation",
            llm_ctx,
            _RESPONSE_SCHEMA,
        )

        return {
            "cron_expression": cron_expr,
            "earliest": earliest,
            "latest": latest,
            "run_interval_minutes": run_interval,
            "window_width_minutes": window_width,
            "overlap_minutes": overlap_minutes,
            "gap_minutes": gap_minutes,
            "status": status,
            "llm_assessment": llm_result.get("assessment", ""),
            "recommendations": llm_result.get("recommendations", []),
            "risk_level": llm_result.get("risk_level", "unknown"),
            "suggested_earliest": llm_result.get("suggested_earliest"),
            "suggested_latest": llm_result.get("suggested_latest"),
            "suggested_cron": llm_result.get("suggested_cron"),
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_relative_time_to_minutes(time_str: str) -> float | None:
        """
        Convert a Splunk relative-time string to a positive number of
        minutes representing how far back from "now" that moment is.

        Examples
        --------
        ``"-10m"``  → 10.0
        ``"-2h"``   → 120.0
        ``"-1d"``   → 1440.0
        ``"now"``   → 0.0
        ``"-5m@m"`` → 5.0   (snap-to-minute stripped)
        ``"+5m"``   → –5.0  (future – rare but valid)
        """
        if not time_str:
            return None

        ts = time_str.strip().lower()

        if ts in ("now", "0"):
            return 0.0

        # Strip snap-to specifiers like @m, @h, @d
        ts = re.sub(r"@[a-z]+$", "", ts)

        match = re.fullmatch(r"([+-]?\d+(?:\.\d+)?)\s*([smhd])", ts)
        if not match:
            return None

        value = float(match.group(1))
        unit = match.group(2)

        multiplier = {"s": 1 / 60, "m": 1, "h": 60, "d": 1440}.get(unit, 1)
        # Return absolute (positive) minutes-back value
        return abs(value * multiplier)

    @staticmethod
    def _cron_to_minutes(cron_expr: str) -> float | None:
        """
        Estimate the run interval (in minutes) from a cron expression.

        Supports:
          - ``*/N * * * *``  → N minutes
          - ``0 */N * * *``  → N * 60 minutes
          - ``0 * * * *``    → 60 minutes
          - ``* * * * *``    → 1 minute
          - ``0 0 * * *``    → 1440 minutes (daily)
          - Otherwise        → None (defer to LLM)
        """
        if not cron_expr:
            return None

        parts = cron_expr.strip().split()
        if len(parts) != 5:
            return None

        minute_field, hour_field = parts[0], parts[1]

        # Every-N-minutes pattern: */N
        m = re.fullmatch(r"\*/(\d+)", minute_field)
        if m and hour_field == "*":
            return float(m.group(1))

        # Exactly at :00 every N hours: 0 */N * * *
        h = re.fullmatch(r"\*/(\d+)", hour_field)
        if h and minute_field == "0":
            return float(h.group(1)) * 60

        # Hourly: 0 * * * *  or  <fixed_minute> * * * *
        if hour_field == "*" and re.fullmatch(r"\d+", minute_field):
            return 60.0

        # Daily: 0 0 * * *
        if minute_field == "0" and hour_field == "0":
            return 1440.0

        # Wildcard every minute: * * * * *
        if minute_field == "*" and hour_field == "*":
            return 1.0

        return None
