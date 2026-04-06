"""
Step 07 – Improvement Suggestions
==================================
Reads prior analysis outputs (steps 01-06) and asks the LLM to produce a
prioritised list of concrete improvement suggestions for the SPL query,
thresholds, data-model coverage, field mappings, and overall detection logic.

Each suggestion carries:
  - a short title
  - an affected_segment_index (–1 means "whole query / non-SPL concern")
  - a proposed_spl_snippet (empty string when not applicable)
  - priority  : "critical" | "high" | "medium" | "low"
  - category  : "spl_logic" | "threshold" | "field_mapping" | "data_model"
                | "performance" | "coverage" | "false_positive"
  - rationale : why this matters
  - effort    : "trivial" | "minor" | "moderate" | "significant"
"""

from __future__ import annotations

import logging
from typing import Any

from app.steps.base_step import BaseStep
from app.models.uc_context import UCContext

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Response schema that the LLM must conform to
# ---------------------------------------------------------------------------

_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["suggestions", "summary"],
    "properties": {
        "summary": {
            "type": "string",
            "description": "2-4 sentence executive summary of the key issues found.",
        },
        "suggestions": {
            "type": "array",
            "items": {
                "type": "object",
                "required": [
                    "title",
                    "affected_segment_index",
                    "proposed_spl_snippet",
                    "priority",
                    "category",
                    "rationale",
                    "effort",
                ],
                "properties": {
                    "title": {"type": "string"},
                    "affected_segment_index": {"type": "integer"},
                    "proposed_spl_snippet": {"type": "string"},
                    "priority": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low"],
                    },
                    "category": {
                        "type": "string",
                        "enum": [
                            "spl_logic",
                            "threshold",
                            "field_mapping",
                            "data_model",
                            "performance",
                            "coverage",
                            "false_positive",
                        ],
                    },
                    "rationale": {"type": "string"},
                    "effort": {
                        "type": "string",
                        "enum": ["trivial", "minor", "moderate", "significant"],
                    },
                },
            },
        },
    },
}


class Step07ImprovementSuggestions(BaseStep):
    """Generate prioritised improvement suggestions from all prior outputs."""

    STEP_NUMBER = 7
    STEP_NAME = "improvement_suggestions"

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    def run(self, ctx: UCContext) -> dict[str, Any]:
        """
        Collect prior step outputs, call the LLM, validate, and return the
        structured suggestion list.

        Returns
        -------
        dict with keys:
            summary          – str
            suggestions      – list[dict]  (conforming to _RESPONSE_SCHEMA)
            suggestion_count – int
            critical_count   – int
            high_count       – int
        """
        logger.info("[Step 07] Generating improvement suggestions for %s", ctx.use_case_id)

        # ---- gather context from prior steps ----------------------------
        prior_outputs = self._collect_prior_outputs(ctx)

        # ---- build LLM context dict -------------------------------------
        llm_ctx = {
            "use_case_id": ctx.use_case_id,
            "use_case_name": ctx.settings.get("name", ""),
            "spl_raw": ctx.spl_raw,
            "severity": ctx.settings.get("severity", ""),
            "mitre": ctx.settings.get("mitre", {}),
            "thresholds": ctx.settings.get("thresholds", {}),
            "schedule": ctx.settings.get("schedule", {}),
            "prior_step_outputs": prior_outputs,
        }

        # ---- call the LLM -----------------------------------------------
        logger.debug("[Step 07] Calling LLM with step07_improvement_suggestions template")
        result: dict[str, Any] = self.llm.call(
            "step07_improvement_suggestions",
            llm_ctx,
            _RESPONSE_SCHEMA,
        )

        # ---- light validation / enrichment ------------------------------
        suggestions: list[dict] = result.get("suggestions", [])
        summary: str = result.get("summary", "")

        # Ensure each suggestion has a unique sequential id
        for idx, sug in enumerate(suggestions):
            sug.setdefault("id", f"SUG-{idx + 1:03d}")

        # Counts for quick dashboarding
        critical_count = sum(1 for s in suggestions if s.get("priority") == "critical")
        high_count = sum(1 for s in suggestions if s.get("priority") == "high")

        logger.info(
            "[Step 07] Done – %d suggestions (%d critical, %d high)",
            len(suggestions),
            critical_count,
            high_count,
        )

        return {
            "summary": summary,
            "suggestions": suggestions,
            "suggestion_count": len(suggestions),
            "critical_count": critical_count,
            "high_count": high_count,
        }

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _collect_prior_outputs(self, ctx: UCContext) -> dict[str, Any]:
        """Pull outputs from steps 01-06 that are relevant for suggestions."""
        prior: dict[str, Any] = {}
        for step_num in range(1, 7):
            try:
                output = self.get_prior_output(step_num)
                if output:
                    prior[f"step{step_num:02d}"] = output
            except Exception as exc:  # noqa: BLE001
                logger.warning("[Step 07] Could not load step %02d output: %s", step_num, exc)
        return prior
