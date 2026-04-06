"""
Step 06 — Use-Case Scoring

Asks the LLM to rate the use case across five quality dimensions.  The
numeric grade (0-100) and letter grade (A-F) are then computed in Python
from the raw dimension scores so the calculation is deterministic and not
subject to LLM hallucination.

Dimensions (each scored 0-20 by the LLM):
    1. detection_accuracy   – Does the SPL correctly detect the threat?
    2. documentation_quality – Is the README complete and accurate?
    3. mitre_alignment      – Are the ATT&CK mappings correct and complete?
    4. operational_readiness – Is the use case deployable as-is?
    5. resilience           – How hard is the detection to evade?
"""

from __future__ import annotations

import logging
from typing import Any

from app.models.uc_context import UCContext
from app.steps.base_step import BaseStep, StepError

logger = logging.getLogger(__name__)

# Letter-grade thresholds (inclusive lower bound)
_GRADE_THRESHOLDS: list[tuple[int, str]] = [
    (90, "A"),
    (80, "B"),
    (70, "C"),
    (60, "D"),
    (0, "F"),
]


def _compute_grade(total_score: int) -> str:
    """Return letter grade for *total_score* (0-100)."""
    clamped = max(0, min(100, total_score))
    for threshold, letter in _GRADE_THRESHOLDS:
        if clamped >= threshold:
            return letter
    return "F"


def _compute_total(dimensions: dict[str, int]) -> int:
    """Sum the five dimension scores (each 0-20) to produce 0-100 total."""
    dimension_keys = [
        "detection_accuracy",
        "documentation_quality",
        "mitre_alignment",
        "operational_readiness",
        "resilience",
    ]
    total = 0
    for key in dimension_keys:
        raw = dimensions.get(key, 0)
        # Clamp each dimension to [0, 20]
        total += max(0, min(20, int(raw)))
    return total


class Step06UCScoring(BaseStep):
    """Score the use case across five quality dimensions."""

    name = "Step06UCScoring"
    step_number = 6

    def __init__(self, context: UCContext) -> None:
        super().__init__(context)

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """
        Ask the LLM to rate each dimension, then compute the final grade.

        Depends on Steps 01-05.

        Returns
        -------
        dict with keys:
            dimension_scores        – dict of {dimension: int (0-20)}
            dimension_rationales    – dict of {dimension: str explanation}
            total_score             – int (0-100), computed in Python
            grade                   – str letter grade A-F, computed in Python
            strengths               – list of strings: what the UC does well
            critical_improvements   – list of strings: must-fix items before
                                      the UC is production-ready
            recommended_improvements – list of strings: nice-to-have upgrades
            executive_summary       – one-paragraph summary for a non-technical
                                      audience
            is_production_ready     – bool: True only when grade is B or better
                                      and no critical logic errors exist
        """
        step1 = self.get_prior_output(1)
        step2 = self.get_prior_output(2)
        step3 = self.get_prior_output(3)
        step5 = self.get_prior_output(5)

        if not step1:
            raise StepError("Step 01 output is required but was not found.")
        if not step2:
            raise StepError("Step 02 output is required but was not found.")
        if not step3:
            raise StepError("Step 03 output is required but was not found.")
        if not step5:
            raise StepError("Step 05 output is required but was not found.")

        settings: dict[str, Any] = self.context.settings or {}

        context_vars = {
            "use_case_id": self.context.use_case_id,
            "use_case_name": self.context.use_case_name,
            "spl_raw": self.context.spl_raw,
            "readme_text": self.context.readme_text,
            # Settings
            "mitre_settings": settings.get("mitre", {}),
            "severity": settings.get("severity", ""),
            "data_models_settings": settings.get("data_models", []),
            "thresholds": settings.get("thresholds", {}),
            "schedule": settings.get("schedule", {}),
            # Step 01 – field analysis
            "segments": step1.get("segments", []),
            "lineage_warnings": step1.get("warnings", []),
            "final_field_names": step1.get("final_field_names", []),
            # Step 02 – technical summary
            "overall_summary": step2.get("overall_summary", ""),
            "data_model_used": step2.get("data_model", ""),
            "key_fields": step2.get("key_fields", []),
            "detection_mechanism": step2.get("detection_mechanism", ""),
            # Step 03 – consistency check
            "is_consistent": step3.get("is_consistent", False),
            "readme_vs_spl_issues": step3.get("readme_vs_spl_issues", []),
            "mitre_issues": step3.get("mitre_issues", []),
            "data_source_issues": step3.get("data_source_issues", []),
            "undocumented_fields": step3.get("undocumented_fields", []),
            "consistency_summary": step3.get("summary", ""),
            # Step 05 – logic analysis
            "logic_errors": step5.get("logic_errors", []),
            "coverage_gaps": step5.get("coverage_gaps", []),
            "performance_issues": step5.get("performance_issues", []),
            "evasion_techniques": step5.get("evasion_techniques", []),
            "positive_aspects": step5.get("positive_aspects", []),
            "logic_score": step5.get("overall_logic_score", 5),
            "logic_summary": step5.get("summary", ""),
        }

        response_schema = {
            "type": "object",
            "required": [
                "dimension_scores",
                "dimension_rationales",
                "strengths",
                "critical_improvements",
                "recommended_improvements",
                "executive_summary",
            ],
            "properties": {
                "dimension_scores": {
                    "type": "object",
                    "required": [
                        "detection_accuracy",
                        "documentation_quality",
                        "mitre_alignment",
                        "operational_readiness",
                        "resilience",
                    ],
                    "properties": {
                        "detection_accuracy": {"type": "integer", "minimum": 0, "maximum": 20},
                        "documentation_quality": {"type": "integer", "minimum": 0, "maximum": 20},
                        "mitre_alignment": {"type": "integer", "minimum": 0, "maximum": 20},
                        "operational_readiness": {"type": "integer", "minimum": 0, "maximum": 20},
                        "resilience": {"type": "integer", "minimum": 0, "maximum": 20},
                    },
                },
                "dimension_rationales": {
                    "type": "object",
                    "properties": {
                        "detection_accuracy": {"type": "string"},
                        "documentation_quality": {"type": "string"},
                        "mitre_alignment": {"type": "string"},
                        "operational_readiness": {"type": "string"},
                        "resilience": {"type": "string"},
                    },
                },
                "strengths": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "critical_improvements": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "recommended_improvements": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "executive_summary": {"type": "string"},
            },
        }

        logger.info("[%s] Calling LLM for use-case scoring", self.name)

        try:
            result = self.llm.call(
                "step06_uc_scoring",
                context_vars,
                response_schema,
            )
        except Exception as exc:  # noqa: BLE001
            raise StepError(f"LLM call failed in {self.name}: {exc}") from exc

        # ------------------------------------------------------------------
        # Compute total score and grade deterministically in Python
        # ------------------------------------------------------------------
        dimension_scores: dict[str, int] = result.get("dimension_scores", {})

        total_score = _compute_total(dimension_scores)
        grade = _compute_grade(total_score)

        result["total_score"] = total_score
        result["grade"] = grade

        # Production-ready: grade B or better AND no critical logic errors
        critical_errors = [
            e for e in step5.get("logic_errors", []) if e.get("severity") == "critical"
        ]
        result["is_production_ready"] = grade in ("A", "B") and len(critical_errors) == 0

        # Normalise list fields
        for list_key in ("strengths", "critical_improvements", "recommended_improvements"):
            if list_key not in result:
                result[list_key] = []

        # Ensure rationales dict exists
        if "dimension_rationales" not in result:
            result["dimension_rationales"] = {}

        logger.info(
            "[%s] Scoring complete. total=%d, grade=%s, production_ready=%s",
            self.name,
            total_score,
            grade,
            result["is_production_ready"],
        )

        self._store_output(result)
        return result
