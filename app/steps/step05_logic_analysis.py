"""
Step 05 — SPL Logic Analysis

Asks the LLM to perform a deeper review of the SPL query itself, looking
for logic errors, coverage gaps, performance issues, and evasion
opportunities that purely static field analysis cannot detect.
"""

from __future__ import annotations

import logging
from typing import Any

from app.models.uc_context import UCContext
from app.steps.base_step import BaseStep, StepError

logger = logging.getLogger(__name__)


class Step05LogicAnalysis(BaseStep):
    """Deep SPL logic review: errors, gaps, performance, and evasion."""

    name = "Step05LogicAnalysis"
    step_number = 5

    def __init__(self, context: UCContext) -> None:
        super().__init__(context)

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """
        Analyse the SPL for logic errors, gaps, and performance issues.

        Depends on Steps 01 and 02.

        Returns
        -------
        dict with keys:
            logic_errors        – list of dicts: actual mistakes in the SPL
                                  that produce wrong results
            coverage_gaps       – list of dicts: detection scenarios the SPL
                                  misses or handles incompletely
            performance_issues  – list of dicts: commands or patterns that
                                  may cause performance problems at scale
            evasion_techniques  – list of dicts: ways an attacker could
                                  bypass this detection
            positive_aspects    – list of strings: things the SPL does well
            overall_logic_score – integer 1-10 rating of SPL correctness
            improvement_suggestions – list of dicts with concrete SPL
                                      snippet suggestions
            summary             – one-paragraph narrative of findings
        """
        step1 = self.get_prior_output(1)
        step2 = self.get_prior_output(2)

        if not step1:
            raise StepError("Step 01 output is required but was not found.")
        if not step2:
            raise StepError("Step 02 output is required but was not found.")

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
            # Step 01
            "segments": step1.get("segments", []),
            "segment_count": step1.get("segment_count", 0),
            "final_field_names": step1.get("final_field_names", []),
            "all_field_names": step1.get("all_field_names", []),
            "lineage_warnings": step1.get("warnings", []),
            # Step 02
            "overall_summary": step2.get("overall_summary", ""),
            "data_model_used": step2.get("data_model", ""),
            "key_fields": step2.get("key_fields", []),
            "detection_mechanism": step2.get("detection_mechanism", ""),
            "segment_explanations": step2.get("segment_explanations", []),
        }

        response_schema = {
            "type": "object",
            "required": [
                "logic_errors",
                "coverage_gaps",
                "performance_issues",
                "evasion_techniques",
                "positive_aspects",
                "overall_logic_score",
                "improvement_suggestions",
                "summary",
            ],
            "properties": {
                "logic_errors": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["severity", "description", "affected_segment"],
                        "properties": {
                            "severity": {
                                "type": "string",
                                "enum": ["critical", "high", "medium", "low"],
                            },
                            "description": {"type": "string"},
                            "affected_segment": {"type": "string"},
                            "suggested_fix": {"type": "string"},
                        },
                    },
                },
                "coverage_gaps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["description", "impact"],
                        "properties": {
                            "description": {"type": "string"},
                            "impact": {
                                "type": "string",
                                "enum": ["high", "medium", "low"],
                            },
                            "example_scenario": {"type": "string"},
                            "suggested_fix": {"type": "string"},
                        },
                    },
                },
                "performance_issues": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["description", "severity"],
                        "properties": {
                            "description": {"type": "string"},
                            "severity": {
                                "type": "string",
                                "enum": ["high", "medium", "low"],
                            },
                            "affected_command": {"type": "string"},
                            "suggested_fix": {"type": "string"},
                        },
                    },
                },
                "evasion_techniques": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["technique", "likelihood"],
                        "properties": {
                            "technique": {"type": "string"},
                            "likelihood": {
                                "type": "string",
                                "enum": ["high", "medium", "low"],
                            },
                            "description": {"type": "string"},
                            "mitigation": {"type": "string"},
                        },
                    },
                },
                "positive_aspects": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "overall_logic_score": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 10,
                },
                "improvement_suggestions": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["title", "description"],
                        "properties": {
                            "title": {"type": "string"},
                            "description": {"type": "string"},
                            "spl_snippet": {"type": "string"},
                            "priority": {
                                "type": "string",
                                "enum": ["high", "medium", "low"],
                            },
                        },
                    },
                },
                "summary": {"type": "string"},
            },
        }

        logger.info("[%s] Calling LLM for SPL logic analysis", self.name)

        try:
            result = self.llm.call(
                "step05_logic_analysis",
                context_vars,
                response_schema,
            )
        except Exception as exc:  # noqa: BLE001
            raise StepError(f"LLM call failed in {self.name}: {exc}") from exc

        # Normalise list fields
        for list_key in (
            "logic_errors",
            "coverage_gaps",
            "performance_issues",
            "evasion_techniques",
            "positive_aspects",
            "improvement_suggestions",
        ):
            if list_key not in result:
                result[list_key] = []

        # Clamp score to valid range in case LLM drifts
        score = result.get("overall_logic_score", 5)
        result["overall_logic_score"] = max(1, min(10, int(score)))

        # Convenience counts
        result["logic_error_count"] = len(result["logic_errors"])
        result["coverage_gap_count"] = len(result["coverage_gaps"])
        result["performance_issue_count"] = len(result["performance_issues"])
        result["evasion_technique_count"] = len(result["evasion_techniques"])

        logger.info(
            "[%s] Logic analysis complete. score=%d, errors=%d, gaps=%d, "
            "perf_issues=%d, evasion=%d",
            self.name,
            result["overall_logic_score"],
            result["logic_error_count"],
            result["coverage_gap_count"],
            result["performance_issue_count"],
            result["evasion_technique_count"],
        )

        self._store_output(result)
        return result
