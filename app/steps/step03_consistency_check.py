"""
Step 03 — Consistency Check

Compares the README documentation against the actual SPL query and the
MITRE ATT&CK mappings declared in settings.json.  The LLM is asked to
identify any mismatches, omissions, or contradictions across these three
artefacts.
"""

from __future__ import annotations

import logging
from typing import Any

from app.models.uc_context import UCContext
from app.steps.base_step import BaseStep, StepError

logger = logging.getLogger(__name__)


class Step03ConsistencyCheck(BaseStep):
    """Cross-check README, SPL query, and MITRE mapping for consistency."""

    name = "Step03ConsistencyCheck"
    step_number = 3

    def __init__(self, context: UCContext) -> None:
        super().__init__(context)

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """
        Ask the LLM to compare the README, SPL, and MITRE metadata.

        Depends on Step 01 (field analysis) and Step 02 (technical summary).

        Returns
        -------
        dict with keys:
            is_consistent           – bool; True only when no issues found
            readme_vs_spl_issues    – list of dicts describing discrepancies
                                      between README claims and SPL logic
            mitre_issues            – list of dicts describing MITRE mapping
                                      problems (wrong tactic/technique, missing
                                      sub-techniques, etc.)
            data_source_issues      – list of dicts for data-source/data-model
                                      inconsistencies
            missing_documentation   – list of strings naming items present in
                                      the SPL but not documented in the README
            undocumented_fields     – list of field names used in SPL that are
                                      not mentioned in the README
            severity_issues         – list of strings about severity / risk
                                      score discrepancies
            summary                 – one-paragraph narrative of all findings
        """
        step1 = self.get_prior_output(1)
        step2 = self.get_prior_output(2)

        if not step1:
            raise StepError("Step 01 output is required but was not found.")
        if not step2:
            raise StepError("Step 02 output is required but was not found.")

        # Pull settings (MITRE, thresholds, data models, severity, etc.)
        settings: dict[str, Any] = self.context.settings or {}

        context_vars = {
            "use_case_id": self.context.use_case_id,
            "use_case_name": self.context.use_case_name,
            "spl_raw": self.context.spl_raw,
            "readme_text": self.context.readme_text,
            # MITRE and settings metadata
            "mitre_settings": settings.get("mitre", {}),
            "severity": settings.get("severity", ""),
            "data_models_settings": settings.get("data_models", []),
            "thresholds": settings.get("thresholds", {}),
            "schedule": settings.get("schedule", {}),
            # Step 01 enrichment
            "segments": step1.get("segments", []),
            "final_field_names": step1.get("final_field_names", []),
            "all_field_names": step1.get("all_field_names", []),
            "lineage_warnings": step1.get("warnings", []),
            # Step 02 enrichment
            "overall_summary": step2.get("overall_summary", ""),
            "data_model_used": step2.get("data_model", ""),
            "key_fields": step2.get("key_fields", []),
            "detection_mechanism": step2.get("detection_mechanism", ""),
            "segment_explanations": step2.get("segment_explanations", []),
        }

        response_schema = {
            "type": "object",
            "required": [
                "is_consistent",
                "readme_vs_spl_issues",
                "mitre_issues",
                "data_source_issues",
                "missing_documentation",
                "undocumented_fields",
                "severity_issues",
                "summary",
            ],
            "properties": {
                "is_consistent": {"type": "boolean"},
                "readme_vs_spl_issues": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["severity", "description", "location"],
                        "properties": {
                            "severity": {
                                "type": "string",
                                "enum": ["critical", "high", "medium", "low", "info"],
                            },
                            "description": {"type": "string"},
                            "location": {"type": "string"},
                            "suggested_fix": {"type": "string"},
                        },
                    },
                },
                "mitre_issues": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["severity", "description"],
                        "properties": {
                            "severity": {
                                "type": "string",
                                "enum": ["critical", "high", "medium", "low", "info"],
                            },
                            "description": {"type": "string"},
                            "current_value": {"type": "string"},
                            "suggested_value": {"type": "string"},
                        },
                    },
                },
                "data_source_issues": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["severity", "description"],
                        "properties": {
                            "severity": {
                                "type": "string",
                                "enum": ["critical", "high", "medium", "low", "info"],
                            },
                            "description": {"type": "string"},
                            "suggested_fix": {"type": "string"},
                        },
                    },
                },
                "missing_documentation": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "undocumented_fields": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "severity_issues": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "summary": {"type": "string"},
            },
        }

        logger.info("[%s] Calling LLM for consistency check", self.name)

        try:
            result = self.llm.call(
                "step03_consistency_check",
                context_vars,
                response_schema,
            )
        except Exception as exc:  # noqa: BLE001
            raise StepError(f"LLM call failed in {self.name}: {exc}") from exc

        # Normalise: ensure list fields are always lists
        for list_key in (
            "readme_vs_spl_issues",
            "mitre_issues",
            "data_source_issues",
            "missing_documentation",
            "undocumented_fields",
            "severity_issues",
        ):
            if list_key not in result:
                result[list_key] = []

        # Derive total issue count for convenience
        result["total_issue_count"] = sum(
            len(result.get(k, []))
            for k in (
                "readme_vs_spl_issues",
                "mitre_issues",
                "data_source_issues",
                "severity_issues",
            )
        )

        logger.info(
            "[%s] Consistency check complete. is_consistent=%s, total_issues=%d",
            self.name,
            result.get("is_consistent"),
            result["total_issue_count"],
        )

        self._store_output(result)
        return result
