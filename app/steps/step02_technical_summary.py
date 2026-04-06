"""
Step 02 — Technical Summary

Asks the LLM to produce a segment-by-segment plain-English explanation of
what the SPL query does, enriched with field-lineage context from Step 01.
"""

from __future__ import annotations

import logging
from typing import Any

from app.models.uc_context import UCContext
from app.steps.base_step import BaseStep, StepError

logger = logging.getLogger(__name__)


class Step02TechnicalSummary(BaseStep):
    """Generate a human-readable, segment-by-segment technical summary of the SPL."""

    name = "Step02TechnicalSummary"
    step_number = 2

    def __init__(self, context: UCContext) -> None:
        super().__init__(context)

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """
        Produce a technical summary via LLM.

        Depends on Step 01 output.

        Returns
        -------
        dict with keys:
            overall_summary     – one-paragraph plain-English summary of the query
            segment_explanations – list of dicts, one per pipeline segment:
                                   {position, command, explanation}
            data_model          – the primary Splunk data model(s) used
            key_fields          – list of fields central to the detection logic
            detection_mechanism – short description of the detection technique
        """
        step1 = self.get_prior_output(1)
        if not step1:
            raise StepError("Step 01 output is required but was not found.")

        context_vars = {
            "use_case_id": self.context.use_case_id,
            "use_case_name": self.context.use_case_name,
            "spl_raw": self.context.spl_raw,
            "readme_text": self.context.readme_text,
            "segments": step1.get("segments", []),
            "final_field_names": step1.get("final_field_names", []),
            "all_field_names": step1.get("all_field_names", []),
            "warnings": step1.get("warnings", []),
            "segment_count": step1.get("segment_count", 0),
        }

        response_schema = {
            "type": "object",
            "required": [
                "overall_summary",
                "segment_explanations",
                "data_model",
                "key_fields",
                "detection_mechanism",
            ],
            "properties": {
                "overall_summary": {"type": "string"},
                "segment_explanations": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["position", "command", "explanation"],
                        "properties": {
                            "position": {"type": "integer"},
                            "command": {"type": "string"},
                            "explanation": {"type": "string"},
                        },
                    },
                },
                "data_model": {"type": "string"},
                "key_fields": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "detection_mechanism": {"type": "string"},
            },
        }

        logger.info("[%s] Calling LLM for technical summary", self.name)

        try:
            result = self.llm.call(
                "step02_technical_summary",
                context_vars,
                response_schema,
            )
        except Exception as exc:  # noqa: BLE001
            raise StepError(f"LLM call failed in {self.name}: {exc}") from exc

        # Validate that required keys are present
        for required_key in ("overall_summary", "segment_explanations", "detection_mechanism"):
            if required_key not in result:
                raise StepError(
                    f"LLM response for {self.name} missing required key '{required_key}'. "
                    f"Got keys: {list(result.keys())}"
                )

        logger.info(
            "[%s] Summary generated: %d segment explanations",
            self.name,
            len(result.get("segment_explanations", [])),
        )

        self._store_output(result)
        return result
