"""
Step 04 — README Rewrite

Uses the LLM to produce a corrected, complete README based on all prior
analysis.  Also exposes an apply() method that writes the new README back
to the use-case directory on disk.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

from app.models.uc_context import UCContext
from app.steps.base_step import BaseStep, StepError

logger = logging.getLogger(__name__)


class Step04ReadmeRewrite(BaseStep):
    """Rewrite the README using findings from Steps 01-03."""

    name = "Step04ReadmeRewrite"
    step_number = 4

    def __init__(self, context: UCContext) -> None:
        super().__init__(context)

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """
        Ask the LLM to produce a corrected README for the use case.

        Depends on Steps 01, 02, and 03.

        Returns
        -------
        dict with keys:
            rewritten_readme    – full Markdown string of the corrected README
            changes_made        – list of dicts describing each change:
                                  {section, change_type, description}
            change_count        – integer count of changes
            is_major_rewrite    – bool; True if structural sections were added
                                  or removed (not just text corrections)
            preserved_sections  – list of section headings kept verbatim
        """
        step1 = self.get_prior_output(1)
        step2 = self.get_prior_output(2)
        step3 = self.get_prior_output(3)

        if not step1:
            raise StepError("Step 01 output is required but was not found.")
        if not step2:
            raise StepError("Step 02 output is required but was not found.")
        if not step3:
            raise StepError("Step 03 output is required but was not found.")

        settings: dict[str, Any] = self.context.settings or {}

        context_vars = {
            "use_case_id": self.context.use_case_id,
            "use_case_name": self.context.use_case_name,
            "spl_raw": self.context.spl_raw,
            "readme_text": self.context.readme_text,
            # Settings metadata
            "mitre_settings": settings.get("mitre", {}),
            "severity": settings.get("severity", ""),
            "data_models_settings": settings.get("data_models", []),
            "thresholds": settings.get("thresholds", {}),
            "schedule": settings.get("schedule", {}),
            "tags": settings.get("tags", []),
            # Step 01
            "segments": step1.get("segments", []),
            "final_field_names": step1.get("final_field_names", []),
            "all_field_names": step1.get("all_field_names", []),
            "lineage_warnings": step1.get("warnings", []),
            # Step 02
            "overall_summary": step2.get("overall_summary", ""),
            "data_model_used": step2.get("data_model", ""),
            "key_fields": step2.get("key_fields", []),
            "detection_mechanism": step2.get("detection_mechanism", ""),
            "segment_explanations": step2.get("segment_explanations", []),
            # Step 03
            "readme_vs_spl_issues": step3.get("readme_vs_spl_issues", []),
            "mitre_issues": step3.get("mitre_issues", []),
            "data_source_issues": step3.get("data_source_issues", []),
            "missing_documentation": step3.get("missing_documentation", []),
            "undocumented_fields": step3.get("undocumented_fields", []),
            "severity_issues": step3.get("severity_issues", []),
            "consistency_summary": step3.get("summary", ""),
        }

        response_schema = {
            "type": "object",
            "required": [
                "rewritten_readme",
                "changes_made",
                "change_count",
                "is_major_rewrite",
                "preserved_sections",
            ],
            "properties": {
                "rewritten_readme": {"type": "string"},
                "changes_made": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["section", "change_type", "description"],
                        "properties": {
                            "section": {"type": "string"},
                            "change_type": {
                                "type": "string",
                                "enum": [
                                    "correction",
                                    "addition",
                                    "removal",
                                    "restructure",
                                    "clarification",
                                ],
                            },
                            "description": {"type": "string"},
                        },
                    },
                },
                "change_count": {"type": "integer"},
                "is_major_rewrite": {"type": "boolean"},
                "preserved_sections": {
                    "type": "array",
                    "items": {"type": "string"},
                },
            },
        }

        logger.info("[%s] Calling LLM for README rewrite", self.name)

        try:
            result = self.llm.call(
                "step04_readme_rewrite",
                context_vars,
                response_schema,
            )
        except Exception as exc:  # noqa: BLE001
            raise StepError(f"LLM call failed in {self.name}: {exc}") from exc

        if "rewritten_readme" not in result or not result["rewritten_readme"]:
            raise StepError("LLM did not return a rewritten_readme.")

        # Normalise optional list fields
        for list_key in ("changes_made", "preserved_sections"):
            if list_key not in result:
                result[list_key] = []

        # Ensure change_count is accurate (LLM might miscalculate)
        result["change_count"] = len(result["changes_made"])

        logger.info(
            "[%s] README rewrite complete. %d changes, major_rewrite=%s",
            self.name,
            result["change_count"],
            result.get("is_major_rewrite"),
        )

        self._store_output(result)
        return result

    # ------------------------------------------------------------------
    # Apply helper — writes rewritten README to disk
    # ------------------------------------------------------------------

    def apply(self, output: dict[str, Any] | None = None, backup: bool = True) -> Path:
        """
        Write the rewritten README to the use-case directory.

        Parameters
        ----------
        output:
            The dict returned by run().  If None, the stored step output is
            used (i.e. run() must have been called first).
        backup:
            When True (default) the original README is copied to
            README.md.bak before overwriting.

        Returns
        -------
        Path
            The absolute path to the written README file.

        Raises
        ------
        StepError
            If no rewritten README text is available or the target directory
            cannot be determined.
        """
        if output is None:
            output = self.get_prior_output(self.step_number)

        rewritten: str = output.get("rewritten_readme", "")
        if not rewritten.strip():
            raise StepError(
                "No rewritten README text found. Call run() before apply()."
            )

        # Determine target path from context
        uc_dir: Path | None = getattr(self.context, "uc_directory", None)
        if uc_dir is None:
            raise StepError(
                "UCContext.uc_directory is not set; cannot write README to disk."
            )

        uc_dir = Path(uc_dir)
        if not uc_dir.is_dir():
            raise StepError(f"Use-case directory does not exist: {uc_dir}")

        readme_path = uc_dir / "README.md"

        # Optionally back up the original
        if backup and readme_path.exists():
            backup_path = uc_dir / "README.md.bak"
            backup_path.write_text(readme_path.read_text(encoding="utf-8"), encoding="utf-8")
            logger.info("[%s] Backed up original README to %s", self.name, backup_path)

        readme_path.write_text(rewritten, encoding="utf-8")
        logger.info("[%s] Written rewritten README to %s", self.name, readme_path)

        return readme_path
