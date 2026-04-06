"""
Step 01 — SPL Field Analysis

Parses the raw SPL query and runs field-lineage tracking.  No LLM is
involved; this is pure static analysis.  The resulting LineageReport is
serialised to a plain dict so it can be stored on the context and used
by later steps.
"""

from __future__ import annotations

import logging
from typing import Any

from app.models.uc_context import UCContext
from app.parser.field_tracker import FieldLineageTracker
from app.parser.spl_parser import SPLParser
from app.steps.base_step import BaseStep, StepError

logger = logging.getLogger(__name__)


class Step01FieldAnalysis(BaseStep):
    """Parse the SPL query and produce a field-lineage report."""

    name = "Step01FieldAnalysis"
    step_number = 1

    def __init__(self, context: UCContext) -> None:
        super().__init__(context)
        self._parser = SPLParser()
        self._tracker = FieldLineageTracker()

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """
        Parse the SPL stored on the context and run field-lineage analysis.

        Returns
        -------
        dict with keys:
            segments        – list of dicts, one per pipe stage
            final_fields    – list of field names present at pipeline end
            all_fields_seen – list of all field names encountered
            warnings        – list of warning strings from the tracker
            segment_count   – integer count of pipeline stages
        """
        spl_raw: str = self.context.spl_raw
        if not spl_raw or not spl_raw.strip():
            raise StepError("UCContext.spl_raw is empty; cannot run field analysis.")

        logger.info("[%s] Parsing SPL (%d chars)", self.name, len(spl_raw))

        # split_into_segments returns list[tuple[int, str, str, str]]
        # (position, command, raw_text, normalised_text)
        try:
            segments_raw = self._parser.split_into_segments(spl_raw)
        except Exception as exc:  # noqa: BLE001
            raise StepError(f"SPL parsing failed: {exc}") from exc

        logger.debug("[%s] Found %d pipeline segment(s)", self.name, len(segments_raw))

        # Run lineage tracking (tracker re-parses internally from the raw string)
        try:
            report = self._tracker.analyze(spl_raw)
        except Exception as exc:  # noqa: BLE001
            raise StepError(f"Field-lineage analysis failed: {exc}") from exc

        # ------------------------------------------------------------------
        # Serialise the report into a plain dict for storage / downstream use
        # ------------------------------------------------------------------

        segments_out: list[dict[str, Any]] = []
        for seg in report.segments:
            segments_out.append(
                {
                    "position": seg.position,
                    "command": seg.command,
                    "raw_text": seg.raw_text,
                    "fields_in": list(seg.fields_in.keys()),
                    "fields_out": list(seg.fields_out.keys()),
                    "fields_introduced": [
                        name
                        for name in seg.fields_out
                        if name not in seg.fields_in
                    ],
                    "fields_dropped": [
                        name
                        for name in seg.fields_in
                        if name not in seg.fields_out
                    ],
                }
            )

        # Build a richer field-details list for final fields
        final_fields_detail: list[dict[str, Any]] = []
        for fname, finfo in report.final_fields.items():
            entry: dict[str, Any] = {
                "name": fname,
                "source": finfo.source,
                "is_internal": finfo.is_internal,
            }
            if finfo.original_name:
                entry["original_name"] = finfo.original_name
            if finfo.expression:
                entry["expression"] = finfo.expression
            final_fields_detail.append(entry)

        all_fields_detail: list[dict[str, Any]] = []
        for fname, finfo in report.all_fields_seen.items():
            entry = {
                "name": fname,
                "source": finfo.source,
                "is_internal": finfo.is_internal,
            }
            if finfo.original_name:
                entry["original_name"] = finfo.original_name
            if finfo.expression:
                entry["expression"] = finfo.expression
            all_fields_detail.append(entry)

        output: dict[str, Any] = {
            "segments": segments_out,
            "segment_count": len(segments_out),
            "final_fields": final_fields_detail,
            "final_field_names": sorted(report.final_fields.keys()),
            "all_fields_seen": all_fields_detail,
            "all_field_names": sorted(report.all_fields_seen.keys()),
            "warnings": list(report.warnings),
            "warning_count": len(report.warnings),
        }

        logger.info(
            "[%s] Completed: %d segments, %d final fields, %d warnings",
            self.name,
            output["segment_count"],
            len(output["final_fields"]),
            output["warning_count"],
        )

        self._store_output(output)
        return output
