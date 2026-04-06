"""
Field lineage tracker for SPL queries.

FieldLineageTracker orchestrates the full analysis pipeline:
1. Parse the raw SPL string into SPLSegment objects (via SPLParser).
2. Walk each segment in order, applying the appropriate command handler
   (from COMMAND_DISPATCH) to evolve the field state.
3. Collect every field ever seen across all stages.
4. Return a LineageReport summarising the full lineage.
"""

from __future__ import annotations

import copy
from typing import Optional

from .spl_models import FieldInfo, SPLSegment, LineageReport
from .spl_parser import SPLParser
from .segment_handlers import COMMAND_DISPATCH, HandlerFn, handle_search


# ---------------------------------------------------------------------------
# Internal Splunk fields that are always implicitly present
# ---------------------------------------------------------------------------

INTERNAL_FIELDS: dict[str, FieldInfo] = {
    "_raw": FieldInfo(name="_raw", source="splunk_internal", is_internal=True),
    "_time": FieldInfo(name="_time", source="splunk_internal", is_internal=True),
    "_indextime": FieldInfo(name="_indextime", source="splunk_internal", is_internal=True),
    "_cd": FieldInfo(name="_cd", source="splunk_internal", is_internal=True),
    "_bkt": FieldInfo(name="_bkt", source="splunk_internal", is_internal=True),
    "_si": FieldInfo(name="_si", source="splunk_internal", is_internal=True),
    "host": FieldInfo(name="host", source="splunk_internal", is_internal=True),
    "source": FieldInfo(name="source", source="splunk_internal", is_internal=True),
    "sourcetype": FieldInfo(name="sourcetype", source="splunk_internal", is_internal=True),
    "index": FieldInfo(name="index", source="splunk_internal", is_internal=True),
    "linecount": FieldInfo(name="linecount", source="splunk_internal", is_internal=True),
    "punct": FieldInfo(name="punct", source="splunk_internal", is_internal=True),
    "splunk_server": FieldInfo(name="splunk_server", source="splunk_internal", is_internal=True),
    "splunk_server_group": FieldInfo(
        name="splunk_server_group", source="splunk_internal", is_internal=True
    ),
    "tag": FieldInfo(name="tag", source="splunk_internal", is_internal=True),
    "eventtype": FieldInfo(name="eventtype", source="splunk_internal", is_internal=True),
}


class FieldLineageTracker:
    """
    Analyse the field lineage of an SPL query.

    Parameters
    ----------
    case_sensitive_fields:
        Passed through to SPLParser.  When False (default) all field names
        are normalised to lower-case.
    include_internal_fields:
        When True (default) the initial field state is seeded with
        INTERNAL_FIELDS so that references to ``_time``, ``host``, etc. do
        not generate spurious "undefined field" warnings.
    """

    def __init__(
        self,
        *,
        case_sensitive_fields: bool = False,
        include_internal_fields: bool = True,
    ) -> None:
        self.parser = SPLParser(case_sensitive_fields=case_sensitive_fields)
        self.include_internal_fields = include_internal_fields

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def analyze(self, query: str) -> LineageReport:
        """
        Analyse *query* and return a populated LineageReport.

        Steps
        -----
        1. Parse the query into segments.
        2. Seed the initial field state with internal fields (if enabled).
        3. For each segment, snapshot fields_in, dispatch the handler,
           snapshot fields_out, and accumulate all_fields_seen.
        4. Build and return the LineageReport.
        """
        warnings: list[str] = []
        segments = self.parser.parse(query)

        # Seed initial field state
        current_fields: dict[str, FieldInfo] = build_schema_field_state(
            include_internal=self.include_internal_fields
        )

        all_fields_seen: dict[str, FieldInfo] = {}
        # Include initial internal fields in seen set
        all_fields_seen.update(copy.deepcopy(current_fields))

        for segment in segments:
            # Snapshot before processing
            segment.fields_in = copy.deepcopy(current_fields)

            # Dispatch to the appropriate handler
            handler: HandlerFn = COMMAND_DISPATCH.get(segment.command, handle_search)
            handler(segment, current_fields, self.parser, warnings)

            # Snapshot after processing
            segment.fields_out = copy.deepcopy(current_fields)

            # Accumulate every field that has ever appeared
            for fname, fi in current_fields.items():
                if fname not in all_fields_seen:
                    all_fields_seen[fname] = fi

        report = LineageReport(
            original_query=query,
            segments=segments,
            final_fields=copy.deepcopy(current_fields),
            all_fields_seen=all_fields_seen,
            warnings=warnings,
        )
        return report

    # ------------------------------------------------------------------
    # Convenience wrappers
    # ------------------------------------------------------------------

    def get_final_fields(self, query: str) -> dict[str, FieldInfo]:
        """Return only the final field set after full pipeline execution."""
        return self.analyze(query).final_fields

    def get_warnings(self, query: str) -> list[str]:
        """Return the list of warnings produced during analysis."""
        return self.analyze(query).warnings


# ---------------------------------------------------------------------------
# Module-level helper
# ---------------------------------------------------------------------------

def build_schema_field_state(
    *,
    include_internal: bool = True,
    extra_fields: Optional[dict[str, FieldInfo]] = None,
) -> dict[str, FieldInfo]:
    """
    Build an initial field-state dictionary.

    Parameters
    ----------
    include_internal:
        Seed the dictionary with the standard Splunk INTERNAL_FIELDS.
    extra_fields:
        Additional FieldInfo entries to merge in (e.g. schema-derived fields
        from a data model).  Values here override INTERNAL_FIELDS on name
        collision.

    Returns
    -------
    A fresh dict suitable for passing as the initial *fields* state to a
    sequence of segment handlers.
    """
    state: dict[str, FieldInfo] = {}

    if include_internal:
        for name, fi in INTERNAL_FIELDS.items():
            state[name] = FieldInfo(
                name=fi.name,
                source=fi.source,
                original_name=fi.original_name,
                expression=fi.expression,
                is_internal=fi.is_internal,
            )

    if extra_fields:
        for name, fi in extra_fields.items():
            state[name] = FieldInfo(
                name=fi.name,
                source=fi.source,
                original_name=fi.original_name,
                expression=fi.expression,
                is_internal=fi.is_internal,
            )

    return state
