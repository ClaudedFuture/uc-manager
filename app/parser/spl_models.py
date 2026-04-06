"""
Data models for SPL parsing and field lineage tracking.
"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class FieldInfo:
    """
    Represents a single field in the SPL pipeline at a given stage.

    Attributes:
        name: The field name as it appears at this stage of the pipeline.
        source: How the field originated — e.g. 'input', 'eval', 'rename',
                'rex', 'lookup', 'stats', 'tstats'.
        original_name: The name before a rename operation (populated only
                       for renamed fields).
        expression: The expression that produced this field, when applicable
                    (e.g. the eval formula or rex pattern).
        is_internal: True for Splunk internal fields (_raw, _time, etc.) that
                     are implicitly present but not usually surfaced.
    """
    name: str
    source: str
    original_name: Optional[str] = None
    expression: Optional[str] = None
    is_internal: bool = False

    def __repr__(self) -> str:  # pragma: no cover
        parts = [f"name={self.name!r}", f"source={self.source!r}"]
        if self.original_name:
            parts.append(f"original_name={self.original_name!r}")
        if self.expression:
            parts.append(f"expression={self.expression!r}")
        if self.is_internal:
            parts.append("is_internal=True")
        return f"FieldInfo({', '.join(parts)})"


@dataclass
class SPLSegment:
    """
    Represents one pipe-delimited command segment in an SPL query.

    Attributes:
        command: The SPL command name (lower-cased), e.g. 'tstats', 'eval'.
        raw_text: The full, original text of this segment including the
                  command keyword.
        position: Zero-based index of this segment in the pipeline.
        fields_in: Snapshot of the field set entering this command.
        fields_out: Snapshot of the field set leaving this command.
    """
    command: str
    raw_text: str
    position: int
    fields_in: dict[str, FieldInfo] = field(default_factory=dict)
    fields_out: dict[str, FieldInfo] = field(default_factory=dict)

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"SPLSegment(pos={self.position}, command={self.command!r}, "
            f"in={list(self.fields_in)}, out={list(self.fields_out)})"
        )


@dataclass
class LineageReport:
    """
    Top-level result produced by the SPL field-lineage analyser.

    Attributes:
        original_query: The raw SPL string that was analysed.
        segments: Ordered list of SPLSegment objects — one per pipe stage.
        final_fields: The field set present at the very end of the pipeline,
                      keyed by field name.
        all_fields_seen: Every field name encountered anywhere in the pipeline
                         (union across all stages), keyed by field name.
        warnings: Human-readable warnings generated during analysis (e.g.
                  references to fields that have not been defined yet).
    """
    original_query: str
    segments: list[SPLSegment] = field(default_factory=list)
    final_fields: dict[str, FieldInfo] = field(default_factory=dict)
    all_fields_seen: dict[str, FieldInfo] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    # ------------------------------------------------------------------
    # Convenience helpers
    # ------------------------------------------------------------------

    def get_field_origin(self, field_name: str) -> Optional[FieldInfo]:
        """Return the FieldInfo for *field_name* from all_fields_seen, or None."""
        return self.all_fields_seen.get(field_name)

    def fields_introduced_by(self, command: str) -> list[FieldInfo]:
        """Return all fields whose *source* matches *command* (case-insensitive)."""
        cmd = command.lower()
        return [fi for fi in self.all_fields_seen.values() if fi.source.lower() == cmd]

    def __repr__(self) -> str:  # pragma: no cover
        return (
            f"LineageReport(segments={len(self.segments)}, "
            f"final_fields={list(self.final_fields)}, "
            f"warnings={self.warnings})"
        )
