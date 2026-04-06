"""
Typed dataclasses for step output structures.

These are optional typed wrappers around the plain dicts stored in
UCContext.step_outputs.  Steps return plain dicts; these classes are
provided for type-checked access in tests and in the runner.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class Step01Output:
    segments: list[dict[str, Any]] = field(default_factory=list)
    segment_count: int = 0
    final_fields: list[dict[str, Any]] = field(default_factory=list)
    final_field_names: list[str] = field(default_factory=list)
    all_fields_seen: list[dict[str, Any]] = field(default_factory=list)
    all_field_names: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    warning_count: int = 0

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Step01Output":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


@dataclass
class Step06Output:
    dimensions: dict[str, Any] = field(default_factory=dict)
    overall_score: float = 0.0
    grade: str = "F"
    summary: str = ""

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Step06Output":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


@dataclass
class Step07Suggestion:
    id: str = ""
    priority: str = "medium"
    category: str = ""
    title: str = ""
    proposed_spl_snippet: str = ""
    affected_segment_index: int = -1
    rationale: str = ""
    risk: str = "low"
    test_strategy: str = ""


@dataclass
class Step07Output:
    suggestions: list[dict[str, Any]] = field(default_factory=list)
    estimated_score_impact: Optional[str] = None

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Step07Output":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


@dataclass
class Step08TestResult:
    suggestion_id: str = ""
    suggestion_title: str = ""
    affected_segment_index: int = -1
    status: str = "error"  # pass | fail | error
    sid: Optional[str] = None
    result_count: int = 0
    run_duration_seconds: Optional[float] = None
    messages: list[Any] = field(default_factory=list)
    sample_rows: list[dict[str, Any]] = field(default_factory=list)
    reconstructed_spl: str = ""
    error: Optional[str] = None


@dataclass
class Step08Output:
    baseline_sid: Optional[str] = None
    test_results: list[dict[str, Any]] = field(default_factory=list)
    tested_count: int = 0
    passed_count: int = 0
    error_count: int = 0

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Step08Output":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})


@dataclass
class Step09Output:
    patches_applied: int = 0
    backup_path: Optional[str] = None
    new_spl: str = ""
    old_version: str = "1.0.0"
    new_version: str = "1.0.0"
    change_manifest: list[dict[str, Any]] = field(default_factory=list)
    skipped_count: int = 0

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Step09Output":
        return cls(**{k: d[k] for k in cls.__dataclass_fields__ if k in d})
