"""
Segment handlers for SPL commands.

Each handler receives:
    segment   -- SPLSegment being processed
    fields    -- dict[str, FieldInfo]  current field state (mutable, in-place)
    parser    -- SPLParser instance (for normalise() and tokenize_args())
    warnings  -- list[str]  append human-readable warnings here

Each handler updates *fields* in place and returns None.

The module also exports COMMAND_DISPATCH, a dict mapping lower-cased command
names to their handler callables.
"""

from __future__ import annotations

import re
from typing import Callable

from .spl_models import FieldInfo, SPLSegment
from .spl_parser import SPLParser


# ---------------------------------------------------------------------------
# Type alias
# ---------------------------------------------------------------------------

HandlerFn = Callable[
    [SPLSegment, dict[str, FieldInfo], SPLParser, list[str]],
    None,
]


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _make_field(
    name: str,
    source: str,
    *,
    original_name: str | None = None,
    expression: str | None = None,
    is_internal: bool = False,
) -> FieldInfo:
    return FieldInfo(
        name=name,
        source=source,
        original_name=original_name,
        expression=expression,
        is_internal=is_internal,
    )


def _warn_undefined(
    field_name: str,
    command: str,
    fields: dict[str, FieldInfo],
    warnings: list[str],
) -> None:
    if field_name not in fields:
        warnings.append(
            f"[{command}] References field '{field_name}' which is not "
            f"defined at this point in the pipeline."
        )


def _extract_by_clause(text: str) -> list[str]:
    """Return field names listed after a BY keyword, or []."""
    match = re.search(r"\bby\s+(.+)$", text, re.IGNORECASE)
    if not match:
        return []
    raw = match.group(1)
    # Remove anything after a pipe or bracket (subsearch guard)
    raw = re.split(r"[|\[]", raw)[0]
    parts = re.split(r"[,\s]+", raw.strip())
    return [p.strip() for p in parts if p.strip()]


def _parse_field_list(text: str, parser: SPLParser) -> list[str]:
    """
    Parse a comma-and/or-whitespace-separated list of field names.
    Handles quoted names and ignores empty tokens.
    """
    # Split on commas and whitespace sequences
    raw_parts = re.split(r"[,\s]+", text.strip())
    result: list[str] = []
    for part in raw_parts:
        part = part.strip()
        if not part:
            continue
        result.append(parser.normalise(part))
    return result


# ---------------------------------------------------------------------------
# Handler: tstats
# ---------------------------------------------------------------------------

def handle_tstats(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    tstats [prestats] <stats-func>(<field>) [AS <alias>] … [BY <field> …]
           [WHERE …] [GROUPBY <field> …]

    tstats produces an entirely new result set; it replaces the field state
    with only the output fields it defines.
    """
    fields.clear()
    text = segment.raw_text

    # --- collect AS aliases and function output fields ---
    # Pattern: func(field) [AS alias]
    for m in re.finditer(
        r"""(?xi)
            (\w+)           # function name
            \s*\(\s*
            ([^\)]+?)       # field argument(s)
            \s*\)
            (?:\s+AS\s+(\S+))?   # optional alias
        """,
        text,
        re.IGNORECASE | re.VERBOSE,
    ):
        func_name = m.group(1).lower()
        # Skip non-aggregation words like tstats/where/by themselves
        if func_name in ("tstats", "where", "by", "groupby", "prestats"):
            continue
        raw_arg = m.group(2).strip()
        alias = m.group(3)
        if alias:
            out_name = parser.normalise(alias)
        else:
            # default output name mirrors the argument field
            out_name = parser.normalise(raw_arg.split(".")[-1])
        fields[out_name] = _make_field(
            out_name,
            source="tstats",
            expression=f"{func_name}({raw_arg})",
        )

    # --- BY / GROUPBY fields ---
    for kw in ("groupby", "by"):
        m = re.search(rf"\b{kw}\s+(.+?)(?=\bwhere\b|\bspanmap\b|$)", text, re.IGNORECASE)
        if m:
            for fname in _extract_by_clause(f"by {m.group(1)}"):
                norm = parser.normalise(fname)
                # strip index-prefix (e.g. "index.field" → "field")
                short = norm.split(".")[-1]
                if short and short not in fields:
                    fields[short] = _make_field(short, source="tstats")

    # If tstats produced nothing recognisable, at minimum add _time and count
    if not fields:
        for fallback in ("_time", "count"):
            fields[fallback] = _make_field(fallback, source="tstats", is_internal=(fallback == "_time"))


# ---------------------------------------------------------------------------
# Handler: stats
# ---------------------------------------------------------------------------

def handle_stats(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    stats <func>(<field>) [AS <alias>] … [BY <field> …]

    Like tstats, stats replaces the field set with only the output fields.
    """
    text = segment.raw_text
    new_fields: dict[str, FieldInfo] = {}

    # Aggregation functions with field arguments
    for m in re.finditer(
        r"""(?xi)
            (\w+)           # function name
            \s*\(\s*
            ([^)]*?)        # arguments (may be empty for count())
            \s*\)
            (?:\s+AS\s+(\S+))?
        """,
        text,
        re.IGNORECASE | re.VERBOSE,
    ):
        func_name = m.group(1).lower()
        if func_name in ("stats", "by", "where", "if"):
            continue
        raw_arg = m.group(2).strip()
        alias = m.group(3)
        if alias:
            out_name = parser.normalise(alias)
        elif raw_arg:
            out_name = parser.normalise(raw_arg.split()[-1])
        else:
            out_name = func_name  # e.g. count()
        new_fields[out_name] = _make_field(
            out_name,
            source="stats",
            expression=f"{func_name}({raw_arg})" if raw_arg else f"{func_name}()",
        )

    # BY fields — these pass through from input
    by_fields = _extract_by_clause(text)
    for fname in by_fields:
        norm = parser.normalise(fname)
        if norm:
            _warn_undefined(norm, "stats", fields, warnings)
            fi = fields.get(norm)
            if fi:
                new_fields[norm] = FieldInfo(
                    name=norm,
                    source=fi.source,
                    original_name=fi.original_name,
                    expression=fi.expression,
                    is_internal=fi.is_internal,
                )
            else:
                new_fields[norm] = _make_field(norm, source="stats")

    fields.clear()
    fields.update(new_fields)


# ---------------------------------------------------------------------------
# Handler: eval
# ---------------------------------------------------------------------------

def handle_eval(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    eval <field>=<expression> [, <field>=<expression> …]

    Adds or overwrites each assigned field; all other fields are preserved.
    """
    text = segment.raw_text

    # Strip leading 'eval' keyword
    body = re.sub(r"^\s*eval\s+", "", text, flags=re.IGNORECASE).strip()

    # Split on top-level commas to handle multiple assignments
    assignments = _split_top_level_commas(body)

    for assignment in assignments:
        eq_pos = assignment.find("=")
        if eq_pos == -1:
            warnings.append(f"[eval] Cannot parse assignment: {assignment!r}")
            continue
        lhs = assignment[:eq_pos].strip()
        rhs = assignment[eq_pos + 1:].strip()
        fname = parser.normalise(lhs)
        if not fname:
            continue

        # Extract field references from RHS for warning purposes
        _check_field_refs_in_expression(rhs, "eval", fields, warnings, parser)

        fields[fname] = _make_field(fname, source="eval", expression=rhs)


def _split_top_level_commas(text: str) -> list[str]:
    """Split *text* on commas that are not inside parentheses or quotes."""
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    in_dq = False
    in_sq = False
    for ch in text:
        if ch == '"' and not in_sq:
            in_dq = not in_dq
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == "(" and not in_dq and not in_sq:
            depth += 1
        elif ch == ")" and not in_dq and not in_sq:
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0 and not in_dq and not in_sq:
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(ch)
    last = "".join(current).strip()
    if last:
        parts.append(last)
    return parts


def _check_field_refs_in_expression(
    expr: str,
    command: str,
    fields: dict[str, FieldInfo],
    warnings: list[str],
    parser: SPLParser,
) -> None:
    """
    Heuristically extract bare identifiers from *expr* and warn if any
    look like field references that are not yet defined.

    We skip:
    * string literals
    * numeric literals
    * known SPL function names
    * keywords (if, case, true, false, null, like, in, and, or, not, …)
    """
    EVAL_KEYWORDS = frozenset(
        {
            "if", "case", "coalesce", "isnull", "isnotnull", "isnumber",
            "isstring", "true", "false", "null", "like", "in", "and", "or",
            "not", "match", "replace", "substr", "len", "lower", "upper",
            "trim", "ltrim", "rtrim", "split", "mvindex", "mvcount",
            "mvjoin", "mvappend", "mvfilter", "mvdedup", "mvsort",
            "strftime", "strptime", "now", "time", "relative_time",
            "round", "floor", "ceiling", "abs", "sqrt", "exp", "log",
            "pow", "pi", "exact", "tonumber", "tostring", "urldecode",
            "urlencode", "cidrmatch", "searchmatch", "typeof", "isbool",
        }
    )
    # Remove string literals before scanning
    cleaned = re.sub(r'"[^"]*"', " ", expr)
    cleaned = re.sub(r"'[^']*'", " ", cleaned)
    for token in re.findall(r"[A-Za-z_][A-Za-z0-9_.]*", cleaned):
        if token.lower() in EVAL_KEYWORDS:
            continue
        if re.fullmatch(r"\d+(\.\d+)?", token):
            continue
        norm = parser.normalise(token)
        _warn_undefined(norm, command, fields, warnings)


# ---------------------------------------------------------------------------
# Handler: rename
# ---------------------------------------------------------------------------

def handle_rename(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    rename <old> AS <new> [, <old> AS <new> …]

    Replaces old field names with new ones.  Wildcards (*) in names are
    partially supported: a wildcard rename is recorded but not expanded.
    """
    text = segment.raw_text
    body = re.sub(r"^\s*rename\s+", "", text, flags=re.IGNORECASE).strip()

    # Each rename clause: <old> AS <new>
    for m in re.finditer(
        r"""(?xi)
            ([^\s,]+)           # old name (may contain *)
            \s+AS\s+
            ([^\s,]+)           # new name (may contain *)
        """,
        body,
        re.IGNORECASE,
    ):
        old_raw, new_raw = m.group(1), m.group(2)
        old_name = parser.normalise(old_raw)
        new_name = parser.normalise(new_raw)

        if "*" in old_name or "*" in new_name:
            # Wildcard rename — record a placeholder
            warnings.append(
                f"[rename] Wildcard rename '{old_name}' AS '{new_name}' "
                f"cannot be fully resolved statically."
            )
            continue

        _warn_undefined(old_name, "rename", fields, warnings)

        fi = fields.pop(old_name, None)
        if fi is not None:
            fields[new_name] = _make_field(
                new_name,
                source="rename",
                original_name=old_name,
                expression=fi.expression,
            )
        else:
            fields[new_name] = _make_field(
                new_name,
                source="rename",
                original_name=old_name,
            )


# ---------------------------------------------------------------------------
# Handler: where
# ---------------------------------------------------------------------------

def handle_where(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    where <boolean-expression>

    Does not change the field set, but warns about undefined field references.
    """
    text = segment.raw_text
    body = re.sub(r"^\s*where\s+", "", text, flags=re.IGNORECASE).strip()
    _check_field_refs_in_expression(body, "where", fields, warnings, parser)


# ---------------------------------------------------------------------------
# Handler: table
# ---------------------------------------------------------------------------

def handle_table(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    table <field> [<field> …]

    Retains only the listed fields in the specified order.
    """
    text = segment.raw_text
    body = re.sub(r"^\s*table\s+", "", text, flags=re.IGNORECASE).strip()
    requested = _parse_field_list(body, parser)

    new_fields: dict[str, FieldInfo] = {}
    for fname in requested:
        if not fname:
            continue
        _warn_undefined(fname, "table", fields, warnings)
        fi = fields.get(fname)
        if fi:
            new_fields[fname] = fi
        else:
            new_fields[fname] = _make_field(fname, source="table")

    fields.clear()
    fields.update(new_fields)


# ---------------------------------------------------------------------------
# Handler: fields
# ---------------------------------------------------------------------------

def handle_fields(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    fields [+|-] <field> [<field> …]

    ``fields +`` (or no sign) keeps only the listed fields.
    ``fields -`` removes the listed fields.
    """
    text = segment.raw_text
    body = re.sub(r"^\s*fields\s+", "", text, flags=re.IGNORECASE).strip()

    mode = "keep"
    if body.startswith("+"):
        body = body[1:].strip()
    elif body.startswith("-"):
        mode = "remove"
        body = body[1:].strip()

    listed = _parse_field_list(body, parser)

    if mode == "remove":
        for fname in listed:
            if fname in fields:
                del fields[fname]
            else:
                warnings.append(
                    f"[fields] Attempting to remove field '{fname}' "
                    f"which is not present in the current field set."
                )
    else:
        new_fields: dict[str, FieldInfo] = {}
        for fname in listed:
            _warn_undefined(fname, "fields", fields, warnings)
            fi = fields.get(fname)
            if fi:
                new_fields[fname] = fi
            else:
                new_fields[fname] = _make_field(fname, source="fields")
        fields.clear()
        fields.update(new_fields)


# ---------------------------------------------------------------------------
# Handler: lookup
# ---------------------------------------------------------------------------

def handle_lookup(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    lookup <table> <field> [AS <alias>] [, <field> [AS <alias>] …]
           [OUTPUT | OUTPUTNEW <field> [AS <alias>] …]

    Adds output fields from the lookup table.  Because we cannot inspect the
    lookup table definition at parse time, we record every OUTPUT field we
    can identify syntactically.
    """
    text = segment.raw_text
    # Strip the command keyword and the table name
    body = re.sub(r"^\s*lookup\s+\S+\s+", "", text, flags=re.IGNORECASE).strip()

    # Split on OUTPUT / OUTPUTNEW boundary
    output_match = re.split(r"\bOUTPUT(?:NEW)?\b", body, maxsplit=1, flags=re.IGNORECASE)
    input_part = output_match[0]
    output_part = output_match[1] if len(output_match) > 1 else ""

    # Process input (join) fields
    for m in re.finditer(
        r"([^\s,]+)(?:\s+AS\s+([^\s,]+))?",
        input_part,
        re.IGNORECASE,
    ):
        fname = parser.normalise(m.group(1))
        alias = parser.normalise(m.group(2)) if m.group(2) else None
        if fname.lower() in ("as",):
            continue
        effective = alias if alias else fname
        _warn_undefined(effective, "lookup", fields, warnings)

    # Process output fields — these are *added* to the field set
    if output_part.strip():
        for m in re.finditer(
            r"([^\s,]+)(?:\s+AS\s+([^\s,]+))?",
            output_part,
            re.IGNORECASE,
        ):
            fname = parser.normalise(m.group(1))
            alias = parser.normalise(m.group(2)) if m.group(2) else None
            if fname.lower() in ("as",):
                continue
            out_name = alias if alias else fname
            fields[out_name] = _make_field(out_name, source="lookup")
    else:
        # No explicit OUTPUT clause: lookup adds all table fields implicitly.
        # We cannot enumerate them, so we note it as a warning.
        warnings.append(
            "[lookup] No OUTPUT clause found; output fields cannot be "
            "determined statically."
        )


# ---------------------------------------------------------------------------
# Handler: rex
# ---------------------------------------------------------------------------

def handle_rex(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    rex [field=<field>] "<regex>"
    rex mode=sed "<sed-expression>"

    Extracts named capture groups from the regex and adds them as new fields.
    In sed mode no new fields are produced.
    """
    text = segment.raw_text

    # sed mode — no new fields
    if re.search(r"\bmode\s*=\s*sed\b", text, re.IGNORECASE):
        return

    # Source field
    field_match = re.search(r"\bfield\s*=\s*(\S+)", text, re.IGNORECASE)
    source_field = parser.normalise(field_match.group(1)) if field_match else "_raw"
    _warn_undefined(source_field, "rex", fields, warnings)

    # Extract the regex string (first double-quoted string)
    regex_match = re.search(r'"([^"]*)"', text)
    if not regex_match:
        regex_match = re.search(r"'([^']*)'", text)

    if regex_match:
        pattern = regex_match.group(1)
        # Named capture groups: (?P<name>…) or (?<name>…)
        for cap in re.finditer(r"\(\?P?<([^>]+)>", pattern):
            fname = parser.normalise(cap.group(1))
            fields[fname] = _make_field(
                fname,
                source="rex",
                expression=f"rex field={source_field} \"{pattern}\"",
            )
    else:
        warnings.append("[rex] No quoted regex pattern found in rex command.")


# ---------------------------------------------------------------------------
# Handler: sort
# ---------------------------------------------------------------------------

def handle_sort(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    sort [<limit>] [+|-] <field> [, [+|-] <field> …]

    Does not change the field set; warns about undefined sort fields.
    """
    text = segment.raw_text
    body = re.sub(r"^\s*sort\s+", "", text, flags=re.IGNORECASE).strip()
    # Remove optional numeric limit at start
    body = re.sub(r"^\d+\s*", "", body).strip()
    # Extract field tokens (strip leading +/-)
    for part in re.split(r"[,\s]+", body):
        part = part.strip().lstrip("+-").strip()
        if not part:
            continue
        fname = parser.normalise(part)
        _warn_undefined(fname, "sort", fields, warnings)


# ---------------------------------------------------------------------------
# Handler: head
# ---------------------------------------------------------------------------

def handle_head(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    head [<count>] | head limit=<n>

    Passes all fields through unchanged.  No field-level action required.
    """
    # Nothing to do — field set is unchanged.
    pass


# ---------------------------------------------------------------------------
# Handler: tail
# ---------------------------------------------------------------------------

def handle_tail(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    tail [<count>]

    Passes all fields through unchanged.
    """
    pass


# ---------------------------------------------------------------------------
# Handler: dedup
# ---------------------------------------------------------------------------

def handle_dedup(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    dedup [<n>] <field> [<field> …] [keepevents=<bool>] [keepempty=<bool>]
          [consecutive=<bool>] [sortby [+|-] <field> …]

    Does not change the field set; warns about undefined dedup key fields.
    """
    text = segment.raw_text
    body = re.sub(r"^\s*dedup\s+", "", text, flags=re.IGNORECASE).strip()
    # Remove optional count
    body = re.sub(r"^\d+\s*", "", body).strip()
    # Remove option=value pairs
    body = re.sub(r"\b\w+=\w+", "", body).strip()
    # Remove sortby clause
    body = re.sub(r"\bsortby\b.*$", "", body, flags=re.IGNORECASE).strip()

    for part in re.split(r"[,\s]+", body):
        part = part.strip()
        if not part:
            continue
        fname = parser.normalise(part)
        _warn_undefined(fname, "dedup", fields, warnings)


# ---------------------------------------------------------------------------
# Handler: search (pass-through / no-op)
# ---------------------------------------------------------------------------

def handle_search(
    segment: SPLSegment,
    fields: dict[str, FieldInfo],
    parser: SPLParser,
    warnings: list[str],
) -> None:
    """
    Implicit or explicit search / filter expression.

    For the purposes of field lineage a pure search/filter does not add or
    remove fields; it only filters rows.  We do not warn about field refs
    inside search expressions because search is commonly used against raw
    events before any explicit field extraction.
    """
    pass


# ---------------------------------------------------------------------------
# Command dispatch table
# ---------------------------------------------------------------------------

COMMAND_DISPATCH: dict[str, HandlerFn] = {
    # Core analytical commands
    "tstats": handle_tstats,
    "stats": handle_stats,
    "eval": handle_eval,
    "rename": handle_rename,
    "where": handle_where,
    "table": handle_table,
    "fields": handle_fields,
    "lookup": handle_lookup,
    "rex": handle_rex,
    "sort": handle_sort,
    "head": handle_head,
    "tail": handle_tail,
    "dedup": handle_dedup,
    # Pass-through
    "search": handle_search,
    # Aliases / variants that behave like search at the field level
    "index": handle_search,
}
