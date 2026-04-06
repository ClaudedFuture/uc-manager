"""
SPL query parser.

Responsibilities
----------------
* Split an SPL query string into pipe-delimited segments while correctly
  handling pipes that appear inside quoted strings or bracket expressions
  (e.g. subsearches, eval list literals, rex named-groups).
* Normalise field names (strip whitespace, collapse internal whitespace,
  lower-case optional).
* Produce a list of SPLSegment objects ready for the segment handlers.
"""

from __future__ import annotations

import re
from typing import Optional

from .spl_models import SPLSegment, FieldInfo


class SPLParser:
    """
    Parses SPL query strings into ordered lists of SPLSegment objects.

    Usage
    -----
    >>> parser = SPLParser()
    >>> segments = parser.parse("index=main | stats count by host | table host count")
    >>> [s.command for s in segments]
    ['search', 'stats', 'table']
    """

    # Commands that we recognise as the *first word* of a segment.
    # Any unrecognised first word is treated as an implicit "search" filter.
    KNOWN_COMMANDS: frozenset[str] = frozenset(
        {
            "search", "index", "tstats", "stats", "eval", "rename", "where",
            "table", "fields", "lookup", "rex", "sort", "head", "tail",
            "dedup", "transaction", "timechart", "chart", "top", "rare",
            "inputlookup", "outputlookup", "eventstats", "streamstats",
            "bin", "bucket", "convert", "fillnull", "makemv", "mvexpand",
            "join", "append", "appendcols", "map", "sendalert", "collect",
            "format", "multikv", "regex", "replace", "return", "set",
            "addtotals", "untable", "xyseries",
        }
    )

    def __init__(self, *, case_sensitive_fields: bool = False) -> None:
        """
        Parameters
        ----------
        case_sensitive_fields:
            When False (default) field names are normalised to lower-case
            during parsing.  Set to True to preserve original casing.
        """
        self.case_sensitive_fields = case_sensitive_fields

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def parse(self, query: str) -> list[SPLSegment]:
        """
        Parse *query* and return an ordered list of SPLSegment objects.

        The returned segments have their *command* and *raw_text* populated;
        the *fields_in* / *fields_out* dicts are left empty — those are
        filled in by FieldLineageTracker.
        """
        raw_segments = self.split_into_segments(query)
        result: list[SPLSegment] = []
        for position, raw_text in enumerate(raw_segments):
            stripped = raw_text.strip()
            command = self._extract_command(stripped)
            result.append(
                SPLSegment(
                    command=command,
                    raw_text=stripped,
                    position=position,
                )
            )
        return result

    def split_into_segments(self, query: str) -> list[str]:
        """
        Split *query* on ``|`` pipe characters, ignoring pipes that appear
        inside:
        * double-quoted strings  ``"…"``
        * single-quoted strings  ``'…'``
        * square brackets        ``[…]``  (subsearches / list literals)
        * round parentheses      ``(…)``
        * backtick expressions   `` `…` ``

        Returns a list of non-empty segment strings (whitespace preserved).
        """
        segments: list[str] = []
        current: list[str] = []
        depth_bracket = 0   # [ ]
        depth_paren = 0     # ( )
        in_double_quote = False
        in_single_quote = False
        in_backtick = False
        i = 0

        while i < len(query):
            ch = query[i]

            # ---- escape sequences inside strings ----------------------
            if ch == "\\" and i + 1 < len(query):
                if in_double_quote or in_single_quote or in_backtick:
                    # consume the escaped character verbatim
                    current.append(ch)
                    current.append(query[i + 1])
                    i += 2
                    continue

            # ---- string delimiters ------------------------------------
            if ch == '"' and not in_single_quote and not in_backtick:
                in_double_quote = not in_double_quote
                current.append(ch)
                i += 1
                continue

            if ch == "'" and not in_double_quote and not in_backtick:
                in_single_quote = not in_single_quote
                current.append(ch)
                i += 1
                continue

            if ch == "`" and not in_double_quote and not in_single_quote:
                in_backtick = not in_backtick
                current.append(ch)
                i += 1
                continue

            # ---- bracket / paren depth --------------------------------
            if not in_double_quote and not in_single_quote and not in_backtick:
                if ch == "[":
                    depth_bracket += 1
                elif ch == "]":
                    depth_bracket = max(0, depth_bracket - 1)
                elif ch == "(":
                    depth_paren += 1
                elif ch == ")":
                    depth_paren = max(0, depth_paren - 1)

            # ---- pipe split ------------------------------------------
            if (
                ch == "|"
                and not in_double_quote
                and not in_single_quote
                and not in_backtick
                and depth_bracket == 0
                and depth_paren == 0
            ):
                segment = "".join(current).strip()
                if segment:
                    segments.append(segment)
                current = []
                i += 1
                continue

            current.append(ch)
            i += 1

        # last segment
        last = "".join(current).strip()
        if last:
            segments.append(last)

        return segments

    # ------------------------------------------------------------------
    # Field-name normalisation
    # ------------------------------------------------------------------

    @staticmethod
    def normalize_field_name(name: str) -> str:
        """
        Normalise a raw field-name token.

        * Strip leading/trailing whitespace.
        * Collapse internal runs of whitespace to a single space.
        * Remove surrounding double- or single-quotes.
        * Preserve underscores, dots and other valid SPL field-name chars.

        The result is returned as-is with respect to case (callers that want
        lower-cased names should call ``.lower()`` themselves, or use the
        ``case_sensitive_fields=False`` constructor option).
        """
        name = name.strip()
        # Remove surrounding quotes
        if len(name) >= 2 and name[0] == name[-1] and name[0] in ('"', "'"):
            name = name[1:-1]
        # Collapse internal whitespace
        name = re.sub(r"\s+", " ", name).strip()
        return name

    def normalise(self, name: str) -> str:
        """
        Normalise *name* and optionally lower-case it based on the
        ``case_sensitive_fields`` setting.
        """
        n = self.normalize_field_name(name)
        if not self.case_sensitive_fields:
            n = n.lower()
        return n

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _extract_command(self, segment_text: str) -> str:
        """
        Extract the command keyword from the beginning of a segment.

        If the first token is not a recognised SPL command name the segment
        is assumed to be an implicit ``search`` expression and ``'search'``
        is returned.
        """
        if not segment_text:
            return "search"
        # First token = everything up to the first whitespace or '='
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)", segment_text)
        if match:
            token = match.group(1).lower()
            if token in self.KNOWN_COMMANDS:
                return token
            # Special case: bare "index=…" or "sourcetype=…" lines are
            # effectively search filters.
            return "search"
        return "search"

    # ------------------------------------------------------------------
    # Utility: tokenise argument list
    # ------------------------------------------------------------------

    @staticmethod
    def tokenize_args(text: str) -> list[str]:
        """
        Split *text* into whitespace-separated tokens while respecting
        quoted strings and bracket/paren nesting.

        Useful for handlers that need to parse command arguments beyond
        simple regex approaches.
        """
        tokens: list[str] = []
        current: list[str] = []
        in_double = False
        in_single = False
        depth_b = 0
        depth_p = 0
        i = 0

        while i < len(text):
            ch = text[i]

            if ch == "\\" and i + 1 < len(text) and (in_double or in_single):
                current.append(ch)
                current.append(text[i + 1])
                i += 2
                continue

            if ch == '"' and not in_single:
                in_double = not in_double
                current.append(ch)
                i += 1
                continue

            if ch == "'" and not in_double:
                in_single = not in_single
                current.append(ch)
                i += 1
                continue

            if not in_double and not in_single:
                if ch == "[":
                    depth_b += 1
                elif ch == "]":
                    depth_b = max(0, depth_b - 1)
                elif ch == "(":
                    depth_p += 1
                elif ch == ")":
                    depth_p = max(0, depth_p - 1)

            if ch in (" ", "\t", "\n", "\r") and not in_double and not in_single and depth_b == 0 and depth_p == 0:
                token = "".join(current).strip()
                if token:
                    tokens.append(token)
                current = []
                i += 1
                continue

            current.append(ch)
            i += 1

        last = "".join(current).strip()
        if last:
            tokens.append(last)

        return tokens
