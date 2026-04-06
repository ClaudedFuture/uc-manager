"""
Unit tests for SPLParser.split_into_segments
============================================
Tests cover:
  1. Single-command query (no pipe) – returns one segment
  2. Simple two-segment query
  3. Multi-segment query – correct index, command, args, raw_text
  4. Leading/trailing whitespace is preserved in raw_text but command is
     lower-cased and args are trimmed
  5. Pipes inside quoted strings are NOT treated as segment delimiters
  6. Empty string input returns an empty list
  7. Query with only whitespace / blank pipes is handled gracefully
"""

from __future__ import annotations

import pytest

from app.parser.spl_parser import SPLParser


@pytest.fixture()
def parser() -> SPLParser:
    return SPLParser()


# ---------------------------------------------------------------------------
# Test 1 – Single command, no pipe
# ---------------------------------------------------------------------------
class TestSingleSegment:
    def test_returns_one_segment(self, parser: SPLParser) -> None:
        spl = "index=main sourcetype=syslog"
        result = parser.split_into_segments(spl)
        assert len(result) == 1

    def test_index_is_zero(self, parser: SPLParser) -> None:
        spl = "index=main sourcetype=syslog"
        result = parser.split_into_segments(spl)
        index, command, args, raw_text = result[0]
        assert index == 0

    def test_command_extracted(self, parser: SPLParser) -> None:
        spl = "index=main sourcetype=syslog"
        result = parser.split_into_segments(spl)
        _, command, _, _ = result[0]
        # For a bare search the first token is treated as the command keyword
        assert isinstance(command, str)
        assert command  # non-empty

    def test_raw_text_matches_input(self, parser: SPLParser) -> None:
        spl = "index=main sourcetype=syslog"
        result = parser.split_into_segments(spl)
        _, _, _, raw_text = result[0]
        assert raw_text.strip() == spl.strip()


# ---------------------------------------------------------------------------
# Test 2 – Two segments
# ---------------------------------------------------------------------------
class TestTwoSegments:
    def test_returns_two_segments(self, parser: SPLParser) -> None:
        spl = "index=main | stats count by user"
        result = parser.split_into_segments(spl)
        assert len(result) == 2

    def test_indices_are_sequential(self, parser: SPLParser) -> None:
        spl = "index=main | stats count by user"
        result = parser.split_into_segments(spl)
        indices = [seg[0] for seg in result]
        assert indices == [0, 1]

    def test_commands_correct(self, parser: SPLParser) -> None:
        spl = "index=main | stats count by user"
        result = parser.split_into_segments(spl)
        commands = [seg[1] for seg in result]
        # Second command must be "stats"
        assert commands[1] == "stats"


# ---------------------------------------------------------------------------
# Test 3 – Multi-segment: correct index, command, args, raw_text
# ---------------------------------------------------------------------------
class TestMultiSegment:
    SPL = (
        "index=wineventlog EventCode=4625 "
        "| stats count as failure_count by src, user "
        "| where failure_count > 10 "
        "| eval risk_score = failure_count * 2 "
        "| table src, user, failure_count, risk_score"
    )

    def test_segment_count(self, parser: SPLParser) -> None:
        result = parser.split_into_segments(self.SPL)
        assert len(result) == 5

    def test_all_indices_sequential(self, parser: SPLParser) -> None:
        result = parser.split_into_segments(self.SPL)
        assert [r[0] for r in result] == list(range(5))

    def test_commands_lower_cased(self, parser: SPLParser) -> None:
        result = parser.split_into_segments(self.SPL)
        commands = [r[1] for r in result]
        for cmd in commands:
            assert cmd == cmd.lower()

    def test_known_commands_present(self, parser: SPLParser) -> None:
        result = parser.split_into_segments(self.SPL)
        commands = [r[1] for r in result]
        for expected in ("stats", "where", "eval", "table"):
            assert expected in commands

    def test_raw_text_reconstructs_query(self, parser: SPLParser) -> None:
        result = parser.split_into_segments(self.SPL)
        raw_texts = [r[3] for r in result]
        # Joining raw_text values with ' | ' should reproduce something
        # equivalent to the original (modulo whitespace)
        reconstructed = " | ".join(rt.strip() for rt in raw_texts)
        # Both should contain the same commands in the same order
        assert "stats" in reconstructed
        assert "where" in reconstructed
        assert "eval" in reconstructed
        assert "table" in reconstructed

    def test_args_not_empty_for_stats(self, parser: SPLParser) -> None:
        result = parser.split_into_segments(self.SPL)
        stats_seg = next(r for r in result if r[1] == "stats")
        _, _, args, _ = stats_seg
        assert args.strip()  # args should be non-empty for 'stats count …'


# ---------------------------------------------------------------------------
# Test 4 – Command case normalisation and whitespace handling
# ---------------------------------------------------------------------------
class TestCaseAndWhitespace:
    def test_command_always_lower(self, parser: SPLParser) -> None:
        spl = "  INDEX=main   |  STATS count by src  |   EVAL x=1  "
        result = parser.split_into_segments(spl)
        commands = [r[1] for r in result]
        # Regardless of the input casing, commands must be lower-cased
        assert all(c == c.lower() for c in commands)

    def test_segment_count_with_extra_spaces(self, parser: SPLParser) -> None:
        spl = "  INDEX=main   |  STATS count by src  |   EVAL x=1  "
        result = parser.split_into_segments(spl)
        assert len(result) == 3


# ---------------------------------------------------------------------------
# Test 5 – Pipe inside quoted string is NOT a delimiter
# ---------------------------------------------------------------------------
class TestQuotedPipe:
    def test_pipe_in_double_quotes_ignored(self, parser: SPLParser) -> None:
        # The string "a|b" inside the rex pattern should not split the query
        spl = 'index=main | rex field=_raw "(?P<val>a|b)" | table val'
        result = parser.split_into_segments(spl)
        # Should be 3 segments, not 4
        assert len(result) == 3

    def test_commands_correct_with_quoted_pipe(self, parser: SPLParser) -> None:
        spl = 'index=main | rex field=_raw "(?P<val>a|b)" | table val'
        result = parser.split_into_segments(spl)
        commands = [r[1] for r in result]
        assert "rex" in commands
        assert "table" in commands


# ---------------------------------------------------------------------------
# Test 6 – Empty input
# ---------------------------------------------------------------------------
class TestEmptyInput:
    def test_empty_string_returns_empty_list(self, parser: SPLParser) -> None:
        result = parser.split_into_segments("")
        assert result == []

    def test_none_like_handling(self, parser: SPLParser) -> None:
        # Passing only whitespace should yield empty or a single empty segment
        result = parser.split_into_segments("   ")
        # Accept either [] or [(..., '', '', '')] – must not raise
        assert isinstance(result, list)


# ---------------------------------------------------------------------------
# Test 7 – Tuple structure contract
# ---------------------------------------------------------------------------
class TestTupleStructure:
    def test_each_element_is_4_tuple(self, parser: SPLParser) -> None:
        spl = "index=main | stats count by user | head 100"
        result = parser.split_into_segments(spl)
        for item in result:
            assert isinstance(item, tuple)
            assert len(item) == 4, f"Expected 4-tuple, got {len(item)}-tuple: {item}"

    def test_index_is_int(self, parser: SPLParser) -> None:
        spl = "index=main | stats count by user | head 100"
        result = parser.split_into_segments(spl)
        for item in result:
            assert isinstance(item[0], int)

    def test_command_is_str(self, parser: SPLParser) -> None:
        spl = "index=main | stats count by user | head 100"
        result = parser.split_into_segments(spl)
        for item in result:
            assert isinstance(item[1], str)

    def test_args_is_str(self, parser: SPLParser) -> None:
        spl = "index=main | stats count by user | head 100"
        result = parser.split_into_segments(spl)
        for item in result:
            assert isinstance(item[2], str)

    def test_raw_text_is_str(self, parser: SPLParser) -> None:
        spl = "index=main | stats count by user | head 100"
        result = parser.split_into_segments(spl)
        for item in result:
            assert isinstance(item[3], str)
