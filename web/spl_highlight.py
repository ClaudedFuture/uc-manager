"""Server-side SPL syntax highlighting using Pygments."""
from pygments import highlight
from pygments.lexer import RegexLexer
from pygments.token import Comment, Keyword, Name, Number, Operator, String, Text
from pygments.formatters import HtmlFormatter

_COMMANDS = (
    "eval stats where table fields rename lookup rex tstats timechart dedup "
    "sort head tail search inputlookup outputlookup join append union bin "
    "bucket chart top rare fillnull mvexpand transaction streamstats "
    "eventstats map collect makeresults multisearch from gentimes "
    "anomalydetection predict"
).split()

_FUNCTIONS = (
    "count sum avg max min first last list values dc median stdev variance "
    "range coalesce if case match like isnull isnotnull len substr replace "
    "trim ltrim rtrim upper lower split mvindex mvcount mvappend mvjoin "
    "mvsort mvdedup tonumber tostring strftime strptime now relative_time "
    "floor ceil round abs log sqrt pow spath cidrmatch urldecode urlencode"
).split()

_CMD_RE  = r"\b(?:" + "|".join(_COMMANDS)  + r")\b"
_FUNC_RE = r"\b(?:" + "|".join(_FUNCTIONS) + r")\b"


class SPLLexer(RegexLexer):
    name = "SPL"
    aliases = ["spl"]
    filenames = ["*.spl"]

    tokens = {
        "root": [
            (r'"[^"\\]*(?:\\.[^"\\]*)*"',   String),
            (r"'[^'\\]*(?:\\.[^'\\]*)*'",   String),
            (r"`[^`]*`",                     Comment),
            (r"\|",                          Operator),
            (r"[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?(?:[smhdwqy](?:@[smhdwqy])?)?",
                                             Number),
            (_CMD_RE,                        Keyword),
            (r"\b(?:by|as|and|or|not|in|over|output|outputnew|summariesonly)\b",
                                             Keyword),
            (r"\b(?:index|source|sourcetype|host)\b",
                                             Name.Builtin),
            (_FUNC_RE,                       Name.Function),
            (r"(?:!=|<=|>=|=~|[=<>!])",     Operator),
            (r"[\w.:-]+",                    Text),
            (r"\s+",                         Text),
        ]
    }


def format_spl(raw: str) -> str:
    """Return SPL with each pipe command on its own line."""
    segs, cur, depth = [], "", 0
    in_dq = in_sq = False
    for c in raw:
        if in_dq:
            cur += c
            if c == '"': in_dq = False
        elif in_sq:
            cur += c
            if c == "'": in_sq = False
        elif c == '"':
            in_dq = True;  cur += c
        elif c == "'":
            in_sq = True;  cur += c
        elif c in "([":
            depth += 1; cur += c
        elif c in ")]":
            depth -= 1; cur += c
        elif c == "|" and depth == 0:
            segs.append(cur.strip()); cur = ""
        else:
            cur += c
    if cur.strip():
        segs.append(cur.strip())

    starts_with_pipe = raw.lstrip().startswith("|")
    lines = []
    for i, seg in enumerate(segs):
        if not seg:
            continue
        lines.append(seg if (i == 0 and not starts_with_pipe) else "| " + seg)
    return "\n".join(lines)


_formatter = HtmlFormatter(style="monokai", nowrap=True, cssclass="spl-hl")
SPL_CSS = _formatter.get_style_defs(".spl-hl")


def highlight_spl(raw: str) -> str:
    return highlight(format_spl(raw), SPLLexer(), _formatter)
