"""Lossless line-AST parser for .env files. Values are wrapped so they never print."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_EXPORT_RE = re.compile(r"^export[ \t]+(?=[A-Za-z0-9_.\-]+[ \t]*=)")
_INTERP_RE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?")


class SecretValue:
    """Holds a raw value; string conversion is always redacted."""

    __slots__ = ("_v",)

    def __init__(self, v: str) -> None:
        self._v = v

    def reveal(self) -> str:
        return self._v

    def __str__(self) -> str:
        return "<REDACTED>"

    def __repr__(self) -> str:
        return "SecretValue(<REDACTED>)"

    def __format__(self, spec: str) -> str:
        return "<REDACTED>"


@dataclass
class Line:
    kind: str  # BLANK | COMMENT | ASSIGN | INVALID
    raw: str  # original text without line ending (may contain the value!)
    ending: str  # original line ending
    line_no: int
    line_end: int = 0
    key: str = ""
    value: SecretValue | None = None
    quote: str = ""  # "", "'", '"'
    export: bool = False
    indent: str = ""
    inline_comment: str = ""
    multiline: bool = False
    has_interpolation: bool = False
    raw_value_text: str = ""  # original value text as written (for lossless keep); never emitted

    def __repr__(self) -> str:  # never print raw
        return f"Line({self.kind}, line={self.line_no}, key={self.key!r})"


@dataclass
class ParsedEnv:
    lines: list[Line] = field(default_factory=list)
    issues: list[dict] = field(default_factory=list)
    has_bom: bool = False
    newline_style: str = "lf"
    trailing_newline: bool = True
    encoding: str = "utf-8"
    total_lines: int = 0

    @property
    def assignments(self) -> list[Line]:
        return [ln for ln in self.lines if ln.kind == "ASSIGN"]

    def effective(self) -> dict[str, Line]:
        out: dict[str, Line] = {}
        for ln in self.assignments:
            out[ln.key] = ln  # last wins
        return out

    @property
    def has_errors(self) -> bool:
        return any(i["severity"] == "error" for i in self.issues)


def _issue(code: str, sev: str, line: int | None, key: str | None, msg: str, hint: str) -> dict:
    return {"code": code, "severity": sev, "line": line, "key": key, "message": msg, "fix_hint": hint}


def _split_lines(text: str) -> tuple[list[tuple[str, str]], str, bool]:
    parts: list[tuple[str, str]] = []
    styles = set()
    i = 0
    n = len(text)
    start = 0
    while i < n:
        c = text[i]
        if c == "\r":
            if i + 1 < n and text[i + 1] == "\n":
                parts.append((text[start:i], "\r\n"))
                styles.add("crlf")
                i += 2
            else:
                parts.append((text[start:i], "\r"))
                styles.add("cr")
                i += 1
            start = i
        elif c == "\n":
            parts.append((text[start:i], "\n"))
            styles.add("lf")
            i += 1
            start = i
        else:
            i += 1
    trailing = start == n
    if start < n:
        parts.append((text[start:], ""))
    if len(styles) > 1 or "cr" in styles:
        style = "mixed" if len(styles) > 1 else "cr"
    elif "crlf" in styles:
        style = "crlf"
    else:
        style = "lf"
    return parts, style, trailing


def _unescape_double(s: str) -> str:
    out = []
    i = 0
    mapping = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\", "$": "$"}
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            nxt = s[i + 1]
            if nxt in mapping:
                out.append(mapping[nxt])
                i += 2
                continue
        out.append(c)
        i += 1
    return "".join(out)


def _find_closing_double(s: str, start: int) -> int:
    i = start
    while i < len(s):
        if s[i] == "\\":
            i += 2
            continue
        if s[i] == '"':
            return i
        i += 1
    return -1


def _check_trailing(rest: str) -> tuple[bool, str]:
    r = rest.strip(" \t")
    if r == "":
        return True, ""
    if r.startswith("#"):
        return True, r
    return False, ""


def parse_env_bytes(data: bytes) -> ParsedEnv:
    res = ParsedEnv()
    if b"\x00" in data and not data.startswith((b"\xff\xfe", b"\xfe\xff")):
        res.issues.append(_issue("ENV_E105", "error", None, None, "File appears to be binary (NUL bytes).", "Save the file as UTF-8 text."))
        return res
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        res.issues.append(_issue("ENV_E105", "error", None, None, "File is not valid UTF-8.", "Convert the file to UTF-8."))
        return res
    if text.startswith("\ufeff"):
        res.has_bom = True
        text = text[1:]
        res.issues.append(_issue("ENV_W103", "warning", 1, None, "UTF-8 BOM detected at file start.", "Remove the BOM; some loaders treat it as part of the first key."))
    parts, style, trailing = _split_lines(text)
    res.newline_style = style
    res.trailing_newline = trailing
    res.total_lines = len(parts)
    if style in ("mixed", "cr"):
        res.issues.append(_issue("ENV_W104", "warning", None, None, f"Line endings are {style}.", "Normalize line endings to LF."))
    if len(parts) > 10_000:
        res.issues.append(_issue("ENV_S007", "error", None, None, "File exceeds the 10,000 line limit.", "Split or trim the file."))
        return res

    idx = 0
    seen: dict[str, int] = {}
    while idx < len(parts):
        raw, ending = parts[idx]
        line_no = idx + 1
        stripped = raw.lstrip(" \t")
        indent = raw[: len(raw) - len(stripped)]
        if stripped == "":
            res.lines.append(Line("BLANK", raw, ending, line_no, line_no))
            idx += 1
            continue
        if stripped.startswith("#"):
            res.lines.append(Line("COMMENT", raw, ending, line_no, line_no, indent=indent))
            idx += 1
            continue
        body = stripped
        if re.match(r"^export[ \t]+=", body):
            res.lines.append(Line("INVALID", raw, ending, line_no, line_no))
            res.issues.append(_issue("ENV_E102", "error", line_no, None, "Invalid 'export' prefix (missing key name before '=').", "Write 'export KEY=VALUE' or 'export=VALUE'."))
            idx += 1
            continue
        export = False
        m = _EXPORT_RE.match(body)
        if m:
            export = True
            body = body[m.end():]
        if "=" not in body:
            res.lines.append(Line("INVALID", raw, ending, line_no, line_no))
            res.issues.append(_issue("ENV_E101", "error", line_no, None, "Line has no '=' assignment separator.", "Use KEY=VALUE syntax or comment the line with '#'."))
            idx += 1
            continue
        raw_key, rhs = body.split("=", 1)
        key = raw_key.strip(" \t")
        if not KEY_RE.match(key):
            res.lines.append(Line("INVALID", raw, ending, line_no, line_no))
            res.issues.append(_issue("ENV_E102", "error", line_no, None, "Invalid or empty key name (expected [A-Za-z_][A-Za-z0-9_]*).", "Rename the key to a valid identifier."))
            idx += 1
            continue
        val_part = rhs.lstrip(" \t")
        ln = Line("ASSIGN", raw, ending, line_no, line_no, key=key, export=export, indent=indent)
        consumed_to = idx
        invalid = False
        if val_part == "" or (val_part.startswith("#") and rhs[:1] in (" ", "\t")):
            ln.value = SecretValue("")
            ln.inline_comment = val_part if val_part.startswith("#") else ""
        elif val_part[0] == "'":
            close = val_part.find("'", 1)
            if close == -1:
                invalid = True
                res.issues.append(_issue("ENV_E103", "error", line_no, key, f"Unterminated single-quoted value for '{key}'.", "Close the single quote on the same line."))
            else:
                ok, comment = _check_trailing(val_part[close + 1:])
                if not ok:
                    invalid = True
                    res.issues.append(_issue("ENV_E104", "error", line_no, key, f"Unexpected characters after the closing quote for '{key}'.", "Remove trailing characters or start a comment with ' #'."))
                ln.value = SecretValue(val_part[1:close])
                ln.quote = "'"
                ln.inline_comment = comment
                ln.raw_value_text = val_part[: close + 1]
        elif val_part[0] == '"':
            # gather across lines
            buf = val_part
            j = idx
            close = _find_closing_double(buf, 1)
            while close == -1 and j + 1 < len(parts):
                j += 1
                buf += parts[j - 1][1] + parts[j][0]
                close = _find_closing_double(buf, 1)
            if close == -1:
                invalid = True
                res.issues.append(_issue("ENV_E103", "error", line_no, key, f"Unterminated double-quoted value for '{key}'.", "Close the double quote."))
                consumed_to = j
                ln.value = SecretValue("")
            else:
                ok, comment = _check_trailing(buf[close + 1:])
                if not ok:
                    invalid = True
                    res.issues.append(_issue("ENV_E104", "error", line_no, key, f"Unexpected characters after the closing quote for '{key}'.", "Remove trailing characters or start a comment with ' #'."))
                ln.value = SecretValue(_unescape_double(buf[1:close]))
                ln.quote = '"'
                ln.inline_comment = comment
                ln.raw_value_text = buf[: close + 1]
                ln.multiline = j > idx
                consumed_to = j
                ln.line_end = j + 1
                if j > idx:
                    ln.ending = parts[j][1]
        else:
            m2 = re.search(r"[ \t]#", val_part)
            if m2:
                v = val_part[: m2.start()].rstrip(" \t")
                ln.inline_comment = val_part[m2.start():].lstrip(" \t")
            else:
                v = val_part.rstrip(" \t")
            ln.value = SecretValue(v)
            ln.raw_value_text = v
        if invalid:
            ln.kind = "INVALID"
        else:
            if ln.value is not None and _INTERP_RE.search(ln.value.reveal()):
                ln.has_interpolation = True
            if key in seen:
                res.issues.append(_issue("ENV_W101", "warning", line_no, key, f"Key '{key}' is defined more than once (previous definition at line {seen[key]}). The last value wins.", "Remove the redundant definition."))
            seen[key] = line_no
        res.lines.append(ln)
        idx = consumed_to + 1

    for key, ln in res.effective().items():
        v = ln.value.reveal() if ln.value else ""
        if v == "" or v.strip() == "":
            res.issues.append(_issue("ENV_W102", "warning", ln.line_no, key, f"Key '{key}' has an empty value.", "Set a value, or mark the key optional in the contract."))
    return res
