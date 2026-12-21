
"""Contract JSON loading and type validation. Never echoes values or raw parser errors."""

from __future__ import annotations

import json
import math
import re
import uuid
from urllib.parse import urlsplit

from .parser import KEY_RE

TYPES = {"string", "integer", "number", "boolean", "port", "url", "email", "uuid", "json", "enum", "path"}
BOOL_WORDS = {"true", "false", "1", "0", "yes", "no", "on", "off"}
DEFAULT_SCHEMES = ["http", "https"]
KNOWN_SCHEMES = set(DEFAULT_SCHEMES) | {
    "postgres", "postgresql", "redis", "rediss", "amqp", "amqps", "mongodb", "mongodb+srv", "mysql", "ws", "wss",
    "smtp", "smtps", "ftp", "sftp", "nats", "kafka", "mssql", "sqlite", "file",
}
VAR_FIELDS = {
    "required", "allow_empty", "type", "enum", "pattern", "min", "max", "schemes", "secret", "public",
    "deprecated", "default", "description",
}
MINMAX_UNSUPPORTED = {"boolean", "uuid", "enum"}
_EMAIL_LOCAL = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_" + chr(96) + r"{|}~-]+$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")


class ContractError(ValueError):
    def __init__(self, code: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint


def _tokenize_pattern(pattern: str):
    """Yield (kind, text, extra) tokens: atom, quant, group_open, group_close, alt."""
    toks = []
    i = 0
    n = len(pattern)
    while i < n:
        c = pattern[i]
        if c == "\\":
            if i + 1 >= n:
                raise ContractError("ENV_E404", "Contract pattern failed to compile.", "Fix the regular expression syntax.")
            toks.append(("atom", pattern[i:i + 2], pattern[i + 1] == "."))
            i += 2
            continue
        if c == "[":
            j = i + 1
            if j < n and pattern[j] == "^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                if pattern[j] == "\\":
                    j += 1
                j += 1
            if j >= n:
                raise ContractError("ENV_E404", "Contract pattern failed to compile.", "Fix the regular expression syntax.")
            toks.append(("atom", pattern[i:j + 1], False))
            i = j + 1
            continue
        if c == "(":
            j = i + 1
            if pattern.startswith("?", j):
                if pattern.startswith("?P<", j):
                    k = pattern.find(">", j)
                    if k == -1:
                        return None
                    j = k + 1
                elif pattern.startswith("?P=", j):
                    return None
                elif pattern.startswith("?", j) and not pattern.startswith("?P", j) and pattern[j+1:j+2] == ":":
                    j = j + 2  # non-capturing group
                elif j + 1 < n and pattern[j + 1] in "aiLmsux":
                    k = j + 1
                    while k < n and pattern[k] in "aiLmsux-":
                        k += 1
                    if k < n and pattern[k] == ")":
                        toks.append(("flags", pattern[i:k + 1], False))
                        i = k + 1
                        continue
                    return None
            toks.append(("open", pattern[i:j], False))
            i = j
            continue
        if c == ")":
            toks.append(("close", c, False))
            i += 1
            continue
        if c == "|":
            toks.append(("alt", c, False))
            i += 1
            continue
        if c in "*+?":
            toks.append(("quant", c, c in "*+"))
            i += 1
            if i < n and pattern[i] in "?+":
                i += 1
            continue
        if c == "{":
            m = re.match(r"\{(\d*)(,?)(\d*)\}", pattern[i:])
            if m and not (m.group(1) == "" and m.group(2) == ""):
                lo = int(m.group(1)) if m.group(1) else 0
                hi = int(m.group(3)) if m.group(3) else None
                repeating = (m.group(2) == "," and (hi is None or hi >= 2)) or (m.group(2) == "" and lo >= 2)
                unbounded = m.group(2) == "," and hi is None
                toks.append(("quant" if repeating else "exact_quant", m.group(0), unbounded))
                i += len(m.group(0))
                if i < n and pattern[i] in "?+":
                    i += 1
                continue
        toks.append(("atom", c, c == "."))
        i += 1
    return toks


def check_pattern_safety(pattern: str) -> str | None:
    """Return a reason if the pattern is unsafe (ReDoS risk); None if acceptable."""
    if len(pattern) > 256:
        return "pattern longer than 256 characters"
    if re.search(r"\\[1-9]", pattern) or "(?P=" in pattern:
        return "backreferences are not allowed"
    if re.search(r"\(\?<?[=!]", pattern):
        return "lookaround assertions are not allowed"
    if "(?(" in pattern:
        return "conditional patterns are not allowed"
    toks = _tokenize_pattern(pattern)
    if toks is None:
        return "unsupported or invalid group syntax"
    # group frames: each holds whether it contains a quantifier/alternation (propagated from children)
    stack = [{"risky": False}]
    wild_unbounded = 0
    prev_quant_unbounded = False
    k = 0
    while k < len(toks):
        kind, text, flag = toks[k]
        nxt = toks[k + 1] if k + 1 < len(toks) else None
        if kind == "open":
            stack.append({"risky": False})
            prev_quant_unbounded = False
        elif kind == "close":
            if len(stack) < 2:
                return "unbalanced parentheses"
            g = stack.pop()
            repeated = nxt is not None and nxt[0] == "quant" and nxt[1] != "?"
            if repeated and g["risky"]:
                return "nested quantifiers or quantified alternation (catastrophic backtracking risk)"
            if g["risky"] or repeated:
                stack[-1]["risky"] = True
            if not repeated:
                prev_quant_unbounded = False
        elif kind == "alt":
            stack[-1]["risky"] = True
            prev_quant_unbounded = False
        elif kind == "quant":
            if prev_quant_unbounded and flag:
                return "consecutive unbounded quantifiers"
            stack[-1]["risky"] = True
            prev_quant_unbounded = bool(flag)
        elif kind in ("atom",):
            if nxt is not None and nxt[0] == "quant":
                if prev_quant_unbounded and nxt[2]:
                    return "consecutive unbounded quantifiers"
                if flag and nxt[2]:
                    wild_unbounded += 1
                prev_quant_unbounded = bool(nxt[2])
                stack[-1]["risky"] = True
                k += 2
                continue
            prev_quant_unbounded = False
        else:
            prev_quant_unbounded = False
        k += 1
    if len(stack) != 1:
        return "unbalanced parentheses"
    if wild_unbounded > 2:
        return "more than two unbounded wildcard repetitions (polynomial backtracking risk)"
    try:
        re.compile(pattern)
    except re.error:
        raise ContractError("ENV_E404", "Contract pattern failed to compile.", "Fix the regular expression syntax.")
    return None


def load_contract(data: bytes) -> dict:
    try:
        text = data.decode("utf-8-sig")
        obj = json.loads(text)
    except (UnicodeDecodeError, ValueError):
        raise ContractError("ENV_E401", "Contract file is not valid UTF-8 JSON.", "Provide a JSON contract file.") from None
    if not isinstance(obj, dict):
        raise ContractError("ENV_E403", "Contract root must be a JSON object.")
    if obj.get("schema_version") != "1.0.0":
        raise ContractError("ENV_E402", "Unsupported contract schema_version (supported: '1.0.0').")
    variables = obj.get("variables")
    if not isinstance(variables, dict):
        raise ContractError("ENV_E403", "Contract must contain a 'variables' object.")
    aek = obj.get("allow_extra_keys", True)
    if not isinstance(aek, bool):
        raise ContractError("ENV_E403", "'allow_extra_keys' must be a boolean.")
    unknown_top = set(obj) - {"schema_version", "allow_extra_keys", "variables", "$comment"}
    if unknown_top:
        raise ContractError("ENV_E403", "Contract contains unknown top-level fields.")
    compiled: dict[str, dict] = {}
    for key, spec in variables.items():
        if not KEY_RE.match(key):
            raise ContractError("ENV_E403", "Contract contains an invalid variable name.")
        if not isinstance(spec, dict):
            raise ContractError("ENV_E403", f"Contract entry for '{key}' must be an object.")
        if set(spec) - VAR_FIELDS:
            raise ContractError("ENV_E403", f"Contract entry for '{key}' contains unknown fields.")
        t = spec.get("type", "string")
        if t not in TYPES:
            raise ContractError("ENV_E403", f"Contract entry for '{key}' uses an unsupported type.")
        for b in ("required", "allow_empty", "secret", "public", "deprecated"):
            if b in spec and not isinstance(spec[b], bool):
                raise ContractError("ENV_E403", f"Contract field '{b}' for '{key}' must be a boolean.")
        enum = spec.get("enum")
        if t == "enum" and (not isinstance(enum, list) or not enum):
            raise ContractError("ENV_E403", f"Contract entry '{key}' of type enum needs a non-empty 'enum' list.")
        if enum is not None and (not isinstance(enum, list) or not all(isinstance(x, str) for x in enum)):
            raise ContractError("ENV_E403", f"Contract 'enum' for '{key}' must be a list of strings.")
        mn, mx = spec.get("min"), spec.get("max")
        for v in (mn, mx):
            if v is not None and (isinstance(v, bool) or not isinstance(v, (int, float))):
                raise ContractError("ENV_E403", f"Contract min/max for '{key}' must be numbers.")
        if (mn is not None or mx is not None) and t in MINMAX_UNSUPPORTED:
            raise ContractError("ENV_E403", f"Contract min/max is not supported for type '{t}' ('{key}').")
        if mn is not None and mx is not None and mn > mx:
            raise ContractError("ENV_E403", f"Contract min is greater than max for '{key}'.")
        schemes = spec.get("schemes")
        if schemes is not None:
            if t != "url" or not isinstance(schemes, list) or not all(isinstance(x, str) for x in schemes):
                raise ContractError("ENV_E403", f"Contract 'schemes' for '{key}' is only valid for type url and must be a list of strings.")
        pat = spec.get("pattern")
        rx = None
        if pat is not None:
            if not isinstance(pat, str):
                raise ContractError("ENV_E403", f"Contract 'pattern' for '{key}' must be a string.")
            reason = check_pattern_safety(pat)
            if reason:
                raise ContractError("ENV_S009", f"Contract pattern for '{key}' rejected: {reason}.", "Use a simple anchored pattern without nested quantifiers, lookarounds or backreferences.")
            rx = re.compile(pat)
        if "default" in spec and not isinstance(spec["default"], str):
            raise ContractError("ENV_E403", f"Contract 'default' for '{key}' must be a string.")
        compiled[key] = dict(spec, type=t, _rx=rx)
    return {"allow_extra_keys": aek, "variables": compiled}


def _is_int(v: str) -> bool:
    return re.fullmatch(r"[+-]?[0-9]+", v) is not None


def check_type(t: str, v: str, spec: dict) -> bool:
    s = v
    if t == "string" or t == "enum":
        return True
    if t == "integer":
        return _is_int(s)
    if t == "number":
        try:
            return math.isfinite(float(s)) and re.fullmatch(r"\s*[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?\s*", s) is not None
        except ValueError:
            return False
    if t == "boolean":
        return s.lower() in BOOL_WORDS
    if t == "port":
        return _is_int(s) and 1 <= int(s) <= 65535
    if t == "url":
        if _CTRL.search(s) or any(ch.isspace() for ch in s):
            return False
        try:
            p = urlsplit(s)
        except ValueError:
            return False
        if not p.scheme or not p.netloc:
            return False
        allowed = [x.lower() for x in (spec.get("schemes") or DEFAULT_SCHEMES)]
        # when schemes not given, accept common schemes too (databases etc.)
        if not spec.get("schemes"):
            allowed = list(KNOWN_SCHEMES)
        return p.scheme.lower() in allowed
    if t == "email":
        if any(ch.isspace() for ch in s) or s.count("@") != 1:
            return False
        local, domain = s.split("@")
        if not (1 <= len(local) <= 64 and _EMAIL_LOCAL.match(local)):
            return False
        if not (3 <= len(domain) <= 253 and "." in domain):
            return False
        labels = domain.split(".")
        return all(1 <= len(x) <= 63 and re.fullmatch(r"[A-Za-z0-9-]+", x) and not x.startswith("-") and not x.endswith("-") for x in labels)
    if t == "uuid":
        if not _UUID_RE.match(s):
            return False
        try:
            uuid.UUID(s)
            return True
        except ValueError:
            return False
    if t == "json":
        try:
            json.loads(s)
            return True
        except (ValueError, RecursionError):
            return False
    if t == "path":
        return s != "" and not _CTRL.search(s)
    return True


def check_range(t: str, v: str, spec: dict) -> bool:
    mn, mx = spec.get("min"), spec.get("max")
    if mn is None and mx is None:
        return True
    if t in ("integer", "port"):
        x: float = int(v)
    elif t == "number":
        x = float(v)
    else:
        x = len(v)
    if mn is not None and x < mn:
        return False
    if mx is not None and x > mx:
        return False
    return True

