"""Value classification, placeholder detection and secret-hygiene heuristics (never returns values)."""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlsplit

BOOL_WORDS = {"true", "false", "1", "0", "yes", "no", "on", "off"}
PUBLIC_PREFIXES = (
    "NEXT_PUBLIC_", "VITE_", "PUBLIC_", "REACT_APP_", "NUXT_PUBLIC_", "EXPO_PUBLIC_",
    "SVELTE_PUBLIC_", "GATSBY_", "ASTRO_PUBLIC_",
)
SENSITIVE_WORDS = ("SECRET", "TOKEN", "KEY", "PASSWORD", "PASSWD", "CREDENTIAL", "AUTH", "PRIVATE", "SIGNING", "SALT", "DSN")
STRONG_SENSITIVE = ("SECRET", "PRIVATE", "PASSWORD", "ACCESS_KEY", "TOKEN")

_PLACEHOLDER_EXACT = {
    "change_me", "changeme", "change-me", "replace_me", "placeholder", "example", "sample", "dummy", "fake",
    "test", "todo", "tbd", "none", "null", "unset", "redacted", "password", "secret", "xxx", "xxxx", "xxxxx",
    "your_value", "value", "insert_here", "fixme",
}
_URI_PLACEHOLDER_PW = {"postgres", "password", "pass", "secret", "changeme", "change_me", "user", "pwd"}
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
_EXAMPLE_HOSTS = ("example.com", "example.org", "example.net")

_ANGLE_PH = re.compile(r"<[A-Za-z0-9_.\- ]{1,64}>")
_BRACKET_PH = re.compile(r"\[[A-Za-z][A-Za-z0-9_.\- ]{0,63}\]")
_KNOWN_TOKEN_RES = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"ASIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{30,}"),
    re.compile(r"glpat-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"sk-[A-Za-z0-9_\-]{20,}"),
    re.compile(r"[sr]k_live_[A-Za-z0-9]{16,}"),
    re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"sk-[a-zA-Z0-9]{32,}"),
]


def is_example_name(name: str) -> bool:
    n = name.lower()
    return (
        n.endswith((".example", ".sample", ".template", ".dist"))
        or n in ("example.env", "sample.env", "template.env")
        or ".example." in n
    )


def is_public_key(key: str) -> bool:
    return key.upper().startswith(PUBLIC_PREFIXES)


def is_sensitive_key(key: str) -> bool:
    k = key.upper()
    return any(w in k for w in SENSITIVE_WORDS)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def _char_classes(s: str) -> int:
    return sum([
        any(ch.islower() for ch in s),
        any(ch.isupper() for ch in s),
        any(ch.isdigit() for ch in s),
        any(not ch.isalnum() for ch in s),
    ])


def uri_password(v: str) -> str | None:
    if "://" not in v:
        return None
    try:
        parts = urlsplit(v)
        pw = parts.password
    except ValueError:
        return None
    return pw


def is_placeholder(v: str) -> bool:
    s = v.strip()
    if not s:
        return False
    low = s.lower()
    if low in _PLACEHOLDER_EXACT:
        return True
    if low.startswith(("your_", "your-", "my_", "<your", "replace_", "insert_")) or low.endswith("_here"):
        return True
    if _ANGLE_PH.fullmatch(s) or (s.startswith("{{") and s.endswith("}}")) or (
        s.startswith("__") and s.endswith("__") and len(s) > 4
    ) or _BRACKET_PH.fullmatch(s):
        return True
    if len(s) >= 3 and len(set(s)) == 1 and s[0] in "xX0*.-_":
        return True
    if "..." in s or "…" in s:
        return True
    if "://" in s:
        try:
            p = urlsplit(s)
            host = (p.hostname or "").lower()
        except ValueError:
            return False
        host_ok = host in _LOCAL_HOSTS or any(host == h or host.endswith("." + h) for h in _EXAMPLE_HOSTS)
        if host_ok:
            pw = p.password
            if pw is None or pw.lower() in _URI_PLACEHOLDER_PW or is_placeholder(pw):
                return True
        pw = p.password
        if pw is not None and (pw.lower() in _URI_PLACEHOLDER_PW or pw.startswith("<") or pw.lower() in ("changeme", "change_me", "change-me")):
            return True
    return False


def known_token_format(v: str) -> bool:
    return any(r.search(v) for r in _KNOWN_TOKEN_RES)


def credential_in_uri(v: str) -> bool:
    pw = uri_password(v)
    if pw is None or len(pw) < 4:
        return False
    if pw.lower() in _URI_PLACEHOLDER_PW or is_placeholder(pw):
        return False
    return True


def high_entropy_sensitive(key: str, v: str) -> bool:
    if not is_sensitive_key(key) or len(v) < 20 or is_placeholder(v):
        return False
    if "://" in v:
        return False
    return _entropy(v) >= 3.8 and _char_classes(v) >= 3


def classify(key: str, v: str) -> str:
    if v == "":
        return "empty"
    if v.strip() == "":
        return "whitespace_only"
    if is_placeholder(v):
        return "placeholder"
    s = v.strip()
    if re.fullmatch(r"[+-]?[0-9]+", s):
        if "PORT" in key.upper() and 1 <= int(s) <= 65535:
            return "port"
        return "integer"
    if s.lower() in BOOL_WORDS:
        return "boolean"
    try:
        f = float(s)
        if re.fullmatch(r"[+-]?(\d+\.\d*|\.\d+|\d+)([eE][+-]?\d+)?", s) and math.isfinite(f):
            return "number"
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", s):
        return "uuid"
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://\S+$", s):
        return "url"
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", s):
        return "email"
    if s[:1] in "{[" and s[-1:] in "}]":
        import json
        try:
            json.loads(s)
            return "json"
        except ValueError:
            pass
    if known_token_format(s) or high_entropy_sensitive(key, s):
        return "secret_like"
    if (s.startswith(("/", "./", "../", "~/")) or re.match(r"^[A-Za-z]:[\\/]", s)) and " " not in s:
        return "path"
    return "string"


def masked(cls: str, length: int) -> str:
    if cls == "empty":
        return "<empty>"
    if cls == "whitespace_only":
        return f"<whitespace:len={length}>"
    if cls == "placeholder":
        return f"<placeholder:len={length}>"
    return f"<redacted:len={length}>"


def hygiene_rule(key: str, v: str, example_scope: bool, public_scope: bool) -> tuple[str, str] | None:
    """Return (code, rule_name) if a hygiene warning applies."""
    if v.strip() == "" or is_placeholder(v):
        return None
    if not (example_scope or public_scope):
        return None
    if credential_in_uri(v):
        return ("ENV_W603", "credential_in_uri")
    if known_token_format(v):
        return ("ENV_W601" if example_scope else "ENV_W602", "known_token_format")
    if high_entropy_sensitive(key, v):
        return ("ENV_W601" if example_scope else "ENV_W602", "high_entropy_sensitive_key")
    if public_scope and any(w in key.upper() for w in STRONG_SENSITIVE):
        return ("ENV_W602", "public_key_sensitive_name")
    return None
