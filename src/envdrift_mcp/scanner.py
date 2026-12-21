
"""Environment-variable reference scanners for Python (ast) and JS/TS (lexer)."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field


@dataclass
class Ref:
    key: str | None
    file: str
    line: int
    has_default: bool = False
    dynamic: bool = False
    kind: str = ""


@dataclass
class ScanResult:
    refs: list[Ref] = field(default_factory=list)
    parse_error: bool = False


def _const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def scan_python(source: str, file: str) -> ScanResult:
    out = ScanResult()
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        out.parse_error = True
        return out

    os_aliases: set[str] = set()
    environ_aliases: set[str] = set()
    getenv_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name == "os":
                    os_aliases.add(a.asname or "os")
        elif isinstance(node, ast.ImportFrom) and node.module == "os" and node.level == 0:
            for a in node.names:
                if a.name == "environ":
                    environ_aliases.add(a.asname or "environ")
                elif a.name == "getenv":
                    getenv_aliases.add(a.asname or "getenv")

    def is_os_environ(n) -> bool:
        return (
            isinstance(n, ast.Attribute)
            and n.attr == "environ"
            and isinstance(n.value, ast.Name)
            and n.value.id in os_aliases
        )

    def is_environ(n) -> bool:
        return is_os_environ(n) or (isinstance(n, ast.Name) and n.id in environ_aliases)

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if is_environ(node.value):
                environ_aliases.add(node.targets[0].id)

    consts: dict[str, str] = {}
    reassigned: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    s = _const_str(node.value)
                    if t.id in consts or s is None:
                        reassigned.add(t.id)
                    if s is not None and t.id not in consts:
                        consts[t.id] = s
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign)) and isinstance(node.target, ast.Name):
            reassigned.add(node.target.id)

    parents: dict = {}
    for p in ast.walk(tree):
        for c in ast.iter_child_nodes(p):
            parents[c] = p

    def or_fallback(n) -> bool:
        p = parents.get(n)
        if isinstance(p, ast.BoolOp) and isinstance(p.op, ast.Or):
            try:
                idx = p.values.index(n)
            except ValueError:
                return False
            return idx < len(p.values) - 1
        return False

    def key_of(expr):
        s = _const_str(expr)
        if s is not None:
            return s, False
        if isinstance(expr, ast.Name) and expr.id.isupper() and expr.id in consts and expr.id not in reassigned:
            return consts[expr.id], False
        return None, True

    def default_given(call: ast.Call, pos: int) -> bool:
        if len(call.args) > pos:
            d = call.args[pos]
            return not (isinstance(d, ast.Constant) and d.value is None)
        for kw in call.keywords:
            if kw.arg == "default":
                return not (isinstance(kw.value, ast.Constant) and kw.value.value is None)
        return False
        return False

    def add(expr, node, has_default: bool, kind: str) -> None:
        key, dyn = key_of(expr)
        if dyn:
            out.refs.append(Ref(None, file, node.lineno, True, True, type(expr).__name__))
        else:
            out.refs.append(Ref(key, file, node.lineno, has_default or or_fallback(node), False, kind))

    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and is_environ(node.value):
            if isinstance(node.ctx, ast.Load):
                add(node.slice, node, False, "subscript")
        elif isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Attribute) and is_environ(f.value) and f.attr in ("get", "pop", "setdefault"):
                if node.args:
                    hd = True if f.attr == "setdefault" else default_given(node, 1)
                    add(node.args[0], node, hd, f.attr)
                continue
            is_getenv = (
                isinstance(f, ast.Attribute)
                and f.attr == "getenv"
                and isinstance(f.value, ast.Name)
                and f.value.id in os_aliases
            ) or (isinstance(f, ast.Name) and f.id in getenv_aliases)
            if is_getenv and not node.args:
                for kw in node.keywords:
                    if kw.arg == "key":
                        add(kw.value, node, default_given(node, 1), "getenv")
            if is_getenv and node.args:
                add(node.args[0], node, default_given(node, 1), "getenv")
        elif isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.In, ast.NotIn)):
            if is_environ(node.comparators[0]):
                add(node.left, node, True, "in")
    return out


# ---------------- JS / TS ----------------

_MULTI = ("?.", "??", "||", "...")
_PROTO_METHODS = {"hasOwnProperty", "toString", "valueOf", "constructor", "isPrototypeOf", "propertyIsEnumerable", "__proto__", "__defineGetter__", "__defineSetter__", "__lookupGetter__", "__lookupSetter__"}
_REGEX_PREV_PUNCT = set("(,=:[!&|?{};+-*%<>~^")
_REGEX_PREV_KW = {"return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "yield", "await"}


@dataclass
class Tok:
    kind: str  # IDENT STRING TEMPLATE PUNCT OTHER
    value: str
    line: int


def tokenize_js(src: str) -> list[Tok]:
    toks: list[Tok] = []
    i = 0
    n = len(src)
    line = 1
    BT = chr(96)

    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c in " \t\r\f\v":
            i += 1
            continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j == -1 else j
            continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            end = n if j == -1 else j + 2
            line += src[i:end].count("\n")
            i = end
            continue
        if c in "'\"":
            j = i + 1
            buf = []
            while j < n and src[j] != c and src[j] != "\n":
                if src[j] == "\\" and j + 1 < n:
                    buf.append(src[j + 1])
                    j += 2
                    continue
                buf.append(src[j])
                j += 1
            if j < n and src[j] == c:
                j += 1
            toks.append(Tok("STRING", "".join(buf), line))
            i = j
            continue
        if c == BT:
            j = i + 1
            buf = []
            pieces = []
            start_line = line
            while j < n:
                ch = src[j]
                if ch == "\\":
                    buf.append(src[j : j + 2])
                    j += 2
                    continue
                if ch == BT:
                    j += 1
                    break
                if src.startswith("$" + "{", j):
                    depth = 1
                    k = j + 2
                    while k < n and depth:
                        if src[k] == "{":
                            depth += 1
                        elif src[k] == "}":
                            depth -= 1
                            if depth == 0:
                                break
                        k += 1
                    pieces.append((j + 2, k))
                    line += src[j:k + 1].count("\n")
                    j = k + 1
                    continue
                if ch == "\n":
                    line += 1
                buf.append(ch)
                j += 1
            if not pieces:
                toks.append(Tok("STRING", "".join(buf), start_line))
            else:
                toks.append(Tok("TEMPLATE", "", start_line))
                for a, b in pieces:
                    base = src[:a].count("\n")
                    for t in tokenize_js(src[a:b]):
                        t.line += base
                        toks.append(t)
                    toks.append(Tok("OTHER", "}", start_line))
            i = j
            continue
        if c == "/":
            prev = toks[-1] if toks else None
            regex_ok = (
                prev is None
                or (prev.kind == "PUNCT" and prev.value in _REGEX_PREV_PUNCT)
                or (prev.kind == "IDENT" and prev.value in _REGEX_PREV_KW)
            )
            if regex_ok and prev is not None and prev.kind == "PUNCT" and prev.value == "<":
                regex_ok = False  # JSX closing tag '</name>'
            if regex_ok and prev is not None and prev.kind == "PUNCT" and prev.value == ">":
                regex_ok = False  # after JSX/TS closing '>' a slash is division
            if regex_ok:
                j = i + 1
                in_class = False
                ok = False
                while j < n and src[j] != "\n":
                    if src[j] == "\\":
                        j += 2
                        continue
                    if src[j] == "[":
                        in_class = True
                    elif src[j] == "]":
                        in_class = False
                    elif src[j] == "/" and not in_class:
                        ok = True
                        break
                    j += 1
                if ok:
                    j += 1
                    while j < n and src[j].isalpha():
                        j += 1
                    toks.append(Tok("OTHER", "/", line))
                    i = j
                    continue
            toks.append(Tok("PUNCT", "/", line))
            i += 1
            continue
        if c.isalpha() or c in "_$":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] in "_$"):
                j += 1
            toks.append(Tok("IDENT", src[i:j], line))
            i = j
            continue
        matched = next((p for p in _MULTI if src.startswith(p, i)), None)
        if matched:
            toks.append(Tok("PUNCT", matched, line))
            i += len(matched)
            continue
        if c in ".[](){}:,;=?!+-*%<>&|^~":
            toks.append(Tok("PUNCT", c, line))
            i += 1
            continue
        toks.append(Tok("OTHER", c, line))
        i += 1
    return toks


def scan_js(source: str, file: str) -> ScanResult:
    out = ScanResult()
    try:
        toks = tokenize_js(source)
    except RecursionError:
        out.parse_error = True
        return out
    N = len(toks)

    def t(k):
        return toks[k] if 0 <= k < N else None

    def is_p(k, *vals) -> bool:
        x = t(k)
        return x is not None and x.kind == "PUNCT" and x.value in vals

    def env_object_at(k):
        a, b, c, d, e = t(k), t(k + 1), t(k + 2), t(k + 3), t(k + 4)
        prev = t(k - 1)
        if prev is not None and prev.kind == "PUNCT" and prev.value in (".", "?."):
            return None
        if a and a.kind == "IDENT" and a.value == "process" and b and b.kind == "PUNCT" and b.value in (".", "?.") and c and c.kind == "IDENT" and c.value == "env":
            return k + 3
        if (
            a and a.kind == "IDENT" and a.value == "import" and b and b.value in (".", "?.") and c and c.kind == "IDENT"
            and c.value == "meta" and d and d.value in (".", "?.") and e and e.kind == "IDENT" and e.value == "env"
        ):
            return k + 5
        return None

    def destructure_start(k):
        j = k - 2
        if j >= 0 and not is_p(j, "}"):
            # skip a TypeScript type annotation:  const { A }: Record<string, string> = process.env
            m = j
            guard = 0
            while m >= 0 and guard < 200 and not is_p(m, "}"):
                if is_p(m, ";", "{"):
                    return None
                if is_p(m, "=") and not is_p(m + 1, ">"):
                    return None  # plain assignment ends the statement (arrow '=>' in types may pass)
                m -= 1
                guard += 1
            if m >= 1 and is_p(m, "}") and is_p(m + 1, ":"):
                j = m
        if j < 0 or not is_p(j, "}"):
            return None
        depth = 0
        while j >= 0:
            if is_p(j, "}"):
                depth += 1
            elif is_p(j, "{"):
                depth -= 1
                if depth == 0:
                    return j
            j -= 1
        return None

    aliases: set[str] = set()
    assign_counts: dict[str, int] = {}
    for k in range(N):
        x = toks[k]
        if x.kind == "IDENT" and is_p(k + 1, "=") and not is_p(k + 2, "="):
            assign_counts[x.value] = assign_counts.get(x.value, 0) + 1
    for k in range(N):
        x = toks[k]
        if x.kind == "IDENT" and is_p(k + 1, "="):
            prev = t(k - 1)
            if not (prev and prev.kind == "IDENT" and prev.value in ("const", "let", "var")):
                continue
            end = env_object_at(k + 2)
            if end is None:
                continue
            after = t(end)
            if after is not None and after.kind == "PUNCT" and after.value in (".", "?.", "["):
                continue
            if assign_counts.get(x.value, 0) == 1:
                aliases.add(x.value)

    def default_after(k) -> bool:
        return is_p(k, "??", "||")

    def record_access(end) -> None:
        k = end
        if is_p(k, "?."):
            k += 1
            nx = t(k)
            if nx is not None and nx.kind == "IDENT":
                if nx.value not in _PROTO_METHODS:
                    out.refs.append(Ref(nx.value, file, nx.line, default_after(k + 1), False, "dot"))
                return
            if not is_p(k, "["):
                return
            k += 1
        elif is_p(k, "."):
            nx = t(k + 1)
            if nx is not None and nx.kind == "IDENT":
                if nx.value not in _PROTO_METHODS:
                    out.refs.append(Ref(nx.value, file, nx.line, default_after(k + 2), False, "dot"))
            return
        elif is_p(k, "["):
            k += 1
        else:
            return
        inner = t(k)
        if inner is not None and inner.kind == "STRING" and is_p(k + 1, "]"):
            out.refs.append(Ref(inner.value, file, inner.line, default_after(k + 2), False, "bracket"))
        else:
            ln = inner.line if inner is not None else 0
            out.refs.append(Ref(None, file, ln, True, True, "dynamic_bracket"))

    def parse_destructure(start, eq) -> None:
        j = start + 1
        depth = 0
        entries: list[list[Tok]] = [[]]
        while j < eq:
            tk = toks[j]
            if tk.kind == "PUNCT" and tk.value in "{[(":
                depth += 1
            elif tk.kind == "PUNCT" and tk.value in "}])":
                if depth == 0:
                    break
                depth -= 1
            if depth == 0 and tk.kind == "PUNCT" and tk.value == ",":
                entries.append([])
            else:
                entries[-1].append(tk)
            j += 1
        for e in entries:
            if not e:
                continue
            if e[0].kind == "PUNCT" and e[0].value == "...":
                out.refs.append(Ref(None, file, e[0].line, True, True, "rest_destructure"))
                continue
            first = e[0]
            if first.kind not in ("IDENT", "STRING"):
                out.refs.append(Ref(None, file, first.line, True, True, "computed_destructure"))
                continue
            hd = any(x.kind == "PUNCT" and x.value == "=" for x in e)
            out.refs.append(Ref(first.value, file, first.line, hd, False, "destructure"))

    def alias_at(k) -> bool:
        x = t(k)
        prev = t(k - 1)
        return (
            x is not None and x.kind == "IDENT" and x.value in aliases
            and not (prev is not None and prev.kind == "PUNCT" and prev.value in (".", "?."))
        )

    for k in range(N):
        end = env_object_at(k)
        if end is None and alias_at(k):
            end = k + 1
        if end is not None:
            prev = t(k - 1)
            nx = t(end)
            if prev is not None and prev.kind == "PUNCT" and prev.value == "=" and not (
                nx is not None and nx.kind == "PUNCT" and nx.value in (".", "?.", "[")
            ):
                st = destructure_start(k)
                if st is not None:
                    parse_destructure(st, k - 1)
                    continue
            if nx is not None and nx.kind == "PUNCT" and nx.value in (".", "?.", "["):
                record_access(end)
                continue
            if prev is not None and prev.value == "(":
                p2, p3 = t(k - 2), t(k - 3)
                if p2 is not None and p2.value in ("keys", "entries", "values") and p3 is not None and p3.value == ".":
                    out.refs.append(Ref(None, file, toks[k].line, True, True, "enumeration"))
            continue
        x = toks[k]
        if (
            x.kind == "IDENT" and x.value == "Deno" and is_p(k + 1, ".") and t(k + 2) is not None and t(k + 2).value == "env"
            and is_p(k + 3, ".") and t(k + 4) is not None and t(k + 4).kind == "IDENT"
        ):
            meth = t(k + 4).value
            if meth in ("get", "has") and is_p(k + 5, "("):
                arg = t(k + 6)
                if arg is not None and arg.kind == "STRING" and is_p(k + 7, ")"):
                    hd = meth == "has" or default_after(k + 8)
                    out.refs.append(Ref(arg.value, file, arg.line, hd, False, "deno"))
                else:
                    out.refs.append(Ref(None, file, x.line, True, True, "deno_dynamic"))
            elif meth == "toObject":
                out.refs.append(Ref(None, file, x.line, True, True, "deno_toObject"))
    return out

