
"""Lossless .env.example synchronization. Source values are never copied."""

from __future__ import annotations

import re

from pathlib import Path

from . import redaction as rd
from .contract import ContractError, load_contract
from .parser import Line, ParsedEnv, parse_env_bytes, _split_lines
from .security import (
    SecurityError,
    atomic_write_bytes,
    relative_display,
    resolve_input_file,
    resolve_optional_file,
    resolve_output_file,
    safe_read_bytes,
)
from .service import Ctx, _file_issues, envelope, error_envelope, issue

SECRET_WORDS = ("SECRET", "TOKEN", "PASSWORD", "PASSWD", "PRIVATE", "API_KEY", "APIKEY", "CREDENTIAL")
ADDED_HEADER = "# Added by envdrift"


class _Doc:
    """Physical lines of a file plus logical mapping."""

    def __init__(self, data: bytes, parsed: ParsedEnv) -> None:
        text = data.decode("utf-8")
        bom = text.startswith("\ufeff")
        if bom:
            text = text[1:]
        self.bom = bom
        parts, style, trailing = _split_lines(text)
        self.phys = [a + b for a, b in parts]  # each physical line with its ending
        self.nl = "\r\n" if style == "crlf" else "\n"
        self.trailing = trailing
        # logical entries: (start_idx, end_idx_exclusive, Line)
        self.entries: list[tuple[int, int, Line]] = []
        for ln in parsed.lines:
            s = ln.line_no - 1
            e = (ln.line_end or ln.line_no)
            self.entries.append((s, e, ln))
        self.parsed = parsed


def _is_secret_value(key: str, v: str) -> bool:
    return (
        rd.is_sensitive_key(key)
        or rd.known_token_format(v)
        or rd.credential_in_uri(v)
        or rd.classify(key, v) == "secret_like"
    )


def _prefix(key: str) -> str:
    return key.split("_", 1)[0] if "_" in key else key


def make_placeholder(key: str, value: str, spec: dict | None) -> tuple[str, str]:
    """Return (placeholder_text, kind). Never derived from the source value except its class."""
    cls = rd.classify(key, value)
    if spec:
        if spec.get("default") is not None and not spec.get("secret") and not rd.known_token_format(spec["default"]) and not rd.credential_in_uri(spec["default"]):
            return spec["default"], "contract_default"
        if spec.get("type") == "enum" and spec.get("enum"):
            return str(spec["enum"][0]), "enum_first"
    secretish = bool(spec and spec.get("secret")) or any(w in key.upper() for w in SECRET_WORDS)
    if secretish:
        return f"<YOUR_{key.upper()}>", "secret_placeholder"
    t = spec.get("type") if spec else None
    kind = t or cls
    if kind == "port":
        return (str(spec["min"]) if spec and spec.get("min") is not None else "8080"), "port_sample"
    if kind == "boolean":
        return "false", "boolean_sample"
    if kind == "integer":
        return (str(spec["min"]) if spec and spec.get("min") is not None else "0"), "integer_sample"
    if kind == "number":
        return "0.0", "number_sample"
    if kind == "url":
        schemes = [s.lower() for s in (spec.get("schemes") or [])] if spec else []
        if any(s in ("postgres", "postgresql") for s in schemes) or key.upper().startswith(("DATABASE", "POSTGRES", "PG")):
            return "postgresql://user:CHANGE_ME@localhost:5432/dbname", "url_sample"
        if any(s in ("redis", "rediss") for s in schemes) or key.upper().startswith("REDIS"):
            return "redis://localhost:6379/0", "url_sample"
        return "https://example.com", "url_sample"
    if kind == "email":
        return "user@example.com", "email_sample"
    if kind == "uuid":
        return "00000000-0000-0000-0000-000000000000", "uuid_sample"
    if kind == "json":
        return "{}", "json_sample"
    if kind == "path":
        return "./path/to/file", "path_sample"
    if kind in ("empty",):
        return "", "empty"
    return "CHANGE_ME", "generic_placeholder"


def _needs_quote(ph: str) -> bool:
    return ph != "" and (ph != ph.strip() or " #" in ph or "\n" in ph or ph.startswith(("#", "'", '"')))


def _render_assignment(ln: Line, placeholder: str, nl: str, ending: str | None = None, secrets: set[str] | None = None) -> str:
    val = placeholder
    if ln.quote == "'" and "'" not in val:
        val = f"'{val}'"
    elif ln.quote == '"' or "\n" in val:
        val = '"' + val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'
    elif _needs_quote(val):
        val = f'"{val}"'
    s = f"{ln.indent}{'export ' if ln.export else ''}{ln.key}={val}"
    if ln.inline_comment:
        s += f" {_sanitize_comment(ln.inline_comment, secrets or set())}"
    return s + (ln.ending if ending is None else ending)


def _sanitize_entry(ent: dict, secrets: set[str]) -> str:
    """Sanitize only the comment part of an assignment entry (never rewrite the example value itself here)."""
    ln = ent["ln"]
    text = ent["text"]
    ic = ln.inline_comment
    if not ic:
        return text
    idx = text.rfind(ic)
    if idx == -1:
        return text
    return text[:idx] + _sanitize_comment(ic, secrets) + text[idx + len(ic):]


def _comment_has_secret(text: str, secrets: set[str]) -> bool:
    return any(v in text for v in secrets)


_TOKEN_FINDERS = list(rd._KNOWN_TOKEN_RES)
_URI_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^:/\s@]+:)([^@/\s]{4,})(@)")
_COMMENTED_ASSIGN_RE = re.compile(r"^(\s*#\s*(?:\[REMOVED\]\s*)?(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)(.*?)(\s*)$")


def _redact_uri_creds(text: str) -> str:
    def _sub(m):
        pw = m.group(2)
        if pw.lower() in rd._URI_PLACEHOLDER_PW or rd.is_placeholder(pw):
            return m.group(0)
        return m.group(1) + "<redacted>" + m.group(3)
    return _URI_CRED_RE.sub(_sub, text)


def _sanitize_comment(text: str, secrets: set[str]) -> str:
    for v in sorted(secrets, key=len, reverse=True):
        if v in text:
            text = text.replace(v, "<redacted>")
    for rx in _TOKEN_FINDERS:
        text = rx.sub("<redacted>", text)
    text = _redact_uri_creds(text)
    # commented-out assignments such as '# OLD_API_KEY=...'
    out = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        eol = line[len(body):]
        m = _COMMENTED_ASSIGN_RE.match(body)
        if m:
            key, val = m.group(2), m.group(3).strip()
            raw_val = val.strip("'\"")
            if raw_val and not rd.is_placeholder(raw_val) and (rd.is_sensitive_key(key) or rd.known_token_format(raw_val) or rd.high_entropy_sensitive(key, raw_val)):
                line = m.group(1) + "<redacted>" + eol
        out.append(line)
    return "".join(out)


def env_sync_example(
    source_env_path: str,
    example_path: str = ".env.example",
    contract_path: str | None = None,
    deleted_key_policy: str = "comment_out",
    dry_run: bool = True,
    allow_overwrite: bool = False,
    strict: bool = False,
    verbose: bool = False,
) -> dict:
    tool = "env_sync_example"
    ctx = Ctx()
    if deleted_key_policy not in ("comment_out", "keep", "remove"):
        return error_envelope(tool, "ENV_E403", "deleted_key_policy must be comment_out, keep or remove.")
    try:
        src_path = resolve_input_file(source_env_path)
        src_bytes = safe_read_bytes(src_path)
        src = parse_env_bytes(src_bytes)
        ctx.add_parsed(src)
        ex_real = resolve_optional_file(example_path)
        ex_bytes = safe_read_bytes(ex_real) if ex_real else None
        ex = parse_env_bytes(ex_bytes) if ex_bytes is not None else None
        if ex is not None:
            ctx.add_parsed(ex)
        contract = None
        if contract_path is not None:
            cp = resolve_input_file(contract_path)
            try:
                contract = load_contract(safe_read_bytes(cp))
            except ContractError as e:
                return error_envelope(tool, e.code, e.message, e.hint)
    except SecurityError as e:
        return error_envelope(tool, e.code, e.message, e.hint)

    sd = relative_display(src_path)
    issues = [i for i in _file_issues(src, sd) if i["severity"] == "error"]
    if ex is not None:
        issues += [i for i in _file_issues(ex, relative_display(ex_real)) if i["severity"] == "error"]
    if issues:
        return envelope(tool, issues, {"headline": "Cannot sync: source or example has syntax errors.", "counts": {}}, {"written": False}, "Fix the syntax errors reported above, then rerun.", strict, verbose, ctx)

    variables = contract["variables"] if contract else {}
    # values that must never appear in output comments
    secrets: set[str] = set()
    for ln in src.assignments:
        v = ln.value.reveal() if ln.value else ""
        if len(v) >= 6 and rd.classify(ln.key, v) not in ("placeholder", "boolean", "integer", "port") and _is_secret_value(ln.key, v):
            secrets.add(v)

    if ex is not None:
        for ln in ex.assignments:
            v = ln.value.reveal() if ln.value else ""
            if len(v) >= 6 and rd.classify(ln.key, v) not in ("placeholder", "boolean", "integer", "port") and _is_secret_value(ln.key, v):
                secrets.add(v)
    src_eff = src.effective()
    src_order = list(src_eff)
    added: list[dict] = []
    removed: list[str] = []
    preserved: list[str] = []
    sanitized: list[str] = []

    def ph_for(key: str) -> tuple[str, str]:
        ln = src_eff.get(key)
        v = ln.value.reveal() if ln is not None and ln.value else ""
        return make_placeholder(key, v, variables.get(key))

    if ex is None:
        doc = _Doc(src_bytes, src)
        out_lines: list[str] = []
        seen_keys: set[str] = set()
        for s, e, ln in doc.entries:
            if ln.kind == "ASSIGN":
                if src_eff.get(ln.key) is not ln:
                    continue  # drop earlier duplicate definitions
                ph, kind = ph_for(ln.key)
                out_lines.append(_render_assignment(ln, ph, doc.nl, secrets=secrets, ending=doc.phys[e - 1][len(doc.phys[e - 1].rstrip("\r\n")):] if e - 1 < len(doc.phys) else "\n"))
                added.append({"key": ln.key, "placeholder_kind": kind})
            elif ln.kind in ("COMMENT", "BLANK"):
                raw = "".join(doc.phys[s:e])
                out_lines.append(_sanitize_comment(raw, secrets))
            else:
                out_lines.append("".join(doc.phys[s:e]))
        content = "".join(out_lines)
        if doc.bom:
            pass  # never carry BOM into the example
    else:
        doc = _Doc(ex_bytes, ex)
        ex_eff = ex.effective()
        out_lines = []
        # Build entries with text
        entries = []
        for s, e, ln in doc.entries:
            entries.append({"s": s, "e": e, "ln": ln, "text": "".join(doc.phys[s:e]), "drop": False})
        last_effective_idx: dict[str, int] = {}
        for i, ent in enumerate(entries):
            ln = ent["ln"]
            if ln.kind == "ASSIGN" and ex_eff.get(ln.key) is ln:
                last_effective_idx[ln.key] = i

        for i, ent in enumerate(entries):
            ln = ent["ln"]
            if ln.kind != "ASSIGN":
                if ln.kind == "COMMENT":
                    ent["text"] = _sanitize_comment(ent["text"], secrets)
                continue
            key = ln.key
            v = ln.value.reveal() if ln.value else ""
            if key in src_eff:
                if last_effective_idx.get(key) == i:
                    preserved.append(key)
                rule = rd.hygiene_rule(key, v, True, rd.is_public_key(key))
                unsafe = rule is not None or _comment_has_secret(_sanitize_comment(ent["text"], set()), secrets) and bool(v) and v in ent["text"] and (rd.is_sensitive_key(key) or rd.known_token_format(v))
                if unsafe:
                    ph, kind = ph_for(key) if key in src_eff else ("CHANGE_ME", "generic_placeholder")
                    if rd.is_placeholder(ph):
                        pass
                    ent["text"] = _render_assignment(ln, ph, doc.nl, ending=_ending_of(doc, ent), secrets=secrets)
                    sanitized.append(key)
                    issues.append(issue("ENV_W601", "warning", relative_display(ex_real), ln.line_no, key, f"Existing example value for '{key}' looked like a real secret and was replaced by a safe placeholder.", "Rotate the credential if the example file was committed."))
                else:
                    ent["text"] = _sanitize_entry(ent, secrets)
            else:
                if deleted_key_policy == "keep":
                    rule = rd.hygiene_rule(key, v, True, rd.is_public_key(key))
                    if rule is not None:
                        ent["text"] = _render_assignment(ln, f"<YOUR_{key.upper()}>", doc.nl, ending=_ending_of(doc, ent), secrets=secrets)
                        sanitized.append(key)
                        issues.append(issue("ENV_W601", "warning", relative_display(ex_real), ln.line_no, key, f"Kept example value for removed key '{key}' looked like a real secret and was replaced by a safe placeholder.", "Rotate the credential if the example file was committed."))
                    else:
                        ent["text"] = _sanitize_entry(ent, secrets)
                elif deleted_key_policy == "remove":
                    ent["drop"] = True
                    if key not in removed:
                        removed.append(key)
                else:
                    if key not in removed:
                        removed.append(key)
                    pieces = []
                    for pi in range(ent["s"], ent["e"]):
                        raw = doc.phys[pi]
                        body = raw.rstrip("\r\n")
                        end = raw[len(body):]
                        if body.lstrip(" \t").startswith("# [REMOVED]"):
                            pieces.append(raw)
                        else:
                            pieces.append("# [REMOVED] " + body.lstrip(" \t") + end)
                    txt = "".join(pieces)
                    suspicious = bool(v) and not rd.is_placeholder(v) and (
                        rd.hygiene_rule(key, v, True, rd.is_public_key(key)) is not None
                        or rd.known_token_format(v)
                        or rd.credential_in_uri(v)
                        or rd.high_entropy_sensitive(key, v)
                        or (rd.is_sensitive_key(key) and len(v) >= 8)
                    )
                    if suspicious:
                        txt = "# [REMOVED] " + f"{key}=<redacted>" + _ending_of(doc, ent)
                        sanitized.append(key)
                    ent["text"] = _sanitize_comment(txt, secrets)

        # additions
        new_keys = [k for k in src_order if k not in ex_eff]
        inserts_after: dict[int, list[str]] = {}
        tail: list[str] = []
        # map key -> last entry index of its prefix group (effective assignments)
        def group_last_index(prefix: str) -> int | None:
            idx = None
            for i, ent in enumerate(entries):
                ln = ent["ln"]
                if ln.kind == "ASSIGN" and _prefix(ln.key) == prefix:
                    idx = i
            return idx

        nl = doc.nl
        for k in new_keys:
            ph, kind = ph_for(k)
            src_ln = src_eff[k]
            line_text = _render_assignment(Line("ASSIGN", "", nl, 0, key=k, quote="", export=src_ln.export), ph, nl, ending=nl)
            added.append({"key": k, "placeholder_kind": kind})
            gi = group_last_index(_prefix(k)) if "_" in k else None
            if gi is not None:
                inserts_after.setdefault(gi, []).append(line_text)
            else:
                tail.append(line_text)

        result: list[str] = []
        for i, ent in enumerate(entries):
            if not ent["drop"]:
                t = ent["text"]
                if t and not t.endswith(("\n", "\r")) and (i < len(entries) - 1 or inserts_after.get(i) or tail):
                    t += nl
                result.append(t)
            for extra in inserts_after.get(i, []):
                result.append(extra)
        if tail:
            joined = "".join(result)
            if joined and not joined.endswith(("\n", "\r")):
                result.append(nl)
            if joined.strip():
                if not joined.endswith((nl + nl, "\n\n")):
                    result.append(nl)
            has_header = any(ADDED_HEADER in x for x in result)
            if not has_header:
                result.append(ADDED_HEADER + nl)
            result.extend(tail)
        content = "".join(result)
        if deleted_key_policy == "remove":
            content = re.sub(r"(?:\r?\n|\r){3,}", lambda m: doc.nl * 2, content)

    changed = True
    if ex_bytes is not None:
        changed = content.encode("utf-8") != ex_bytes
    elif not content:
        changed = False

    leak = any(v in content for v in secrets) or any(rx.search(content) for rx in _TOKEN_FINDERS)
    if leak:
        return error_envelope(tool, "ENV_S010", "Sync aborted: the generated example could contain a raw secret value.", "Remove secrets from comments in the source file, then retry.")

    written = False
    target_disp = example_path if ex_real is None else relative_display(ex_real)
    if not dry_run:
        try:
            target = resolve_output_file(example_path if ex_real is None else str(ex_real), allow_overwrite if ex_real is not None else False)
            if changed or ex_real is None:
                atomic_write_bytes(target, content.encode("utf-8"), allow_overwrite=allow_overwrite and ex_real is not None)
                written = True
            target_disp = relative_display(target)
        except SecurityError as e:
            return error_envelope(tool, e.code, e.message, e.hint)
    elif changed:
        issues.append(issue("ENV_W501", "warning", target_disp, None, None, "Pending changes were computed but not written (dry_run=true).", "Review the plan, then rerun with dry_run=false (and allow_overwrite=true if the example already exists)."))

    summary = {
        "headline": f".env.example sync {'written' if written else 'preview'}: added={len(added)}, removed_or_commented={len(removed)}, preserved={len(preserved)}, sanitized={len(sanitized)}",
        "counts": {
            "added_keys": len(added),
            "removed_or_commented_keys": len(removed),
            "preserved_keys": len(preserved),
            "sanitized_secret_values": len(sanitized),
        },
    }
    data = {
        "example_path": target_disp,
        "written": written,
        "dry_run": dry_run,
        "changed": changed,
        "deleted_key_policy": deleted_key_policy,
        "added": added,
        "removed_or_commented": removed,
    }
    if verbose:
        data["preserved"] = preserved
        data["sanitized"] = sanitized
    if written:
        nxt = "Review the example file with git diff and run env_inspect on it for hygiene."
    elif dry_run and changed:
        nxt = "Rerun env_sync_example with dry_run=false to write (set allow_overwrite=true only if replacing an existing example is intended)."
    else:
        nxt = "Example file is already in sync."
    return envelope(tool, issues, summary, data, nxt, strict, verbose, ctx)


def _ending_of(doc: _Doc, ent: dict) -> str:
    idx = ent["e"] - 1
    if 0 <= idx < len(doc.phys):
        raw = doc.phys[idx]
        body = raw.rstrip("\r\n")
        return raw[len(body):]
    return doc.nl

