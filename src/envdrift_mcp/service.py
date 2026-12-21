
"""Tool implementations shared by the MCP server and the CLI."""

from __future__ import annotations

import fnmatch
import json
import os
from pathlib import Path

from . import redaction as rd
from .contract import ContractError, check_range, check_type, load_contract
from .parser import KEY_RE, ParsedEnv, parse_env_bytes
from .scanner import scan_js, scan_python
from .security import (
    SOURCE_FILE_MAX_BYTES,
    SecurityError,
    _is_link_or_junction,
    atomic_write_bytes,
    get_allowed_dirs,
    relative_display,
    resolve_dir,
    resolve_input_file,
    resolve_optional_file,
    resolve_output_file,
    safe_read_bytes,
)

SCHEMA_VERSION = "1.0.0"
DEFAULT_EXCLUDE_DIRS = [".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".mypy_cache", ".pytest_cache", "env", ".tox", "coverage", "target"]
DEFAULT_IGNORE_KEYS = ["NODE_ENV", "PATH", "HOME", "USER", "SHELL", "PWD", "CI", "TZ", "LANG", "PYTHONUNBUFFERED"]
PY_EXT = {".py", ".pyi"}
JS_EXT = {".js", ".mjs", ".cjs", ".jsx"}
TS_EXT = {".ts", ".mts", ".cts", ".tsx"}
MAX_SCAN_FILES = 5000
MAX_SCAN_DEPTH = 20

_SIMPLE_CLASSES = {"empty", "whitespace_only", "boolean", "port", "placeholder"}


class Ctx:
    """Collects values seen during a call for the output leak guard."""

    def __init__(self) -> None:
        self.values: set[str] = set()

    def add_parsed(self, p: ParsedEnv) -> None:
        for ln in p.assignments:
            if ln.value is None:
                continue
            v = ln.value.reveal()
            cls = rd.classify(ln.key, v)
            if len(v) >= 6 and cls not in _SIMPLE_CLASSES:
                self.values.add(v)


def issue(code: str, severity: str, file: str | None, line: int | None, key: str | None, message: str, hint: str) -> dict:
    return {
        "code": code,
        "severity": severity,
        "location": {"file": file, "line": line, "key": key},
        "message": message,
        "fix_hint": hint,
    }


def envelope(tool: str, issues: list[dict], summary: dict, data: dict, next_action: str, strict: bool, verbose: bool, ctx: Ctx | None) -> dict:
    has_err = any(i["severity"] == "error" for i in issues)
    has_warn = any(i["severity"] == "warning" for i in issues)
    if has_err or (strict and has_warn):
        status = "FAIL"
    elif has_warn:
        status = "WARN"
    else:
        status = "PASS"
    lim_issues = 200 if verbose else 20
    truncated = False
    out_issues = issues
    if len(issues) > lim_issues:
        out_issues = issues[:lim_issues]
        truncated = True
    lim_list = 200 if verbose else 20
    data = dict(data)
    for k, v in list(data.items()):
        if isinstance(v, list) and len(v) > lim_list:
            data[k] = v[:lim_list]
            truncated = True
    counts = summary.setdefault("counts", {})
    counts.setdefault("error_count", sum(1 for i in issues if i["severity"] == "error"))
    counts.setdefault("warning_count", sum(1 for i in issues if i["severity"] == "warning"))
    res = {
        "schema_version": SCHEMA_VERSION,
        "ok": status != "FAIL",
        "tool": tool,
        "status": status,
        "summary": summary,
        "issues": out_issues,
        "data": data,
        "next_action": next_action,
        "truncated": truncated,
    }
    if ctx is not None and ctx.values:
        blob = json.dumps(res, ensure_ascii=False)
        blob2 = json.dumps(res, ensure_ascii=True)
        if any(
            v in blob or json.dumps(v, ensure_ascii=False)[1:-1] in blob or json.dumps(v, ensure_ascii=True)[1:-1] in blob2
            for v in ctx.values
        ):
            return {
                "schema_version": SCHEMA_VERSION,
                "ok": False,
                "tool": tool,
                "status": "FAIL",
                "summary": {"headline": "Output suppressed by the value leak guard.", "counts": {}},
                "issues": [issue("ENV_S010", "error", None, None, None, "The response was discarded because it could expose a raw value.", "Report this as a bug without sharing file contents.")],
                "data": {},
                "next_action": "Do not retry with verbose output; inspect files manually without pasting values into chat.",
                "truncated": False,
            }
    return res


def error_envelope(tool: str, code: str, message: str, hint: str = "") -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": False,
        "tool": tool,
        "status": "FAIL",
        "summary": {"headline": message, "counts": {"error_count": 1, "warning_count": 0}},
        "issues": [issue(code, "error", None, None, None, message, hint or "Check the path, allowed directories and input format.")],
        "data": {},
        "next_action": hint or "Fix the reported input problem and call the tool again.",
        "truncated": False,
    }


def _load_env(path: Path, ctx: Ctx) -> ParsedEnv:
    p = parse_env_bytes(safe_read_bytes(path))
    ctx.add_parsed(p)
    return p


def _file_issues(p: ParsedEnv, disp: str) -> list[dict]:
    return [issue(i["code"], i["severity"], disp, i["line"], i["key"], i["message"], i["fix_hint"]) for i in p.issues]


def _is_example(name: str, flag: bool | None) -> bool:
    return rd.is_example_name(name) if flag is None else bool(flag)


def _hygiene_issues(p: ParsedEnv, disp: str, example: bool, contract_vars: dict | None = None) -> list[dict]:
    out = []
    for key, ln in p.effective().items():
        v = ln.value.reveal() if ln.value else ""
        public = rd.is_public_key(key) or bool(contract_vars and contract_vars.get(key, {}).get("public"))
        r = rd.hygiene_rule(key, v, example, public)
        if r:
            code, rule = r
            scope = "Example file" if code != "ENV_W602" else "Public/client-exposed key"
            out.append(issue(code, "warning", disp, ln.line_no, key, f"{scope} '{disp}' key '{key}' looks like it holds a real secret (rule={rule}, value_length={len(v)}).", "Replace it with a placeholder in committed files and rotate the credential if it was ever committed."))
    return out


def _key_meta(p: ParsedEnv) -> list[dict]:
    out = []
    for ln in p.assignments:
        v = ln.value.reveal() if ln.value else ""
        cls = rd.classify(ln.key, v)
        out.append({
            "key": ln.key, "line": ln.line_no, "value_length": len(v), "value_class": cls,
            "value_masked": rd.masked(cls, len(v)), "quoted": ln.quote or None, "multiline": ln.multiline,
            "export_prefix": ln.export, "has_interpolation": ln.has_interpolation,
        })
    return out


# ---------------- env_inspect ----------------

def env_inspect(env_path: str, is_example: bool | None = None, check_hygiene: bool = True, strict: bool = False, verbose: bool = False) -> dict:
    tool = "env_inspect"
    ctx = Ctx()
    try:
        path = resolve_input_file(env_path)
        p = _load_env(path, ctx)
    except SecurityError as e:
        return error_envelope(tool, e.code, e.message, e.hint)
    disp = relative_display(path)
    example = _is_example(path.name, is_example)
    issues = _file_issues(p, disp)
    if check_hygiene:
        issues += _hygiene_issues(p, disp, example)
    eff = p.effective()
    dist: dict[str, int] = {}
    for k, ln in eff.items():
        c = rd.classify(k, ln.value.reveal() if ln.value else "")
        dist[c] = dist.get(c, 0) + 1
    summary = {
        "headline": f"{disp}: {len(eff)} keys, {sum(1 for i in issues if i['severity']=='error')} errors, {sum(1 for i in issues if i['severity']=='warning')} warnings",
        "counts": {
            "total_lines": p.total_lines,
            "unique_keys": len(eff),
            "duplicate_keys": sum(1 for i in issues if i["code"] == "ENV_W101"),
            "empty_keys": sum(1 for i in issues if i["code"] == "ENV_W102"),
        },
        "file_meta": {"file": disp, "encoding": p.encoding, "has_bom": p.has_bom, "newline_style": p.newline_style, "is_example": example},
    }
    data: dict = {"class_distribution": dist}
    if verbose:
        data["keys"] = _key_meta(p)
    if any(i["severity"] == "error" for i in issues):
        nxt = "Fix the syntax errors at the reported lines, then run env_inspect again."
    elif issues:
        nxt = "Review the warnings; then run env_scan_drift to compare with code references or env_validate_contract to check types."
    else:
        nxt = "No action needed. Optionally run env_scan_drift or env_validate_contract for deeper checks."
    return envelope(tool, issues, summary, data, nxt, strict, verbose, ctx)


# ---------------- env_scan_drift ----------------

def _walk_sources(root: Path, languages: list[str], include_globs: list[str] | None, exclude_dirs: list[str]):
    exts: dict[str, str] = {}
    if "python" in languages:
        exts.update({e: "python" for e in PY_EXT})
    if "js" in languages:
        exts.update({e: "js" for e in JS_EXT})
    if "ts" in languages:
        exts.update({e: "js" for e in TS_EXT})
    files: list[tuple[Path, str]] = []
    skipped = 0
    truncated = False
    excl = set(exclude_dirs)
    base_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        d = Path(dirpath)
        depth = len(d.parts) - base_depth
        keep = []
        for dn in sorted(dirnames):
            if dn in excl or _is_link_or_junction(d / dn):
                continue
            if depth + 1 > MAX_SCAN_DEPTH:
                truncated = True
                continue
            keep.append(dn)
        dirnames[:] = keep
        for fn in sorted(filenames):
            ext = os.path.splitext(fn)[1].lower()
            if ext not in exts:
                continue
            fp = d / fn
            if _is_link_or_junction(fp):
                continue
            rel = fp.relative_to(root).as_posix()
            if include_globs and not any(fnmatch.fnmatch(rel, g) for g in include_globs):
                continue
            try:
                if fp.stat().st_size > SOURCE_FILE_MAX_BYTES:
                    skipped += 1
                    continue
            except OSError:
                skipped += 1
                continue
            if len(files) >= MAX_SCAN_FILES:
                truncated = True
                break
            files.append((fp, exts[ext]))
        if len(files) >= MAX_SCAN_FILES:
            break
    return files, skipped, truncated


def env_scan_drift(
    project_dir: str = ".",
    env_path: str | None = None,
    example_path: str | None = None,
    languages: list[str] | None = None,
    include_globs: list[str] | None = None,
    exclude_dirs: list[str] | None = None,
    ignore_keys: list[str] | None = None,
    fail_on_unused: bool = False,
    strict: bool = False,
    verbose: bool = False,
) -> dict:
    tool = "env_scan_drift"
    ctx = Ctx()
    languages = languages or ["python", "js", "ts"]
    exclude_dirs = DEFAULT_EXCLUDE_DIRS if exclude_dirs is None else list(exclude_dirs)
    ignore = set(DEFAULT_IGNORE_KEYS if ignore_keys is None else ignore_keys)
    try:
        root = resolve_dir(project_dir)
        env_real = resolve_optional_file(env_path) if env_path is not None else resolve_optional_file(str(root / ".env"))
        ex_real = resolve_optional_file(example_path) if example_path is not None else resolve_optional_file(str(root / ".env.example"))
        if env_path is not None and env_real is None:
            raise SecurityError("ENV_E100", "The specified env_path does not exist.")
        if example_path is not None and ex_real is None:
            raise SecurityError("ENV_E100", "The specified example_path does not exist.")
        env_p = _load_env(env_real, ctx) if env_real else None
        ex_p = _load_env(ex_real, ctx) if ex_real else None
    except SecurityError as e:
        return error_envelope(tool, e.code, e.message, e.hint)

    issues: list[dict] = []
    root_disp = relative_display(root)
    if env_p is None and ex_p is None:
        issues.append(issue("ENV_E201", "error", root_disp, None, None, "Neither .env nor .env.example was found to compare against.", "Create .env.example or pass env_path / example_path."))
    for p, real in ((env_p, env_real), (ex_p, ex_real)):
        if p is not None:
            issues += [i for i in _file_issues(p, relative_display(real)) if i["severity"] == "error"]

    files, skipped, walk_trunc = _walk_sources(root, languages, include_globs, exclude_dirs)
    refs = []
    parse_fail = 0
    for fp, lang in files:
        try:
            text = safe_read_bytes(fp, SOURCE_FILE_MAX_BYTES).decode("utf-8", errors="replace")
        except SecurityError:
            skipped += 1
            continue
        disp = relative_display(fp)
        res = scan_python(text, disp) if lang == "python" else scan_js(text, disp)
        if res.parse_error:
            parse_fail += 1
            issues.append(issue("ENV_W202", "warning", disp, None, None, "Source file could not be parsed; skipped.", "Fix the syntax error and rescan."))
        refs += res.refs

    static: dict[str, list] = {}
    dyn = [r for r in refs if r.dynamic]
    for r in refs:
        if not r.dynamic and r.key:
            static.setdefault(r.key, []).append(r)
    for r in dyn:
        issues.append(issue("ENV_W201", "warning", r.file, r.line, None, f"Dynamic environment variable reference ({r.kind}); referenced keys cannot be determined statically.", "Unused-key warnings may be false positives for dynamically referenced keys."))
    if skipped or walk_trunc:
        issues.append(issue("ENV_W205", "warning", root_disp, None, None, f"{skipped} source file(s) skipped due to size/read limits or scan caps reached.", "Narrow project_dir or include_globs."))

    env_keys = set(env_p.effective()) if env_p else set()
    ex_keys = set(ex_p.effective()) if ex_p else set()
    missing_env, missing_ex = [], []
    for key in sorted(static):
        if key in ignore:
            continue
        rs = static[key]
        required = any(not r.has_default for r in rs)
        first = rs[0]
        if env_p is not None and key not in env_keys:
            if required:
                missing_env.append(key)
                issues.append(issue("ENV_E202", "error", first.file, first.line, key, f"Key '{key}' is referenced without a default but is not defined in {relative_display(env_real)}.", f"Add '{key}' to the env file (value never needs to be shared with the agent)."))
            else:
                issues.append(issue("ENV_W204", "warning", first.file, first.line, key, f"Key '{key}' is referenced with a default and is not defined in {relative_display(env_real)}.", "Optional: define it explicitly."))
        if ex_p is not None and key not in ex_keys:
            if required or key not in env_keys:
                missing_ex.append(key)
                issues.append(issue("ENV_E203", "error", first.file, first.line, key, f"Key '{key}' is referenced in code but missing from {relative_display(ex_real)}.", "Run env_sync_example to add it with a safe placeholder."))
            else:
                issues.append(issue("ENV_W204", "warning", first.file, first.line, key, f"Key '{key}' has a code default and exists in .env but is missing from {relative_display(ex_real)}.", "Optional: document it in the example file."))
    unused = []
    defined = {}
    if env_p is not None:
        for k, ln in env_p.effective().items():
            defined.setdefault(k, (relative_display(env_real), ln.line_no))
    if ex_p is not None:
        for k, ln in ex_p.effective().items():
            defined.setdefault(k, (relative_display(ex_real), ln.line_no))
    for key in sorted(defined):
        if key in ignore or key in static:
            continue
        unused.append(key)
        f, ln = defined[key]
        issues.append(issue("ENV_E204" if fail_on_unused else "ENV_W203", "error" if fail_on_unused else "warning", f, ln, key, f"Key '{key}' is defined but no static code reference was found.", "Remove it if obsolete, or add it to ignore_keys if read dynamically or by a framework."))

    summary = {
        "headline": f"Drift scan: {len(files)} files, {len(static)} code keys, missing_in_env={len(missing_env)}, missing_in_example={len(missing_ex)}, unused={len(unused)}, dynamic={len(dyn)}",
        "counts": {
            "files_scanned": len(files),
            "static_code_keys": len(static),
            "dynamic_refs": len(dyn),
            "env_keys": len(env_keys),
            "example_keys": len(ex_keys),
            "missing_in_env": len(missing_env),
            "missing_in_example": len(missing_ex),
            "unused_in_code": len(unused),
        },
    }
    data: dict = {"missing_in_env": missing_env, "missing_in_example": missing_ex, "unused_in_code": unused}
    if verbose:
        data["references"] = [{"key": r.key, "file": r.file, "line": r.line, "has_default": r.has_default, "dynamic": r.dynamic} for r in refs]
    errs = [i for i in issues if i["severity"] == "error"]
    if errs:
        nxt = "Add the missing keys listed in data.missing_in_env / data.missing_in_example (never paste secret values into chat), then rerun env_scan_drift."
    elif issues:
        nxt = "Review warnings; env_sync_example can document keys in .env.example without exposing values."
    else:
        nxt = "No drift detected. Optionally run env_validate_contract to verify value types."
    res = envelope(tool, issues, summary, data, nxt, strict, verbose, ctx)
    if walk_trunc:
        res["truncated"] = True
    return res


# ---------------- env_validate_contract ----------------

def env_validate_contract(env_path: str, contract_path: str, strict: bool = False, verbose: bool = False) -> dict:
    tool = "env_validate_contract"
    ctx = Ctx()
    try:
        ep = resolve_input_file(env_path)
        cp = resolve_input_file(contract_path)
        p = _load_env(ep, ctx)
        try:
            contract = load_contract(safe_read_bytes(cp))
        except ContractError as e:
            return error_envelope(tool, e.code, e.message, e.hint)
    except SecurityError as e:
        return error_envelope(tool, e.code, e.message, e.hint)
    disp = relative_display(ep)
    issues = [i for i in _file_issues(p, disp) if i["severity"] == "error"]
    variables = contract["variables"]
    eff = p.effective()
    checked = 0
    for key, spec in variables.items():
        ln = eff.get(key)
        req = spec.get("required", False)
        if ln is None:
            if req:
                issues.append(issue("ENV_E410", "error", disp, None, key, f"Required key '{key}' is missing.", f"Add '{key}' to the env file."))
            continue
        checked += 1
        v = ln.value.reveal() if ln.value else ""
        if spec.get("deprecated"):
            issues.append(issue("ENV_W402", "warning", disp, ln.line_no, key, f"Key '{key}' is marked deprecated in the contract.", "Plan to remove or replace this key."))
        if v.strip() == "":
            if not spec.get("allow_empty", False):
                if req:
                    issues.append(issue("ENV_E411", "error", disp, ln.line_no, key, f"Required key '{key}' is empty.", "Set a value."))
                else:
                    issues.append(issue("ENV_W401", "warning", disp, ln.line_no, key, f"Optional key '{key}' is empty and the contract does not allow empty values.", "Set a value, remove the key, or set allow_empty=true in the contract."))
            continue
        t = spec["type"]
        if not check_type(t, v, spec):
            issues.append(issue("ENV_E412", "error", disp, ln.line_no, key, f"Key '{key}' does not satisfy type '{t}' (value_class={rd.classify(key, v)}, len={len(v)}).", f"Set '{key}' to a valid {t} value."))
            continue
        if spec.get("enum") is not None and v not in spec["enum"]:
            issues.append(issue("ENV_E413", "error", disp, ln.line_no, key, f"Key '{key}' is not one of the {len(spec['enum'])} allowed enum values.", "Use one of the allowed values from the contract."))
            continue
        if not check_range(t, v, spec):
            issues.append(issue("ENV_E414", "error", disp, ln.line_no, key, f"Key '{key}' is outside the contract min/max bounds.", "Adjust the value to satisfy min/max."))
            continue
        rx = spec.get("_rx")
        if rx is not None:
            if len(v) > 4096:
                issues.append(issue("ENV_E415", "error", disp, ln.line_no, key, f"Key '{key}' exceeds the 4096 character pattern evaluation limit.", "Shorten the value."))
            elif rx.search(v) is None:
                issues.append(issue("ENV_E415", "error", disp, ln.line_no, key, f"Key '{key}' does not match the contract pattern.", "Adjust the value to match the documented pattern."))
    extras = sorted(set(eff) - set(variables))
    for key in extras:
        if contract["allow_extra_keys"]:
            issues.append(issue("ENV_W401", "warning", disp, eff[key].line_no, key, f"Key '{key}' is not defined in the contract.", "Add it to the contract or remove it."))
        else:
            issues.append(issue("ENV_E416", "error", disp, eff[key].line_no, key, f"Key '{key}' is not defined in the contract and allow_extra_keys is false.", "Add it to the contract or remove it."))
    issues += _hygiene_issues(p, disp, _is_example(ep.name, None), variables)
    summary = {
        "headline": f"Contract check on {disp}: {checked} contract keys present, {len(variables)} defined",
        "counts": {"contract_keys": len(variables), "present_contract_keys": checked, "extra_keys": len(extras)},
    }
    errs = any(i["severity"] == "error" for i in issues)
    nxt = "Fix the failing keys (values stay local; only key names are reported) and rerun env_validate_contract." if errs else "Contract satisfied."
    return envelope(tool, issues, summary, {"extra_keys": extras}, nxt, strict, verbose, ctx)


# ---------------- env_compare_envs ----------------

def env_compare_envs(
    base_path: str,
    target_path: str,
    mode: str = "subset_of_target",
    check_class_mismatch: bool = True,
    flag_placeholder_in_target: bool = True,
    ignore_keys: list[str] | None = None,
    strict: bool = False,
    verbose: bool = False,
) -> dict:
    tool = "env_compare_envs"
    ctx = Ctx()
    if mode not in ("exact", "subset_of_target", "report_only"):
        return error_envelope(tool, "ENV_E403", "mode must be one of exact, subset_of_target, report_only.")
    try:
        bp = resolve_input_file(base_path)
        tp = resolve_input_file(target_path)
        b = _load_env(bp, ctx)
        t = _load_env(tp, ctx)
    except SecurityError as e:
        return error_envelope(tool, e.code, e.message, e.hint)
    bd, td = relative_display(bp), relative_display(tp)
    issues = [i for i in _file_issues(b, bd) + _file_issues(t, td) if i["severity"] == "error"]
    ign = set(ignore_keys or [])
    be, te = b.effective(), t.effective()
    bkeys = set(be) - ign
    tkeys = set(te) - ign
    missing = sorted(bkeys - tkeys)
    extra = sorted(tkeys - bkeys)
    for k in missing:
        if mode == "report_only":
            issues.append(issue("ENV_W302", "warning", td, None, k, f"Key '{k}' from base '{bd}' is missing in target '{td}'.", f"Add '{k}' to the target if required."))
        else:
            issues.append(issue("ENV_E301", "error", td, None, k, f"Key '{k}' from base '{bd}' is missing in target '{td}'.", f"Add '{k}' to the target."))
    for k in extra:
        if mode == "exact":
            issues.append(issue("ENV_E302", "error", td, te[k].line_no, k, f"Key '{k}' exists only in target '{td}' (exact mode).", "Remove it or add it to the base."))
        else:
            issues.append(issue("ENV_W301", "warning", td, te[k].line_no, k, f"Key '{k}' exists only in target '{td}'.", "Confirm the extra key is intended."))
    target_is_example = rd.is_example_name(tp.name)
    placeholders = []
    if flag_placeholder_in_target and not target_is_example:
        for k in sorted(tkeys):
            ln = te[k]
            v = ln.value.reveal() if ln.value else ""
            if rd.classify(k, v) == "placeholder":
                placeholders.append(k)
                issues.append(issue("ENV_E303", "error", td, ln.line_no, k, f"Key '{k}' in target '{td}' still holds a placeholder value (len={len(v)}).", "Replace the placeholder with a real value."))
    mism = []
    common = sorted(bkeys & tkeys)
    if check_class_mismatch:
        for k in common:
            cb = rd.classify(k, be[k].value.reveal() if be[k].value else "")
            ct = rd.classify(k, te[k].value.reveal() if te[k].value else "")
            if cb != ct and "placeholder" not in (cb, ct) and "empty" not in (cb, ct):
                mism.append(k)
                issues.append(issue("ENV_W303", "warning", td, te[k].line_no, k, f"Key '{k}' has different value classes (base={cb}, target={ct}).", "Check the target value format."))
            eb = cb in ("empty", "whitespace_only")
            et = ct in ("empty", "whitespace_only")
            if eb != et:
                issues.append(issue("ENV_W304", "warning", td, te[k].line_no, k, f"Key '{k}' is empty in only one of the two files.", "Check whether the empty value is intended."))
    issues += _hygiene_issues(t, td, target_is_example)
    summary = {
        "headline": f"Compare '{bd}' -> '{td}' ({mode}): missing={len(missing)}, extra={len(extra)}, placeholders={len(placeholders)}",
        "counts": {
            "base_keys": len(bkeys), "target_keys": len(tkeys), "common_keys": len(common),
            "missing_in_target": len(missing), "extra_in_target": len(extra),
            "placeholder_in_target": len(placeholders), "class_mismatches": len(mism),
        },
    }
    data = {"missing_in_target": missing, "extra_in_target": extra, "placeholder_in_target": placeholders}
    if verbose:
        data["common_keys"] = common
    errs = any(i["severity"] == "error" for i in issues)
    nxt = "Resolve missing keys and leftover placeholders in the target, then rerun env_compare_envs." if errs else "Key sets are consistent."
    return envelope(tool, issues, summary, data, nxt, strict, verbose, ctx)

