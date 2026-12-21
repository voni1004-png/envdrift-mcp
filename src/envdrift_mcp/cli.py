
"""CLI for envdrift-mcp."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from . import service as svc
from .sync_example import env_sync_example


def _split(v: str | None) -> list[str] | None:
    if v is None:
        return None
    return [x.strip() for x in v.split(",") if x.strip()]


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", action="store_true", help="print the machine-readable JSON envelope")
    p.add_argument("--verbose", action="store_true", help="include detailed metadata (still no values)")
    p.add_argument("--strict", action="store_true", help="treat warnings as failures")
    p.add_argument("--allowed-dir", action="append", default=None, help="allowed directory (repeatable)")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="envdrift", description="Zero-leak environment variable drift and contract gate.")
    ap.add_argument("--version", action="version", version=f"envdrift {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("inspect", help="inspect a .env file without revealing values")
    p.add_argument("env_path")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--example", dest="is_example", action="store_true", default=None)
    g.add_argument("--no-example", dest="is_example", action="store_false")
    p.add_argument("--no-hygiene", action="store_true")
    _common(p)

    p = sub.add_parser("scan", help="compare code references with .env / .env.example")
    p.add_argument("project_dir", nargs="?", default=".")
    p.add_argument("--env", dest="env_path", default=None)
    p.add_argument("--example", dest="example_path", default=None)
    p.add_argument("--languages", default=None, help="comma list: python,js,ts")
    p.add_argument("--ignore-keys", default=None)
    p.add_argument("--fail-on-unused", action="store_true")
    _common(p)

    p = sub.add_parser("validate", help="validate a .env file against a JSON contract")
    p.add_argument("env_path")
    p.add_argument("contract_path")
    _common(p)

    p = sub.add_parser("compare", help="compare two env files by keys/classes")
    p.add_argument("base_path")
    p.add_argument("target_path")
    p.add_argument("--mode", default="subset_of_target", choices=["exact", "subset_of_target", "report_only"])
    p.add_argument("--ignore-keys", default=None)
    _common(p)

    p = sub.add_parser("sync-example", help="create/update .env.example from .env with safe placeholders")
    p.add_argument("source_env_path")
    p.add_argument("--example", dest="example_path", default=".env.example")
    p.add_argument("--contract", dest="contract_path", default=None)
    p.add_argument("--deleted-key-policy", default="comment_out", choices=["comment_out", "keep", "remove"])
    p.add_argument("--write", action="store_true", help="actually write (default is dry-run)")
    p.add_argument("--allow-overwrite", action="store_true")
    _common(p)
    return ap


def _print_human(res: dict) -> None:
    print(f"[{res['status']}] {res['summary'].get('headline', '')}")
    for i in res.get("issues", []):
        loc = i.get("location") or {}
        where = loc.get("file") or ""
        if loc.get("line"):
            where += f":{loc['line']}"
        print(f"  {i['severity'].upper():7} {i['code']} {where} {i['message']}")
    if res.get("truncated"):
        print("  (output truncated; use --verbose or --json)")
    print(f"next: {res.get('next_action', '')}")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass
    ap = build_parser()
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 0 if e.code == 0 else 2
    if a.allowed_dir:
        os.environ["ENVDRIFT_ALLOWED_DIRS"] = os.pathsep.join(a.allowed_dir)
    try:
        if a.cmd == "inspect":
            res = svc.env_inspect(a.env_path, is_example=a.is_example, check_hygiene=not a.no_hygiene, strict=a.strict, verbose=a.verbose)
        elif a.cmd == "scan":
            res = svc.env_scan_drift(a.project_dir, env_path=a.env_path, example_path=a.example_path, languages=_split(a.languages), ignore_keys=_split(a.ignore_keys), fail_on_unused=a.fail_on_unused, strict=a.strict, verbose=a.verbose)
        elif a.cmd == "validate":
            res = svc.env_validate_contract(a.env_path, a.contract_path, strict=a.strict, verbose=a.verbose)
        elif a.cmd == "compare":
            res = svc.env_compare_envs(a.base_path, a.target_path, mode=a.mode, ignore_keys=_split(a.ignore_keys), strict=a.strict, verbose=a.verbose)
        else:
            res = env_sync_example(a.source_env_path, example_path=a.example_path, contract_path=a.contract_path, deleted_key_policy=a.deleted_key_policy, dry_run=not a.write, allow_overwrite=a.allow_overwrite, strict=a.strict, verbose=a.verbose)
    except Exception:
        res = svc.error_envelope(a.cmd, "ENV_E999", "Internal error while processing the request.")
    if a.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    else:
        _print_human(res)
    codes = [i["code"] for i in res.get("issues", [])]
    if any(c.startswith("ENV_S") for c in codes):
        return 2
    if res["status"] == "FAIL":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

