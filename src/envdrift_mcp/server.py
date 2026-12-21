
"""FastMCP stdio server for envdrift-mcp."""

from __future__ import annotations

import json
import logging
import sys

from mcp.server.fastmcp import FastMCP

from . import service as svc
from .sync_example import env_sync_example as _sync

logging.basicConfig(stream=sys.stderr, level=logging.WARNING)

mcp = FastMCP("envdrift-mcp")


def _dump(res: dict) -> str:
    return json.dumps(res, ensure_ascii=False, indent=2)


def _guard(tool: str, fn, **kw) -> str:
    try:
        return _dump(fn(**kw))
    except Exception:  # never leak exception text (may contain values)
        return _dump(svc.error_envelope(tool, "ENV_E999", "Internal error while processing the request."))


@mcp.tool()
def env_inspect(env_path: str, is_example: bool | None = None, check_hygiene: bool = True, strict: bool = False, verbose: bool = False) -> str:
    """Inspect a .env file's structure and key metadata WITHOUT returning any values: keys, value classes, masked lengths, duplicates, empty values, BOM/newline issues and secret-hygiene warnings for example files or public-prefixed keys. Use this instead of reading .env directly."""
    return _guard("env_inspect", svc.env_inspect, env_path=env_path, is_example=is_example, check_hygiene=check_hygiene, strict=strict, verbose=verbose)


@mcp.tool()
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
) -> str:
    """Compare environment variables referenced in Python/JS/TS code (os.environ, os.getenv, process.env, import.meta.env, Deno.env) with .env and .env.example. Reports keys missing in .env, missing in .env.example, unused keys and dynamic references. Never returns values."""
    return _guard("env_scan_drift", svc.env_scan_drift, project_dir=project_dir, env_path=env_path, example_path=example_path, languages=languages, include_globs=include_globs, exclude_dirs=exclude_dirs, ignore_keys=ignore_keys, fail_on_unused=fail_on_unused, strict=strict, verbose=verbose)


@mcp.tool()
def env_validate_contract(env_path: str, contract_path: str, strict: bool = False, verbose: bool = False) -> str:
    """Validate .env values against a JSON contract (required, allow_empty, type: string/integer/number/boolean/port/url/email/uuid/json/enum/path, enum, pattern, min/max, schemes). Returns only pass/fail per key; values are never returned."""
    return _guard("env_validate_contract", svc.env_validate_contract, env_path=env_path, contract_path=contract_path, strict=strict, verbose=verbose)


@mcp.tool()
def env_compare_envs(
    base_path: str,
    target_path: str,
    mode: str = "subset_of_target",
    check_class_mismatch: bool = True,
    flag_placeholder_in_target: bool = True,
    ignore_keys: list[str] | None = None,
    strict: bool = False,
    verbose: bool = False,
) -> str:
    """Compare two env files (e.g. .env.example vs .env, or dev vs prod) by key set, value class and placeholder/empty state. Modes: subset_of_target, exact, report_only. Values and value equality are never revealed."""
    return _guard("env_compare_envs", svc.env_compare_envs, base_path=base_path, target_path=target_path, mode=mode, check_class_mismatch=check_class_mismatch, flag_placeholder_in_target=flag_placeholder_in_target, ignore_keys=ignore_keys, strict=strict, verbose=verbose)


@mcp.tool()
def env_sync_example(
    source_env_path: str,
    example_path: str = ".env.example",
    contract_path: str | None = None,
    deleted_key_policy: str = "comment_out",
    dry_run: bool = True,
    allow_overwrite: bool = False,
    strict: bool = False,
    verbose: bool = False,
) -> str:
    """Create or update .env.example from .env while preserving comments, blank lines, key order and line endings. Real values are replaced by safe placeholders. dry_run=true by default; writing over an existing file requires allow_overwrite=true."""
    return _guard("env_sync_example", _sync, source_env_path=source_env_path, example_path=example_path, contract_path=contract_path, deleted_key_policy=deleted_key_policy, dry_run=dry_run, allow_overwrite=allow_overwrite, strict=strict, verbose=verbose)


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()

