<!-- mcp-name: io.github.voni1004-png/envdrift-mcp -->
# envdrift-mcp

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-voni1004-png-envdrift-mcp-2d02eab7/badge.svg)](https://www.tensorblock.co/mcp/servers/github-voni1004-png-envdrift-mcp-2d02eab7)

[![envdrift-mcp on Glama](https://glama.ai/mcp/servers/voni1004-png/envdrift-mcp/badges/score.svg)](https://glama.ai/mcp/servers/voni1004-png/envdrift-mcp)

**Zero-leak environment variable gate for AI agents.** Check `.env` / `.env.example` / code drift and env contracts **without ever returning secret values**.

When an AI coding agent opens `.env` to see what is configured, every secret in it lands in the model context. `envdrift-mcp` reads those files locally and returns only key names, value classes (e.g. `url`, `port`, `placeholder`), masked lengths, and structured PASS/WARN/FAIL findings.

## Features

- **Never returns values.** Outputs contain key names, `value_class`, `<redacted:len=N>` masks and rule names only. An output leak guard discards any response that would contain a raw value.
- **Drift detection** between Python / JavaScript / TypeScript code references (`os.environ`, `os.getenv`, `process.env`, `import.meta.env`, `Deno.env`) and `.env` / `.env.example`.
- **Contract validation**: required keys, types (`string, integer, number, boolean, port, url, email, uuid, json, enum, path`), enum, safe regex patterns (ReDoS-checked), min/max.
- **Environment comparison** by key set, value class and leftover placeholders (never value equality).
- **Lossless `.env.example` sync**: preserves comments, blank lines, key order and line endings, and writes safe placeholders instead of real values.
- **Pure Python**: only the `mcp` SDK is required; no external binaries.
- **Agent-ready metadata**: `llms.txt`, `skills/envdrift/SKILL.md`, `server.json`, `smithery.yaml`, `mcp.json`, `.mcp.json`.

## Install & Run

```bash
# Directly from GitHub (works before PyPI publication)
uvx --from git+https://github.com/voni1004-png/envdrift-mcp.git envdrift-mcp     # MCP server (stdio)
uvx --from git+https://github.com/voni1004-png/envdrift-mcp.git envdrift inspect .env

# After PyPI publication
uvx envdrift-mcp
```

### MCP configuration (Claude Code, Cursor, Codex, etc.)

```json
{
  "mcpServers": {
    "envdrift": {
      "command": "uvx",
      "args": ["--from", "git+https://github.com/voni1004-png/envdrift-mcp.git", "envdrift-mcp"],
      "env": { "ENVDRIFT_ALLOWED_DIRS": "/absolute/path/to/project" }
    }
  }
}
```

## MCP Tools (5)

| Tool | Purpose |
| :--- | :--- |
| `env_inspect` | Structure, key metadata (no values), duplicates, empty values, BOM/newline issues, secret-hygiene warnings for example files and public-prefixed keys. |
| `env_scan_drift` | Code references vs `.env` / `.env.example`: missing keys, undocumented keys, unused keys, dynamic references. |
| `env_validate_contract` | Validate values against a JSON contract; returns pass/fail per key only. |
| `env_compare_envs` | Compare two env files (`subset_of_target`, `exact`, `report_only`). |
| `env_sync_example` | Create/update `.env.example` with placeholders. `dry_run=true` by default; overwriting requires `allow_overwrite=true`. |

## CLI

```bash
envdrift inspect .env --json
envdrift scan . --json
envdrift validate .env env.contract.json --json
envdrift compare .env.example .env --mode exact --json
envdrift sync-example .env                 # dry-run preview
envdrift sync-example .env --write         # create .env.example (fails if it exists)
envdrift sync-example .env --write --allow-overwrite
```

Exit codes: `0` PASS/WARN, `1` FAIL, `2` security block or usage error.

## Response format

Every tool returns JSON with `schema_version`, `ok`, `status` (`PASS`/`WARN`/`FAIL`), `summary`, `issues[]` (`code`, `severity`, `location{file,line,key}`, `message`, `fix_hint`), `data`, `next_action`, `truncated`. By default lists are capped at 20 items; `verbose=true` raises the cap to 200.

Code families: `ENV_S###` security blocks, `ENV_E###` errors, `ENV_W###` warnings.

## Contract file example

```json
{
  "schema_version": "1.0.0",
  "allow_extra_keys": true,
  "variables": {
    "APP_ENV": { "type": "enum", "required": true, "enum": ["development", "staging", "production"] },
    "APP_PORT": { "type": "port", "required": true, "min": 1024, "max": 65535 },
    "DATABASE_URL": { "type": "url", "required": true, "schemes": ["postgres", "postgresql"], "secret": true }
  }
}
```

## Security defaults

- Paths are confined to `ENVDRIFT_ALLOWED_DIRS` (default: current working directory). `..`, symlinks/junctions, UNC paths, URLs, Windows reserved names, trailing dots/spaces and control characters are rejected.
- Size caps: env/contract files 1 MiB and 10,000 lines (`ENVDRIFT_MAX_FILE_BYTES`), source files 2 MiB, 5,000 scanned files, depth 20. Symlinked directories are skipped during scans.
- Writes are atomic; existing outputs are not overwritten unless `allow_overwrite=true`.
- Variable interpolation is never executed.

## License

MIT. Korean documentation: [README.ko.md](README.ko.md).
