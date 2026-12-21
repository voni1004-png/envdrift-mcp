
"""Real MCP stdio client-server end-to-end tests for envdrift-mcp."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

CANARY = "E2E_CANARY_SECRET_55512345"


def _payload(result) -> dict:
    if getattr(result, "structuredContent", None):
        sc = result.structuredContent
        if isinstance(sc, dict) and "result" in sc and isinstance(sc["result"], str):
            return json.loads(sc["result"])
    return json.loads(result.content[0].text)


def test_mcp_stdio_all_5_tools_e2e(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text(f"APP_PORT=8080\nAPI_KEY={CANARY}\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("APP_PORT=8080\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("import os\nos.environ['APP_PORT']\nos.environ['NEW_KEY']\n", encoding="utf-8")
    (tmp_path / "contract.json").write_text(json.dumps({"schema_version": "1.0.0", "variables": {"APP_PORT": {"type": "port", "required": True}}}), encoding="utf-8")

    async def _run() -> None:
        env = dict(os.environ)
        env["ENVDRIFT_ALLOWED_DIRS"] = str(tmp_path)
        params = StdioServerParameters(command=sys.executable, args=["-m", "envdrift_mcp"], env=env, cwd=str(tmp_path))
        async with stdio_client(params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools = await session.list_tools()
                names = sorted(t.name for t in tools.tools)
                assert names == ["env_compare_envs", "env_inspect", "env_scan_drift", "env_sync_example", "env_validate_contract"]
                for t in tools.tools:
                    assert t.description and t.inputSchema

                calls = [
                    ("env_inspect", {"env_path": ".env", "verbose": True}),
                    ("env_scan_drift", {"project_dir": "."}),
                    ("env_validate_contract", {"env_path": ".env", "contract_path": "contract.json"}),
                    ("env_compare_envs", {"base_path": ".env.example", "target_path": ".env"}),
                    ("env_sync_example", {"source_env_path": ".env", "dry_run": True}),
                ]
                results = {}
                for name, args in calls:
                    res = _payload(await session.call_tool(name, args))
                    for key in ("schema_version", "ok", "status", "summary", "issues", "next_action", "truncated"):
                        assert key in res, (name, key)
                    assert CANARY not in json.dumps(res), name
                    results[name] = res
                assert results["env_inspect"]["status"] == "PASS"
                assert results["env_scan_drift"]["status"] == "FAIL"
                assert "NEW_KEY" in results["env_scan_drift"]["data"]["missing_in_env"]
                assert results["env_validate_contract"]["status"] in ("PASS", "WARN")
                assert results["env_sync_example"]["data"]["written"] is False

                bad = _payload(await session.call_tool("env_inspect", {"env_path": "../outside.env"}))
                assert bad["ok"] is False and bad["issues"][0]["code"] == "ENV_S002"
                outside = _payload(await session.call_tool("env_inspect", {"env_path": str(tmp_path.parent / "x.env")}))
                assert outside["issues"][0]["code"] == "ENV_S001"

    import asyncio

    asyncio.run(_run())

