
"""Core behaviour, false-positive/false-negative, zero-leak and security tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from envdrift_mcp import service as svc
from envdrift_mcp.contract import check_pattern_safety
from envdrift_mcp.parser import parse_env_bytes
from envdrift_mcp.sync_example import env_sync_example

CANARY = "CANARY_SUPER_SECRET_VALUE_987654321"
CANARY2 = "Zx9Qw8Er7Ty6Ui5Op4As3"


@pytest.fixture()
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("ENVDRIFT_ALLOWED_DIRS", str(tmp_path))
    monkeypatch.chdir(tmp_path)
    return tmp_path


def w(p: Path, text: str) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="")
    return p


def codes(res: dict) -> list[str]:
    return [i["code"] for i in res["issues"]]


GOOD_ENV = """# Application
APP_ENV=production
APP_PORT=8080
DEBUG=false
DATABASE_URL=postgresql://user:pw12345@db.internal:5432/app
API_TOKEN="abc def"
export LOG_LEVEL=info # inline comment
FEATURE_JSON={"a": 1}
SINGLE='literal $HOME'
"""

GOOD_EXAMPLE = """# Application
APP_ENV=development
APP_PORT=8080
DEBUG=false
DATABASE_URL=postgresql://user:CHANGE_ME@localhost:5432/dbname
API_TOKEN=<YOUR_API_TOKEN>
export LOG_LEVEL=info # inline comment
FEATURE_JSON={}
SINGLE=CHANGE_ME
"""

GOOD_PY = """import os
from os import getenv

env = os.environ["APP_ENV"]
port = int(os.getenv("APP_PORT", "8000"))
debug = getenv("DEBUG", default="false")
db = os.environ.get("DATABASE_URL")
tok = os.environ["API_TOKEN"]
lvl = os.environ.get("LOG_LEVEL", "info")
fj = os.environ["FEATURE_JSON"]
single = os.environ["SINGLE"]
"""

GOOD_TS = """const env = process.env.APP_ENV;
const port = process.env["APP_PORT"] ?? "3000";
// process.env.COMMENTED_OUT
const s = "process.env.IN_STRING";
"""


def make_good(ws: Path) -> None:
    w(ws / ".env", GOOD_ENV)
    w(ws / ".env.example", GOOD_EXAMPLE)
    w(ws / "src" / "app.py", GOOD_PY)
    w(ws / "src" / "web.ts", GOOD_TS)


# ---------------- normal samples: zero false positives ----------------

def test_normal_inspect_pass(ws: Path) -> None:
    make_good(ws)
    r = svc.env_inspect(".env")
    assert r["status"] == "PASS", r
    r = svc.env_inspect(".env.example")
    assert r["status"] == "PASS", r


def test_normal_scan_pass(ws: Path) -> None:
    make_good(ws)
    r = svc.env_scan_drift(".")
    assert r["status"] == "PASS", r


def test_normal_contract_pass(ws: Path) -> None:
    make_good(ws)
    w(ws / "contract.json", json.dumps({
        "schema_version": "1.0.0",
        "variables": {
            "APP_ENV": {"type": "enum", "required": True, "enum": ["development", "staging", "production"]},
            "APP_PORT": {"type": "port", "required": True, "min": 1024},
            "DEBUG": {"type": "boolean"},
            "DATABASE_URL": {"type": "url", "required": True, "schemes": ["postgresql"], "secret": True},
            "API_TOKEN": {"type": "string", "min": 3, "pattern": "^[a-z ]+$"},
            "LOG_LEVEL": {"type": "enum", "enum": ["info", "debug"]},
            "FEATURE_JSON": {"type": "json"},
            "SINGLE": {"type": "string"},
        },
    }))
    r = svc.env_validate_contract(".env", "contract.json")
    assert r["status"] == "PASS", r


def test_normal_compare_pass(ws: Path) -> None:
    make_good(ws)
    r = svc.env_compare_envs(".env.example", ".env")
    assert r["status"] == "PASS", r


def test_normal_sync_noop(ws: Path) -> None:
    make_good(ws)
    r = env_sync_example(".env", dry_run=True)
    assert r["data"]["changed"] is False, r
    assert r["status"] == "PASS", r


# ---------------- defect samples: zero misses ----------------

def test_parser_syntax_errors(ws: Path) -> None:
    w(ws / ".env", "GOOD=1\nthis line is broken\n1BAD=2\nUNTERM='abc\nTRAIL=\"x\" junk\nDUP=1\nDUP=2\n")
    r = svc.env_inspect(".env")
    c = codes(r)
    assert r["status"] == "FAIL"
    for code in ("ENV_E101", "ENV_E102", "ENV_E103", "ENV_E104"):
        assert code in c, (code, c)
    assert "ENV_W101" in c


def test_parser_bom_and_mixed_newlines(ws: Path) -> None:
    (ws / ".env").write_bytes(b"\xef\xbb\xbfA=1\r\nB=2\n")
    r = svc.env_inspect(".env")
    assert "ENV_W103" in codes(r) and "ENV_W104" in codes(r)


def test_parser_values() -> None:
    p = parse_env_bytes(b"A=color=#fff\nB=x # c\nC=\"a\\nb\"\nD='\\n'\nexport E=5\nexport=6\nF=\nG=\"multi\nline\"\nH=$OTHER\n")
    eff = {k: ln.value.reveal() for k, ln in p.effective().items()}
    assert eff["A"] == "color=#fff"
    assert eff["B"] == "x"
    assert eff["C"] == "a\nb"
    assert eff["D"] == "\\n"
    assert eff["E"] == "5"
    assert eff["export"] == "6"
    assert eff["F"] == ""
    assert eff["G"] == "multi\nline"
    assert p.effective()["H"].has_interpolation
    assert not p.has_errors


def test_parser_binary(ws: Path) -> None:
    (ws / ".env").write_bytes(b"\xff\xfe\x00\x01A=1")
    r = svc.env_inspect(".env")
    assert "ENV_E105" in codes(r)


def test_scan_detects_missing_and_unused(ws: Path) -> None:
    make_good(ws)
    w(ws / "src" / "more.py", "import os\nx = os.environ['JWT_ISSUER']\ny = os.getenv('OPTIONAL_ONE', 'z')\n")
    w(ws / "src" / "more.ts", "const a = import.meta.env.VITE_API;\nconst b = Deno.env.get('DENO_KEY');\n")
    r = svc.env_scan_drift(".")
    c = codes(r)
    assert r["status"] == "FAIL"
    assert "ENV_E203" in c
    assert "ENV_W204" in c  # OPTIONAL_ONE has default
    keys = {i["location"]["key"] for i in r["issues"] if i["code"] == "ENV_E202"}
    assert keys == {"JWT_ISSUER", "VITE_API", "DENO_KEY"}


def test_scan_unused_key_warning(ws: Path) -> None:
    make_good(ws)
    with open(ws / ".env", "a") as f:
        f.write("LEGACY_UNUSED=1\n")
    r = svc.env_scan_drift(".")
    assert "ENV_W203" in codes(r) and r["status"] == "WARN"
    r2 = svc.env_scan_drift(".", fail_on_unused=True)
    assert "ENV_E204" in codes(r2) and r2["status"] == "FAIL"


def test_scan_dynamic_reference(ws: Path) -> None:
    make_good(ws)
    w(ws / "src" / "dyn.py", "import os\nname='X'\nv = os.environ[name]\n")
    w(ws / "src" / "dyn.ts", "const k = 'A';\nconst v = process.env[k];\n")
    r = svc.env_scan_drift(".")
    assert codes(r).count("ENV_W201") == 2


def test_scan_no_targets(ws: Path) -> None:
    w(ws / "a.py", "import os\n")
    r = svc.env_scan_drift(".")
    assert "ENV_E201" in codes(r)


def test_contract_violations(ws: Path) -> None:
    w(ws / ".env", "APP_ENV=prod\nAPP_PORT=70000\nCOUNT=abc\nSITE=not a url\nMAIL=bad@@x\nUID=123\nJS={bad\nSHORT=ab\nEMPTY=\nEXTRA=1\nNUM=50\n")
    w(ws / "contract.json", json.dumps({
        "schema_version": "1.0.0",
        "allow_extra_keys": False,
        "variables": {
            "APP_ENV": {"type": "enum", "required": True, "enum": ["development", "production"]},
            "APP_PORT": {"type": "port"},
            "COUNT": {"type": "integer"},
            "SITE": {"type": "url"},
            "MAIL": {"type": "email"},
            "UID": {"type": "uuid"},
            "JS": {"type": "json"},
            "SHORT": {"type": "string", "min": 5},
            "EMPTY": {"type": "string", "required": True},
            "MISSING_REQ": {"type": "string", "required": True},
            "NUM": {"type": "integer", "max": 10},
        },
    }))
    r = svc.env_validate_contract(".env", "contract.json")
    c = codes(r)
    assert r["status"] == "FAIL"
    for code in ("ENV_E413", "ENV_E412", "ENV_E411", "ENV_E410", "ENV_E414", "ENV_E416"):
        assert code in c, (code, c)
    assert c.count("ENV_E412") == 6  # port, integer, url, email, uuid, json
    w(ws / ".env", "PAT=abc\n")
    w(ws / "contract.json", json.dumps({"schema_version": "1.0.0", "variables": {"PAT": {"pattern": "^[0-9]+$"}}}))
    r = svc.env_validate_contract(".env", "contract.json")
    assert "ENV_E415" in codes(r)


def test_contract_bad_schema(ws: Path) -> None:
    w(ws / ".env", "A=1\n")
    w(ws / "c1.json", "{not json")
    assert "ENV_E401" in codes(svc.env_validate_contract(".env", "c1.json"))
    w(ws / "c2.json", json.dumps({"schema_version": "9", "variables": {}}))
    assert "ENV_E402" in codes(svc.env_validate_contract(".env", "c2.json"))
    w(ws / "c3.json", json.dumps({"schema_version": "1.0.0", "variables": {"A": {"type": "nope"}}}))
    assert "ENV_E403" in codes(svc.env_validate_contract(".env", "c3.json"))
    w(ws / "c4.json", json.dumps({"schema_version": "1.0.0", "variables": {"A": {"pattern": "(a+)+$"}}}))
    assert "ENV_S009" in codes(svc.env_validate_contract(".env", "c4.json"))


def test_pattern_safety() -> None:
    for bad in ("(a+)+$", "([a-z]+)*", "(a|aa)+", "(.*a){2,}", "(?=x)a", "(a)\\1", "a" * 300):
        assert check_pattern_safety(bad) is not None, bad
    for good in ("^[A-Za-z0-9_-]+$", "^\\d{2,4}$", "^https?://", "[abc]+", "(ab){2,3}"):
        assert check_pattern_safety(good) is None, good


def test_compare_detects(ws: Path) -> None:
    w(ws / ".env.example", "A=1\nB=x\nC=CHANGE_ME\nD=1\n")
    w(ws / ".env", "A=1\nC=CHANGE_ME\nD=hello\nE=2\n")
    r = svc.env_compare_envs(".env.example", ".env")
    c = codes(r)
    assert "ENV_E301" in c and "ENV_E303" in c and "ENV_W301" in c and "ENV_W303" in c
    r = svc.env_compare_envs(".env.example", ".env", mode="exact")
    assert "ENV_E302" in codes(r)
    r = svc.env_compare_envs(".env.example", ".env", mode="report_only")
    assert "ENV_W302" in codes(r) and "ENV_E301" not in codes(r)


def test_hygiene_example_and_public(ws: Path) -> None:
    w(ws / ".env.example", f"API_KEY={CANARY2}\nNORMAL=CHANGE_ME\nDB=postgres://u:REALPASS99@db:5432/x\n")
    r = svc.env_inspect(".env.example")
    c = codes(r)
    assert "ENV_W601" in c and "ENV_W603" in c
    w(ws / ".env", f"NEXT_PUBLIC_API_SECRET={CANARY2}\nVITE_TITLE=hello\n")
    r = svc.env_inspect(".env")
    assert "ENV_W602" in codes(r)
    # normal secrets in a private .env are not flagged
    w(ws / ".env", f"API_SECRET={CANARY2}\n")
    assert svc.env_inspect(".env")["status"] == "PASS"


# ---------------- sync ----------------

def test_sync_creates_example_without_values(ws: Path) -> None:
    w(ws / ".env", f"# header {CANARY}\nAPP_ENV=production\nAPP_PORT=8080\nAPI_SECRET={CANARY}\nDATABASE_URL=postgresql://a:CANARY_PW_123@h/db\nDEBUG=true\n\nEMPTY=\n")
    r = env_sync_example(".env", dry_run=False)
    assert r["data"]["written"] is True, r
    text = (ws / ".env.example").read_text()
    assert CANARY not in text and "CANARY_PW_123" not in text and "production" not in text
    assert "# header" in text and "APP_PORT=8080" in text and "API_SECRET=<YOUR_API_SECRET>" in text
    assert "DEBUG=false" in text


def test_sync_updates_preserving_format(ws: Path) -> None:
    w(ws / ".env", "APP_PORT=8080\nDB_HOST=h\nDB_POOL=5\nNEW_KEY=zzz\n")
    original = "# top comment\r\nAPP_PORT=3000   # keep me\r\n\r\nDB_HOST=localhost\r\nOLD=1\r\n"
    (ws / ".env.example").write_bytes(original.encode())
    r = env_sync_example(".env", dry_run=False, allow_overwrite=True)
    out = (ws / ".env.example").read_bytes().decode()
    assert out.startswith("# top comment\r\nAPP_PORT=3000   # keep me\r\n\r\nDB_HOST=localhost\r\nDB_POOL="), out
    assert "# [REMOVED] OLD=1" in out
    assert "NEW_KEY=CHANGE_ME" in out
    assert "\n" not in out.replace("\r\n", "")


def test_sync_dry_run_default_and_overwrite_block(ws: Path) -> None:
    w(ws / ".env", "A=1\n")
    r = env_sync_example(".env")
    assert not (ws / ".env.example").exists()
    assert r["data"]["written"] is False
    env_sync_example(".env", dry_run=False)
    assert (ws / ".env.example").exists()
    r = env_sync_example(".env", dry_run=False)
    assert "ENV_S008" in codes(r)


def test_sync_sanitizes_secret_in_existing_example(ws: Path) -> None:
    w(ws / ".env", f"API_KEY={CANARY}\n")
    w(ws / ".env.example", f"API_KEY={CANARY}\n")
    r = env_sync_example(".env", dry_run=False, allow_overwrite=True)
    assert "ENV_W601" in codes(r)
    assert CANARY not in (ws / ".env.example").read_text()


# ---------------- zero leak ----------------

def _all_outputs(ws: Path) -> list[str]:
    outs = []
    for verbose in (False, True):
        outs.append(json.dumps(svc.env_inspect(".env", verbose=verbose)))
        outs.append(json.dumps(svc.env_inspect(".env.example", verbose=verbose)))
        outs.append(json.dumps(svc.env_scan_drift(".", verbose=verbose)))
        outs.append(json.dumps(svc.env_validate_contract(".env", "contract.json", verbose=verbose)))
        outs.append(json.dumps(svc.env_compare_envs(".env.example", ".env", verbose=verbose)))
        outs.append(json.dumps(env_sync_example(".env", example_path="out.example", dry_run=True, verbose=verbose)))
    for args in (
        ["inspect", ".env", "--verbose"], ["scan", ".", "--verbose"], ["validate", ".env", "contract.json", "--json", "--verbose"],
        ["compare", ".env.example", ".env", "--json"], ["sync-example", ".env", "--example", "cli.example", "--write"],
        ["inspect", "../outside/.env"],
    ):
        p = subprocess.run([sys.executable, "-m", "envdrift_mcp.cli", *args], capture_output=True, text=True, cwd=ws, env=dict(os.environ))
        outs.append(p.stdout + p.stderr)
    for f in ("out.example", "cli.example"):
        if (ws / f).exists():
            outs.append((ws / f).read_text())
    return outs


def test_zero_value_leak(ws: Path) -> None:
    w(ws / ".env", f"API_SECRET={CANARY}\nDB_PASSWORD={CANARY2}\nWEIRD={CANARY}_x\nDUP={CANARY}\nDUP={CANARY2}\nBROKEN {CANARY}\n")
    w(ws / ".env.example", f"API_SECRET={CANARY}\nOTHER={CANARY2}\n")
    w(ws / "contract.json", json.dumps({"schema_version": "1.0.0", "variables": {"API_SECRET": {"type": "integer"}, "MISSING": {"required": True}}}))
    w(ws / "app.py", "import os\nos.environ['NEW_CODE_KEY']\n")
    leaks = []
    for o in _all_outputs(ws):
        for c in (CANARY, CANARY2):
            if c in o or c[:12] in o:
                leaks.append(o[:300])
    assert not leaks, leaks


# ---------------- security ----------------

ATTACKS = [
    ("../outside.env", "ENV_S002"),
    ("a/../../etc/passwd", "ENV_S002"),
    ("https://example.com/.env", "ENV_S004"),
    ("file:///etc/passwd", "ENV_S004"),
    ("//server/share/.env", "ENV_S004"),
    ("\\\\server\\share\\.env", "ENV_S004"),
    ("NUL", "ENV_S005"),
    ("dir/CON.env", "ENV_S005"),
    (".env.", "ENV_S005"),
    ("bad\x00.env", "ENV_S006"),
    ("nl\n.env", "ENV_S006"),
    ("~/.env", "ENV_S001"),
    (".env:stream", "ENV_S005"),
]


@pytest.mark.parametrize("path,code", ATTACKS)
def test_attack_paths_blocked(ws: Path, path: str, code: str) -> None:
    w(ws / ".env", "A=1\n")
    r = svc.env_inspect(path)
    assert r["status"] == "FAIL"
    assert codes(r) == [code], (path, codes(r))


def test_outside_allowed_dir_blocked(ws: Path, tmp_path_factory: pytest.TempPathFactory) -> None:
    outside = tmp_path_factory.mktemp("outside")
    w(outside / ".env", "A=1\n")
    r = svc.env_inspect(str(outside / ".env"))
    assert codes(r) == ["ENV_S001"]


def test_symlink_file_and_dir_blocked(ws: Path) -> None:
    real = w(ws / "real" / ".env", "A=1\n")
    os.symlink(real, ws / "link.env")
    assert codes(svc.env_inspect("link.env")) == ["ENV_S003"]
    os.symlink(ws / "real", ws / "linkdir")
    assert codes(svc.env_inspect("linkdir/.env")) == ["ENV_S003"]
    r = env_sync_example("real/.env", example_path="link.env", dry_run=False, allow_overwrite=True)
    assert codes(r) == ["ENV_S003"]


def test_symlink_in_scan_is_skipped(ws: Path) -> None:
    make_good(ws)
    outside = ws.parent / "outside_scan"
    outside.mkdir(exist_ok=True)
    (outside / "leak.py").write_text("import os\nos.environ['LEAKED_FROM_LINK']\n")
    os.symlink(outside, ws / "linked")
    r = svc.env_scan_drift(".")
    assert "LEAKED_FROM_LINK" not in json.dumps(r)


def test_size_cap(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    w(ws / ".env", "A=" + "x" * 5000 + "\n")
    monkeypatch.setenv("ENVDRIFT_MAX_FILE_BYTES", "1000")
    assert codes(svc.env_inspect(".env")) == ["ENV_S007"]


def test_missing_file(ws: Path) -> None:
    assert codes(svc.env_inspect("nope.env")) == ["ENV_E100"]


def test_output_never_contains_absolute_paths(ws: Path) -> None:
    make_good(ws)
    blob = json.dumps(svc.env_scan_drift(".", verbose=True)) + json.dumps(svc.env_inspect(".env", verbose=True))
    assert str(ws) not in blob
    assert "/workspace" not in blob



# ---------------- regression tests for review findings (R2) ----------------

def test_r2_sync_comment_leaks(ws: Path) -> None:
    w(ws / ".env", "# backup: ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE1234\n# OLD_DB_PASSWORD=hunter2secret\nAPI_KEY=CANARY_SUPER_SECRET_VALUE_987654321 # rotated from CANARY_SUPER_SECRET_VALUE_987654321\n")
    r = env_sync_example(".env", dry_run=False)
    text = (ws / ".env.example").read_text()
    assert "ghp_FAKE" not in text and "hunter2secret" not in text and CANARY not in text, text
    assert CANARY not in json.dumps(r)


def test_r2_comment_out_quoted_secret(ws: Path) -> None:
    w(ws / ".env", "A=1\n")
    w(ws / ".env.example", 'OLD_PRIVATE_KEY="-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEArealkeydata"\nOLD_TOKEN="abc\\ndef_secret_value"\nA=1\n')
    env_sync_example(".env", dry_run=False, allow_overwrite=True)
    text = (ws / ".env.example").read_text()
    assert "MIIEow" not in text and "def_secret_value" not in text, text


def test_r2_crlf_remove_no_hang(ws: Path) -> None:
    (ws / ".env.example").write_bytes(b"A=1\r\n\r\nOLD=2\r\n\r\nB=3\r\n")
    w(ws / ".env", "A=1\nB=3\n")
    p = subprocess.run([sys.executable, "-m", "envdrift_mcp.cli", "sync-example", ".env", "--deleted-key-policy", "remove"], capture_output=True, text=True, cwd=ws, env=dict(os.environ), timeout=10)
    assert p.returncode in (0, 1)


def test_r2_redos_bypasses() -> None:
    for bad in ("^((a+))+$", "^(a+){1,30}$", ".*.*", "((a|aa))+$", "(.*a){2,}"):
        assert check_pattern_safety(bad) is not None, bad


def test_r2_json_array_not_placeholder(ws: Path) -> None:
    w(ws / ".env.example", 'ALLOWED_HOSTS=["a.com","b.com"]\nAPI_KEYS=["sk-live-1234567890abcdef1234567890"]\n')
    r = svc.env_inspect(".env.example", verbose=True)
    classes = {k["key"]: k["value_class"] for k in r["data"]["keys"]}
    assert classes["ALLOWED_HOSTS"] == "json"
    assert "ENV_W601" in codes(r)


def test_r2_jsx_scanner(ws: Path) -> None:
    w(ws / ".env", "NEXT_PUBLIC_A=1\nNEXT_PUBLIC_B=2\n")
    w(ws / "Page.tsx", "export const View = () => <div>{process.env.NEXT_PUBLIC_A}</div><span>{process.env.NEXT_PUBLIC_B}</span>;\n")
    r = svc.env_scan_drift(".")
    assert r["status"] == "PASS", r


def test_r2_leading_dot_slash(ws: Path) -> None:
    w(ws / ".env", "A=1\n")
    assert svc.env_inspect("./.env")["status"] == "PASS"


def test_r2_parser_edges(ws: Path) -> None:
    p = parse_env_bytes(b"PRIMARY_COLOR=#ff00aa\nexport =foo\nA=1\n")
    eff = {k: ln.value.reveal() for k, ln in p.effective().items()}
    assert eff["PRIMARY_COLOR"] == "#ff00aa"
    c = [i["code"] for i in p.issues]
    assert "ENV_E102" in c
    p2 = parse_env_bytes(b"A=1\n" + b"#" * 5000 + b"\x00\n")
    assert "ENV_E105" in [i["code"] for i in p2.issues]


def test_r2_scanner_edges(ws: Path) -> None:
    from envdrift_mcp.scanner import scan_js, scan_python
    keys = {r.key for r in scan_js("const a = process?.env?.API_KEY;\nconst { B }: Record<string, string> = process.env;\nprocess.env.hasOwnProperty('X');\n", "a.ts").refs}
    assert {"API_KEY", "B"} <= keys and "hasOwnProperty" not in keys
    keys = {r.key for r in scan_python('import os\nos.getenv(key="API_KEY")\n', "a.py").refs}
    assert "API_KEY" in keys


def test_r2_sync_plain_same_value_no_false_secret(ws: Path) -> None:
    w(ws / ".env", "APP_ENV=production\nLOG_FORMAT=structured\n")
    w(ws / ".env.example", "APP_ENV=production\nLOG_FORMAT=structured\n")
    r = env_sync_example(".env", dry_run=True)
    assert "ENV_W601" not in codes(r), r



def test_r3_existing_example_comment_lines_sanitized(ws: Path) -> None:
    w(ws / ".env", "# backup: ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE1234\n# OLD_DB_PASSWORD=hunter2secret\nAPI_KEY=realvalue\nHOST=h\n")
    w(ws / ".env.example", "# backup: ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE1234\n# OLD_DB_PASSWORD=hunter2secret\nAPI_KEY=" + CANARY + " # old " + CANARY + "\nHOST=h\n")
    r = env_sync_example(".env", dry_run=False, allow_overwrite=True)
    text = (ws / ".env.example").read_text()
    assert "ENV_S010" not in codes(r), r
    assert r["data"]["written"] is True, r
    assert "ghp_FAKE" not in text and "hunter2secret" not in text and CANARY not in text, text
    assert "HOST=h" in text


def test_r3_semi_free_ts_destructure_backscan() -> None:
    from envdrift_mcp.scanner import scan_js
    r = scan_js("const { A }: Foo = other\nconst x = process.env.PORT\n", "a.ts")
    assert [x.key for x in r.refs] == ["PORT"], [x.key for x in r.refs]
    r = scan_js("const { PORT, HOST } = process.env\nconst y = other\n", "b.ts")
    assert sorted(x.key for x in r.refs) == ["HOST", "PORT"], [x.key for x in r.refs]
    r = scan_js("const { PORT }: Record<string, string> = process.env\n", "c.ts")
    assert [x.key for x in r.refs] == ["PORT"], [x.key for x in r.refs]


def test_r3_non_capturing_group_allowed() -> None:
    assert check_pattern_safety("^(?:ab){2,3}$") is None
    assert check_pattern_safety("^((a+))+$") is not None
