"""Acceptance run of a moat binary against golden scenarios.

Every scenario runs real `moat` commands and checks their real output against literal expected
values. The transcript (command, exit code, output) is printed, so a release log shows what was
run and what came back, not a summary of it.

Usage: python scripts/acceptance.py path/to/moat [--log transcript.txt]

Needs only Python 3.9+. The MCP server is a small stdio test server in this file
(`--fake-server`). Exit code 0 = all scenarios passed, 1 = at least one failed.
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve()
TIMEOUT = 60

# ------------------------------------------------------------------------- test MCP server

FAKE_TOOLS = [
    {"name": "read_file", "description": "Read a file.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "echo", "description": "Echo text back.",
     "inputSchema": {"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "title": "Echo",
                     "$defs": {"mode": {"type": "string", "enum": ["plain", "loud"], "title": "Mode"}},
                     "properties": {"text": {"type": "string", "title": "Text", "examples": ["hi"]},
                                    "mode": {"$ref": "#/$defs/mode"}}}},
]


def fake_server(log_path: str) -> None:
    """Answers server/discover, initialize, tools/list (two pages), tools/call and
    resources/read. Logs every method it receives, one per line."""
    log = open(log_path, "a", encoding="utf-8")
    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        method, rid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        log.write(f"{method}\n")
        log.flush()
        if rid is None:
            continue
        if method == "server/discover":
            result = {"supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}},
                      "serverInfo": {"name": "acceptance", "version": "1"}}
        elif method == "initialize":
            result = {"protocolVersion": params.get("protocolVersion", "2025-11-25"), "capabilities": {"tools": {}},
                      "serverInfo": {"name": "acceptance", "version": "1"}}
        elif method == "tools/list":
            page = params.get("cursor")
            result = {"tools": FAKE_TOOLS[:1], "nextCursor": "page-2"} if page is None else {"tools": FAKE_TOOLS[1:]}
        elif method == "tools/call":
            text = (params.get("arguments") or {}).get("text", "ok")
            result = {"content": [{"type": "text", "text": text}]}
        elif method == "resources/read":
            result = {"contents": [{"uri": params.get("uri"), "text": "resource"}]}
        else:
            print(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "not found"}}), flush=True)
            continue
        print(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}), flush=True)


# ------------------------------------------------------------------------------- harness

class Failed(Exception):
    pass


class Run:
    def __init__(self, moat: Path, work: Path, out):
        self.moat, self.work, self.out = moat, work, out

    def say(self, text: str = "") -> None:
        print(text, file=self.out, flush=True)

    def moat_cmd(self, *args, stdin: str | None = None, env: dict | None = None, cwd: Path | None = None):
        cmd = [str(self.moat), *map(str, args)]
        shown = " ".join(["moat", *map(str, args)]).replace(str(self.work), "$WORK")
        full_env = {**os.environ, **(env or {})}
        if env is None or "MOAT_AUDIT_KEY" not in env:
            full_env.pop("MOAT_AUDIT_KEY", None)
        proc = subprocess.run(cmd, input=stdin, capture_output=True, text=True, encoding="utf-8",
                              errors="replace", cwd=cwd or self.work, env=full_env, timeout=TIMEOUT,
                              check=False)
        output = (proc.stdout + proc.stderr).replace(str(self.work), "$WORK")
        self.say(f"$ {shown}" + (" < requests" if stdin else ""))
        self.say(f"  exit {proc.returncode}")
        for line in output.rstrip().splitlines()[:40]:
            self.say(f"  | {line}")
        return proc.returncode, proc.stdout, output

    def echo_config(self) -> Path:
        """Config that allows the test server's `echo` tool."""
        return write(self.work / "echo.toml", 'always_allow_tools = ["echo"]\n')

    def server(self, log_name: str = "server.log") -> list:
        return [sys.executable, str(HERE), "--fake-server", str(self.work / log_name)]


def expect(condition: bool, message: str) -> None:
    if not condition:
        raise Failed(message)


def has(output: str, *needles: str) -> None:
    for needle in needles:
        expect(needle in output, f"expected {needle!r} in the output")


def requests(*messages: dict) -> str:
    return "".join(json.dumps({"jsonrpc": "2.0", **m}) + "\n" for m in messages)


def responses(stdout: str) -> dict:
    out = {}
    for line in stdout.splitlines():
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if "id" in msg:
            out[msg["id"]] = msg
    return out


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def toml_path(path: Path) -> str:
    return str(path).replace("\\", "/")


# ------------------------------------------------------------------------------ scenarios

SCENARIOS = []


def scenario(sid: str, title: str):
    def register(fn):
        SCENARIOS.append((sid, title, fn))
        return fn
    return register


@scenario("V01", "--version names the workspace version")
def version(r: Run):
    cargo = (HERE.parent.parent / "Cargo.toml").read_text(encoding="utf-8")
    wanted = re.search(r'\[workspace\.package\][^\[]*?version\s*=\s*"([^"]+)"', cargo, re.DOTALL).group(1)
    code, _, out = r.moat_cmd("--version")
    expect(code == 0, "exit code")
    has(out, f"moat {wanted}")


@scenario("M01", "an empty or blank audit log is EMPTY LOG, never PASSED")
def empty_audit(r: Run):
    for name, text in [("empty.jsonl", ""), ("blank.jsonl", "  \n\n")]:
        path = write(r.work / name, text)
        for extra in ([], ["--require-seal"]):
            code, _, out = r.moat_cmd("audit", "verify", path, *extra)
            expect(code == 1, "exit code 1")
            has(out, "FAILED (EMPTY LOG)", "Verified Records:      0")
            expect("PASSED" not in out and "TAMPER" not in out, "no PASSED or TAMPER verdict")


@scenario("M02", "live codegen reads every tools/list page")
def pagination(r: Run):
    code, stdout, _ = r.moat_cmd("codegen", "--format", "compact-md", "--", *r.server("m02.log"))
    expect(code == 0, "exit code")
    has(stdout, "read_file", "echo")
    expect((r.work / "m02.log").read_text(encoding="utf-8").count("tools/list") == 2, "two tools/list requests")


TOOLS_M03 = {"tools": [
    {"name": "lookup-item", "inputSchema": {"type": "object", "properties": {
        "class": {"type": "string"}, "file-name": {"type": "string"},
        "labels": {"type": "array", "items": {"type": "string", "enum": ["red", "blue"]}},
        "say": {"type": "string", "enum": ["a\"b"]}}}},
    {"name": "lookup_item", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "mixed", "inputSchema": {"type": "object", "properties": {"value": {"enum": ["auto", 4, None]}},
                                      "required": ["value"]}},
    {"name": "regions", "inputSchema": {"type": "object", "minProperties": 1,
                                        "additionalProperties": {"type": "string"}}},
    {"name": "paint", "inputSchema": {"type": "object", "properties": {"tone": {"type": "string"},
                                                                         "shade": {"type": ["string", "null"]}}}},
]}


@scenario("M03", "Python stubs parse and keep keywords, dashes and quotes apart")
def python_stubs(r: Run):
    tools = write(r.work / "m03.json", json.dumps(TOOLS_M03))
    out_path = r.work / "tools.py"
    code, _, _ = r.moat_cmd("codegen", "--from-json", tools, "--format", "python", "-o", out_path)
    expect(code == 0, "exit code")
    stub = out_path.read_text(encoding="utf-8")
    ast.parse(stub)
    r.say("  ast.parse: ok")
    # renamed parameters and tools name their wire key
    has(stub, "# MCP tool: lookup-item", "# MCP param: class_ -> class", "# MCP param: file_name -> file-name")


@scenario("M04", "colliding tool names get distinct bindings")
def collisions(r: Run):
    tools = write(r.work / "m04.json", json.dumps(TOOLS_M03))
    for fmt in ("python", "ts"):
        code, stdout, _ = r.moat_cmd("codegen", "--from-json", tools, "--format", fmt)
        expect(code == 0, "exit code")
        names = re.findall(r"(?:def|function)\s+(lookup_item\w*)", stdout)
        expect(len(names) == 2 and len(set(names)) == 2, f"two distinct bindings, got {names}")


@scenario("M05", "TypeScript keeps array-of-enum and mixed enum types")
def ts_types(r: Run):
    tools = write(r.work / "m05.json", json.dumps(TOOLS_M03))
    code, stdout, _ = r.moat_cmd("codegen", "--from-json", tools, "--format", "ts")
    expect(code == 0, "exit code")
    has(stdout, '("red" | "blue")[]', '"auto" | 4 | null', '"file-name"?', '"a\\"b"')


@scenario("M06", "server/discover and 2026-07-28 pass through wrap; live codegen probes with it")
def discover(r: Run):
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}
    code, stdout, _ = r.moat_cmd("wrap", "--no-prompt", "--", *r.server("m06.log"),
                                 stdin=requests({"id": 1, "method": "server/discover", "params": {"_meta": meta}}))
    expect(code == 0, "exit code")
    reply = responses(stdout).get(1, {})
    expect(reply.get("result", {}).get("supportedVersions") == ["2026-07-28"], "discover result forwarded")
    code, _, _ = r.moat_cmd("codegen", "--format", "compact-md", "--", *r.server("m06-codegen.log"))
    expect(code == 0, "exit code")
    first = (r.work / "m06-codegen.log").read_text(encoding="utf-8").split()
    expect(first[:1] == ["server/discover"] and "initialize" not in first, f"modern handshake, got {first}")


@scenario("M07", "Python stubs keep mixed enums and free-form maps")
def python_types(r: Run):
    tools = write(r.work / "m07.json", json.dumps(TOOLS_M03))
    code, stdout, _ = r.moat_cmd("codegen", "--from-json", tools, "--format", "python")
    expect(code == 0, "exit code")
    has(stdout, 'value: Literal["auto", 4] | None')
    expect(re.search(r"def regions\([^)]*\*\*", stdout) is not None, "regions accepts free keys")


@scenario("M09", "output budget keeps valid UTF-8 and reports exact dropped bytes")
def truncation(r: Run):
    calls = requests({"id": 1, "method": "tools/call", "params": {"name": "echo", "arguments": {"text": "ab\U0001F642Z"}}})
    code, stdout, _ = r.moat_cmd("wrap", "--no-prompt", "--config", r.echo_config(), "--max-output-bytes", "3",
                                 "--", *r.server(), stdin=calls)
    expect(code == 0, "exit code")
    text = responses(stdout)[1]["result"]["content"][0]["text"]
    expect(text.startswith("ab\n...") and "truncated 5 bytes" in text, f"got {text!r}")


@scenario("M10", "moat init writes a config that moat check accepts")
def init(r: Run):
    folder = r.work / "m10"
    folder.mkdir()
    code, _, _ = r.moat_cmd("init", cwd=folder)
    expect(code == 0 and (folder / "moat.toml").exists(), "moat.toml written")
    code, _, _ = r.moat_cmd("check", cwd=folder)
    expect(code == 0, "check passes")


@scenario("M11", "an unknown config key is an explained error")
def unknown_key(r: Run):
    cfg = write(r.work / "m11.toml", "compact_schema = true\n")
    code, _, out = r.moat_cmd("check", "--config", cfg)
    expect(code != 0, "non-zero exit")
    has(out, "unknown field", "compact_schema")


@scenario("M12", "--compact-schemas keeps $defs, $ref and the 2020-12 semantics")
def compact(r: Run):
    code, stdout, _ = r.moat_cmd("wrap", "--no-prompt", "--compact-schemas", "--", *r.server(),
                                 stdin=requests({"id": 1, "method": "tools/list", "params": {}},
                                                {"id": 2, "method": "tools/list", "params": {"cursor": "page-2"}}))
    expect(code == 0, "exit code")
    echo = responses(stdout)[2]["result"]["tools"][0]["inputSchema"]
    expect(echo["properties"]["mode"] == {"$ref": "#/$defs/mode"}, "$ref kept")
    expect(echo["$defs"]["mode"]["enum"] == ["plain", "loud"], "$defs kept")
    expect("title" not in echo and "examples" not in echo["properties"]["text"], "annotations dropped")


@scenario("M13", "Python stubs tell an omitted argument from null")
def omitted_vs_null(r: Run):
    tools = write(r.work / "m13.json", json.dumps(TOOLS_M03))
    code, stdout, _ = r.moat_cmd("codegen", "--from-json", tools, "--format", "python")
    expect(code == 0, "exit code")
    paint = re.search(r"def paint\(([^)]*)\)", stdout).group(1)
    expect(re.search(r"tone: str = ", paint) is not None, f"tone is a plain str, got {paint}")
    expect(re.search(r"shade: str \| None = ", paint) is not None, f"shade is nullable, got {paint}")


def audited_session(r: Run, log: Path, key: str | None):
    env = {"MOAT_AUDIT_KEY": key} if key else {}
    return r.moat_cmd("wrap", "--no-prompt", "--config", r.echo_config(), "--audit-log", log, "--", *r.server(),
                      stdin=requests({"id": 1, "method": "tools/call",
                                      "params": {"name": "echo", "arguments": {"text": "hi"}}}),
                      env=env)


@scenario("A01", "a keyed session verifies with the key and is KEY REQUIRED without it")
def audit_key(r: Run):
    log = r.work / "audit" / "keyed.jsonl"
    log.parent.mkdir()
    code, _, _ = audited_session(r, log, "acceptance-key")
    expect(code == 0, "exit code")
    code, _, out = r.moat_cmd("audit", "verify", "--require-seal", log, env={"MOAT_AUDIT_KEY": "acceptance-key"})
    expect(code == 0, "verifies with the key")
    has(out, "PASSED", "INTACT (HMAC-SHA256)")
    code, _, out = r.moat_cmd("audit", "verify", log)
    expect(code != 0, "fails without the key")
    has(out, "KEY REQUIRED")
    expect("TAMPER" not in out, "not reported as tampering")


@scenario("A02", "a changed record is TAMPER DETECTED, a cut last line is INCOMPLETE")
def audit_tamper(r: Run):
    log = r.work / "audit2" / "plain.jsonl"
    log.parent.mkdir()
    code, _, _ = audited_session(r, log, None)
    expect(code == 0, "exit code")
    lines = log.read_text(encoding="utf-8").splitlines(keepends=True)
    expect(len(lines) == 2, "one call and the session end")
    tampered = write(r.work / "audit2" / "tampered.jsonl",
                     "".join(lines).replace('"inbound"', '"outbound"', 1))
    code, _, out = r.moat_cmd("audit", "verify", tampered)
    expect(code != 0, "fails")
    has(out, "TAMPER DETECTED")
    cut = write(r.work / "audit2" / "cut.jsonl", "".join(lines)[:-15])
    code, _, out = r.moat_cmd("audit", "verify", cut)
    expect(code != 0, "fails")
    has(out, "INCOMPLETE")


@scenario("A03", "a signed checkpoint detects a cut back log")
def audit_checkpoint(r: Run):
    log = r.work / "audit3" / "keyed.jsonl"
    log.parent.mkdir()
    key = {"MOAT_AUDIT_KEY": "acceptance-key"}
    audited_session(r, log, "acceptance-key")
    checkpoint = r.work / "checkpoint.json"
    code, _, _ = r.moat_cmd("audit", "checkpoint", log, "-o", checkpoint, env=key)
    expect(code == 0 and checkpoint.exists(), "checkpoint written")
    code, _, _ = r.moat_cmd("audit", "verify", log, "--checkpoint", checkpoint, env=key)
    expect(code == 0, "log matches its checkpoint")
    lines = log.read_text(encoding="utf-8").splitlines(keepends=True)
    write(log, "".join(lines[:-1]))
    code, _, _ = r.moat_cmd("audit", "verify", log, "--checkpoint", checkpoint, env=key)
    expect(code != 0, "cut back log fails against the checkpoint")


@scenario("P01", "relative allowed_paths resolve against the config file's folder")
def path_contract(r: Run):
    cfg = write(r.work / "p01" / "conf" / "moat.toml", 'allowed_paths = ["jail"]\n')
    (cfg.parent / "jail").mkdir()
    code, _, out = r.moat_cmd("check", "--config", cfg)
    expect(code == 0, "check passes")
    has(out, toml_path(r.work / "p01" / "conf" / "jail").replace(str(r.work).replace("\\", "/"), "$WORK")
        if os.sep == "/" else "jail")


@scenario("E01", "moat explain names the decision and the rule")
def explain(r: Run):
    jail = r.work / "e01"
    jail.mkdir()
    write(jail / "a.txt", "a")
    inside = json.dumps({"path": str(jail / "a.txt")})
    outside = json.dumps({"path": str(r.work / "outside.txt")})
    code, stdout, _ = r.moat_cmd("explain", "--allow", jail, "--preset", "filesystem", "--json",
                                 "--tool", "read_file", "--args", inside)
    expect(code == 0, "exit code")
    allowed = json.loads(stdout)
    code, stdout, _ = r.moat_cmd("explain", "--allow", jail, "--preset", "filesystem", "--json",
                                 "--tool", "read_file", "--args", outside)
    blocked = json.loads(stdout)
    expect(allowed["decision"] == "ALLOW" and allowed["rule"] == "allowed", f"inside is allowed, got {allowed}")
    expect(blocked["rule"] == "path_jail" and blocked["decision"] != "ALLOW", f"outside is jailed, got {blocked}")


@scenario("J01", "wrap blocks a read outside the jail before the server sees it")
def jail_block(r: Run):
    jail = r.work / "j01"
    jail.mkdir()
    call = requests({"id": 7, "method": "tools/call",
                     "params": {"name": "read_file", "arguments": {"path": str(r.work / "secret.txt")}}})
    code, stdout, _ = r.moat_cmd("wrap", "--no-prompt", "--preset", "filesystem", "--allow", jail,
                                 "--", *r.server("j01.log"), stdin=call)
    expect(code == 0, "exit code")
    reply = responses(stdout)[7]["result"]
    expect(reply["isError"] is True, f"blocked as a tool error, got {reply}")
    has(reply["content"][0]["text"], "IMMUTABLE_POLICY_VIOLATION", "Path outside boundary")
    expect("tools/call" not in (r.work / "j01.log").read_text(encoding="utf-8"), "call never reached the server")


# ------------------------------------------------------------------------------------ main

def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--fake-server":
        fake_server(sys.argv[2])
        return 0
    args = sys.argv[1:]
    log_file = None
    if "--log" in args:
        i = args.index("--log")
        log_file = args[i + 1]
        del args[i:i + 2]
    if len(args) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    moat = Path(args[0]).resolve()
    out = open(log_file, "w", encoding="utf-8") if log_file else sys.stdout
    failed = []
    with tempfile.TemporaryDirectory(prefix="moat-acceptance-") as tmp:
        work = Path(tmp).resolve()
        run = Run(moat, work, out)
        for sid, title, fn in SCENARIOS:
            run.say(f"\n## {sid}: {title}")
            try:
                fn(run)
                run.say(f"PASS {sid}")
            except (Failed, AssertionError, KeyError, IndexError, ValueError, AttributeError,
                    subprocess.TimeoutExpired, OSError) as e:
                failed.append(sid)
                run.say(f"FAIL {sid}: {type(e).__name__}: {e}")
    summary = f"\n{len(SCENARIOS) - len(failed)}/{len(SCENARIOS)} scenarios passed"
    run.say(summary + (f"; failed: {', '.join(failed)}" if failed else ""))
    if log_file:
        out.close()
        print(summary.strip())
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
