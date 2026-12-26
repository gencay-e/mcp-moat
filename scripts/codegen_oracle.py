"""Checks `moat codegen` output with independent tools: Python's own parser and `mypy --strict`
for the Python stubs, `tsc --strict` for the TypeScript stubs, on the hard cases in
scripts/fixtures/codegen-hard-cases.json.

Usage: python scripts/codegen_oracle.py path/to/moat
"""
import ast
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

CASES = Path(__file__).parent / "fixtures" / "codegen-hard-cases.json"


def run(cmd, **kw):
    print("$", " ".join(str(c) for c in cmd), flush=True)
    result = subprocess.run(cmd, text=True, encoding="utf-8", errors="replace", capture_output=True, **kw)
    if result.returncode != 0:
        sys.exit(f"FAILED ({result.returncode}):\n{result.stdout}{result.stderr}")
    return result.stdout


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    moat = Path(sys.argv[1]).resolve()
    tsc = shutil.which("tsc")
    mypy = [sys.executable, "-m", "mypy"]
    case_count = len(json.loads(CASES.read_text(encoding="utf-8"))["result"]["tools"])
    with tempfile.TemporaryDirectory(prefix="moat-codegen-oracle-") as tmp:
        tmp = Path(tmp)
        py, ts = tmp / "stubs.py", tmp / "stubs.ts"
        run([moat, "codegen", "--no-config", "--from-json", CASES, "--format", "python", "--output", py])
        run([moat, "codegen", "--no-config", "--from-json", CASES, "--format", "ts", "--output", ts])
        ast.parse(py.read_text(encoding="utf-8"), filename=str(py))
        print("ast.parse: ok")
        run(mypy + ["--strict", "--no-incremental", "--cache-dir", str(tmp / ".mypy"), py])
        if tsc is None:
            sys.exit("tsc not found (npm install -g typescript)")
        run([tsc, "--strict", "--noEmit", "--target", "es2022", "--lib", "es2022", ts])
        consumer = tmp / "consumer.ts"
        consumer.write_text(
            '/// <reference path="./stubs.ts" />\n'
            'void mcp.mixed_map({ k: "v", extra: 42 });\n'
            'void mcp.mixed_map({ k: null, kwargs: "ok" });\n',
            encoding="utf-8",
        )
        run([tsc, "--strict", "--noEmit", "--target", "es2022", "--lib", "es2022", consumer])
    print(f"codegen oracle: all {case_count} hard cases pass ast.parse, mypy --strict and tsc --strict")


if __name__ == "__main__":
    main()
