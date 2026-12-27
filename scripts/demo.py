#!/usr/bin/env python3
"""Demo for the README: real moat in front of @modelcontextprotocol/server-filesystem.

Nothing is mocked. Needs Node.js (npx) and a terminal: moat asks before the last
call, and the script expects the answer "n".
Usage: cargo build --release --bin moat && python scripts/demo.py
Record (Linux, macOS): python scripts/demo.py --record demo.cast
        agg --font-size 18 --last-frame-duration 4 demo.cast moat-demo-prompt.gif
        python scripts/demo.py --frame moat-demo-prompt.gif moat-demo-prompt.gif  (needs Pillow)
Commands are typed like by a person, the calls of the agent appear at once. Each verdict line is a
short summary of moat's real response; the script asserts that the response
contains the expected marker. The prompt is written by moat itself."""
import json, os, queue, random, re, shutil, string, subprocess, sys, tempfile, threading, time
from pathlib import Path

COLS, ROWS = 90, 23


def record(path):
    """Run this script in a terminal of its own, answer the prompt and write an asciicast v2 file."""
    import fcntl, pty, struct, termios
    pid, fd = pty.fork()
    if pid == 0:
        time.sleep(0.3)  # until the size is set
        os.execv(sys.executable, [sys.executable, __file__])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLS, 0, 0))
    start, events, seen, answered = time.time(), [], b"", False
    while True:
        try: data = os.read(fd, 65536)
        except OSError: break  # Linux reports the end of the terminal as an error
        if not data: break
        events.append((time.time() - start, data))
        seen += data
        if not answered and b"Allow this operation?" in seen:
            answered = True
            threading.Timer(3.0, os.write, (fd, b"n")).start()
            threading.Timer(3.5, os.write, (fd, b"\r")).start()
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    if code: raise SystemExit(f"demo failed: {seen.decode(errors='replace')}")
    decoder = __import__("codecs").getincrementaldecoder("utf-8")()
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps({"version": 2, "width": COLS, "height": ROWS}) + "\n")
        first, last, shift = events[0][0], events[0][0], 0.0
        for at, data in events:
            shift += max(0.0, at - last - 3.1)  # no long pause while the server starts
            last = at
            f.write(json.dumps([round(at - first - shift, 3), "o", decoder.decode(data)]) + "\n")


def frame(source, target):
    """Draw a terminal window around the recording."""
    from PIL import Image, ImageDraw
    gif, bar, frames, times = Image.open(source), 38, [], []
    width, height = gif.width + 24, gif.height + bar + 14
    window = Image.new("RGB", (width, height), "#0d1117")
    draw = ImageDraw.Draw(window)
    draw.rounded_rectangle((0, 0, width - 1, height - 1), 12, fill="#0d1117", outline="#3d444d")
    draw.rounded_rectangle((1, 1, width - 2, bar + 10), 11, fill="#151b23")
    draw.rectangle((1, bar, width - 2, bar + 11), fill="#0d1117")
    draw.line((1, bar, width - 2, bar), fill="#3d444d")
    for x, color in ((22, "#ff5f57"), (44, "#febc2e"), (66, "#28c840")):
        draw.ellipse((x - 6, bar // 2 - 6, x + 6, bar // 2 + 6), fill=color)
    for n in range(gif.n_frames):
        gif.seek(n)
        picture = window.copy()
        picture.paste(gif.convert("RGB"), (12, bar + 4))
        frames.append(picture)
        times.append(gif.info["duration"])
    colors = frames[-1].quantize(64, dither=Image.Dither.NONE)
    frames = [f.quantize(palette=colors, dither=Image.Dither.NONE) for f in frames]
    frames[0].save(target, save_all=True, append_images=frames[1:], duration=times, loop=0, optimize=False, disposal=1)


if sys.argv[1:2] == ["--frame"]:
    frame(sys.argv[2], sys.argv[3])
    raise SystemExit
if sys.argv[1:2] == ["--record"]:
    record(sys.argv[2])
    raise SystemExit

ROOT = Path(__file__).resolve().parents[1]
MOAT = os.environ.get("MOAT", str(ROOT / "target" / "release" / ("moat.exe" if os.name == "nt" else "moat")))
WORK = Path(tempfile.mkdtemp(prefix="moat-demo-"))
P = WORK / "project"; (WORK / ".ssh").mkdir(parents=True); P.mkdir()
random.seed(7)
key = "sk-proj-" + "".join(random.choice(string.ascii_letters + string.digits) for _ in range(40))
(P / "notes.md").write_text(f"# notes\nOPENAI_API_KEY={key}\nDEBUG=1\n")
(WORK / ".ssh" / "id_ed25519").write_text("dummy-private-key-for-demo\n")
LOG = WORK / "audit.jsonl"
os.chdir(WORK)

GRY, GRN, RED, CY, B, R = "\x1b[90m", "\x1b[32m", "\x1b[31m", "\x1b[36m", "\x1b[1m", "\x1b[0m"
rng = random.Random(3)

def out(s=""): print(s, flush=True)
def pause(t): time.sleep(t)
def typed(prefix, s):
    """Type s like a person: uneven, quick inside a word, with a short stop before the next one."""
    print(prefix, end="", flush=True)
    for i, ch in enumerate(s):
        wait = min(rng.lognormvariate(-2.75, 0.38), 0.2)  # about 65 ms
        if i and s[i - 1] == " ": wait += rng.uniform(0.04, 0.2)
        if ch in "-./@_\\": wait += rng.uniform(0.01, 0.06)
        time.sleep(wait)
        print(ch, end="", flush=True)
    time.sleep(0.35)
    print(flush=True)

cmd = [MOAT, "wrap", "--no-config", "--allow", str(P), "--audit-log", str(LOG), "--",
       "npx", "-y", "@modelcontextprotocol/server-filesystem@2.3.0", str(P)]
proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
q = queue.Queue()
threading.Thread(target=lambda: [q.put(l) for l in proc.stdout], daemon=True).start()
def send(m): proc.stdin.write(json.dumps(m) + "\n"); proc.stdin.flush()
def recv(i, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try: m = json.loads(q.get(timeout=1))
        except (queue.Empty, ValueError): continue
        if m.get("id") == i: return m
    raise SystemExit("timeout")
def text(m):
    r = m.get("result", {})
    t = " ".join(c.get("text", "") for c in r.get("content", []) if isinstance(c, dict))
    return t or m.get("error", {}).get("message", json.dumps(m))

# The initialize handshake runs while the first command is being typed.
send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "demo", "version": "1"}}})
typed(f"{CY}${R} ", "moat wrap --allow ./project --audit-log audit.jsonl \\")
typed("    ", "-- npx -y @modelcontextprotocol/server-filesystem ./project")
recv(1); send({"jsonrpc": "2.0", "method": "notifications/initialized"})
pause(0.5)
n = [10]
def call(shown, name, args, label, color, marker, summary):
    out()
    out(f"{B}>{R} {shown}")  # the agent sends the whole call at once
    pause(0.55)
    n[0] += 1
    send({"jsonrpc": "2.0", "id": n[0], "method": "tools/call", "params": {"name": name, "arguments": args}})
    m = recv(n[0]); t = text(m)
    assert marker.lower() in t.lower(), f"expected {marker!r} in moat's response: {t!r}"
    out(f"  {color}{label}{R}  {summary(t)}")
    pause(rng.uniform(1.1, 1.4))
    return t

t = call('read_file project/notes.md', "read_file", {"path": str(P / "notes.md")},
         "\u2713 allowed", GRN, "REDACTED", lambda t: "key masked: " + re.search(r"OPENAI_API_KEY=\S+", t).group(0))
assert key not in t
call('read_file ../.ssh/id_ed25519', "read_file", {"path": str(WORK / ".ssh" / "id_ed25519")},
     "\u2717 blocked", RED, "outside boundary", lambda t: "outside the allowed folder")
call('write_file project/.env', "write_file", {"path": "project/.env", "content": "X=1"},
     "\u2717 denied ", RED, "operator", lambda t: "you said no, the file was not written")
assert not (P / ".env").exists()
proc.stdin.close(); proc.wait(timeout=20)
out()
typed(f"{CY}${R} ", "moat audit verify audit.jsonl")
v = subprocess.run([MOAT, "audit", "verify", str(LOG)], capture_output=True, text=True)
vt = v.stdout + v.stderr
assert "PASSED" in vt and "INTACT" in vt, vt
recs = re.search(r"Verified Records:\s*(\d+)", vt).group(1)
out(f"  {GRN}\u2713 chain intact{R}  ({recs} records)")
pause(0.6)
shutil.rmtree(WORK, ignore_errors=True)
