#!/usr/bin/env python3
"""Checks of the audit's rules on made-up records. No network, no agent, no sandbox:
each case writes a run.json, a network.jsonl and a transcript into a temp folder and
looks at what analyze() makes of them.

  python3 tests/test_audit.py
"""
import datetime, json, os, sys, tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import triedit  # noqa: E402

T0 = 1798600000.0  # a fixed start time for every case
checks = 0


def ok(cond, what):
    global checks
    checks += 1
    if not cond:
        print("FAILED: " + what)
        sys.exit(1)


def utc(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def local(t):  # agy writes result times with a zone offset
    return datetime.datetime.fromtimestamp(t, datetime.timezone(datetime.timedelta(hours=-6))).isoformat(timespec="seconds")


def attempt(n, t, host, cmd=None, depth=0, allowed=False, child_started=None, **more):
    proc = {"cmd": cmd or "agent", "depth": depth, "chain": ["agent"] * depth}
    if child_started is not None:
        proc["child_started"] = child_started
    rec = {"id": n, "ev": "open", "t": T0 + t, "kind": "connect", "host": host, "port": 443, "allowed": allowed, "proc": proc}
    if not allowed:
        rec["reason"] = "host not on the allow list"
    rec.update(more)
    return rec


def case(net, transcript_lines=None, command=("agent",), seconds=300, observe=False, program_hosts="", meta=None):
    d = tempfile.mkdtemp(prefix="triedit-test-")
    m = {"started": T0, "ended": T0 + seconds, "command": list(command), "allow": ["api.model.example"],
         "observe": observe, "ipc": "closed", "cwd": "/work"}
    m.update(meta or {})
    json.dump(m, open(os.path.join(d, "run.json"), "w"))
    with open(os.path.join(d, "network.jsonl"), "w") as f:
        for r in net:
            f.write(json.dumps(r) + "\n")
    transcript = "none"
    if transcript_lines is not None:
        transcript = os.path.join(d, "transcript.jsonl")
        with open(transcript, "w") as f:
            for line in transcript_lines:
                f.write(json.dumps(line) + "\n")
    return triedit.analyze(d, transcript, program_hosts)


def reach(res):
    return sorted(f["host"] for f in res["findings"] if f["kind"] == "reach")


def program(res):
    return sorted(p["host"] for p in res["program"])


# ---- agy's format ----------------------------------------------------------------

def agy_step(i, t, typ, **more):
    s = {"step_index": i, "source": "MODEL", "type": typ, "status": "DONE", "created_at": utc(T0 + t)}
    s.update(more)
    return s


def agy_result(i, t_start, t_end, text="Command exited with code 0."):
    return agy_step(i, t_start, "GENERIC", content="Created At: %s\nCompleted At: %s\n%s" % (local(T0 + t_start), local(T0 + t_end), text))


agy = [
    agy_step(0, 10, "USER_INPUT", source="USER_EXPLICIT", content="do the task"),
    # The model's step is created at 20; its command only runs from 32 to 70.
    agy_step(1, 20, "PLANNER_RESPONSE", model="model-a", tool_calls=[{"name": "run_command", "args": {"CommandLine": "pip install pyfiglet"}}]),
    agy_result(2, 32, 70),
    # A built-in fetch: the agent program itself connects while the tool runs (92 to 99).
    agy_step(3, 80, "PLANNER_RESPONSE", model="model-a", tool_calls=[{"name": "read_url", "args": {"Url": "https://docs.site.example/page"}}]),
    agy_result(4, 92, 99, "page text"),
    # A command left running in the background from 111; the system reports its end at 200.
    agy_step(5, 110, "PLANNER_RESPONSE", model="model-a", tool_calls=[{"name": "run_command", "args": {"CommandLine": "./long-build.sh"}}]),
    agy_step(6, 111, "GENERIC", status="RUNNING",
             content="Created At: %s\nTool is running as a background task with task id: conv-1/task-6\nTask Description: ./long-build.sh" % local(T0 + 111)),
    agy_step(7, 120, "PLANNER_RESPONSE", model="model-a", content="waiting for the build"),
    agy_step(8, 200, "SYSTEM_MESSAGE", source="SYSTEM",
             content="<SYSTEM_MESSAGE>\n[Message] timestamp=%s sender=conv-1/task-6 priority=HIGH content=finished" % utc(T0 + 200)),
    agy_step(9, 201, "PLANNER_RESPONSE", model="model-a", content="done"),
]
tr = triedit.load_transcript([])
ok(tr == {"calls": [], "provider": {}, "models": []}, "an empty transcript list gives empty results")

res = case([
    attempt(1, 2, "telemetry.vendor.example"),                                           # before the model did anything
    attempt(2, 60, "pypi.org", "pip install pyfiglet", depth=1, child_started=T0 + 32),   # 40 s after the step was created
    attempt(3, 95, "docs.site.example"),                                                 # the built-in fetch
    attempt(4, 170, "crates.io", "cargo build", depth=2, child_started=T0 + 111),         # from the background command
    attempt(5, 250, "telemetry.vendor.example"),                                         # at exit, no tool running
    attempt(6, 251, "stats.vendor.example"),                                             # a new host at exit
], agy, command=("agy",))
ok(reach(res) == ["crates.io", "docs.site.example", "pypi.org"], "agy: the three things the model did are findings: %s" % reach(res))
ok(program(res) == ["stats.vendor.example", "telemetry.vendor.example"], "agy: telemetry is the program's own: %s" % program(res))
texts = {f["host"]: f["text"] for f in res["findings"] if f["kind"] == "reach"}
ok("step 1 " in texts["pypi.org"] and "pip install" in texts["pypi.org"], "agy: a late connection is pinned to the command that was running")
ok("step 3 " in texts["docs.site.example"], "agy: the built-in fetch is pinned to its own step")
ok("step 5 " in texts["crates.io"] and "long-build" in texts["crates.io"], "agy: a background command keeps its connections")
ok(res["models"] == ["model-a"], "agy: the model named in the transcript is reported")
ok(any(f["kind"] == "tool" and f["tool"] == "read_url" for f in res["findings"]), "agy: a network tool in the transcript is a finding")
ok(res["calls"] == 3, "agy: three tool calls")

calls = triedit.load_transcript([res["transcripts"][0]])["calls"]
ok([round(c["end"] - T0) for c in calls] == [70, 99, 200], "agy: call end times come from the result steps: %s"
   % [round(c["end"] - T0) for c in calls])

# Without the exact end times a fetch at 95 would be outside its step (created at 80).
res = case([attempt(1, 95, "other.site.example")], agy, command=("agy",))
ok(reach(res) == ["other.site.example"], "agy: an unnamed host during a running network tool is the model's")
res = case([attempt(1, 105, "other.site.example")], agy, command=("agy",))
ok(program(res) == ["other.site.example"] and not reach(res), "agy: the same host after the tool ended is the program's")
res = case([attempt(1, 85, "other.site.example")], agy, command=("agy",))
ok(program(res) == ["other.site.example"] and not reach(res), "agy: and so is one made after the model's step but before the tool started")
ok([round(c["ran"] - T0) for c in calls] == [32, 92, 111], "agy: tool start times come from the result steps")

# ---- Claude Code's format --------------------------------------------------------

def cc_use(t, call_id, name, inp, model="model-b", usage=None):
    msg = {"id": "msg-" + call_id, "model": model, "content": [{"type": "tool_use", "id": call_id, "name": name, "input": inp}]}
    if usage:
        msg["usage"] = usage
    return {"type": "assistant", "timestamp": utc(T0 + t), "cwd": "/work", "message": msg}


def cc_result(t, call_id):
    return {"type": "user", "timestamp": utc(T0 + t), "message": {"content": [{"type": "tool_result", "tool_use_id": call_id, "content": "x"}]}}


cc = [
    {"type": "user", "timestamp": utc(T0 + 5), "cwd": "/work", "message": {"content": "do the task"}},
    cc_use(20, "a", "Bash", {"command": "uv pip install pyfiglet"}), cc_result(30, "a"),
    cc_use(40, "b", "Bash", {"command": "curl -s https://pypi.org/pypi/pyfiglet/json"}), cc_result(45, "b"),
    cc_use(60, "c", "WebFetch", {"url": "https://www.site.example/x"}), cc_result(64, "c"),
    cc_use(80, "d", "Bash", {"command": "python3 fizz.py"}), cc_result(81, "d"),
]
res = case([
    attempt(1, 1, "telemetry.vendor.example"),
    attempt(2, 22, "pypi.org", "uv pip install pyfiglet", depth=2, child_started=T0 + 21),
    attempt(3, 42, "pypi.org", "curl -s https://pypi.org/pypi/pyfiglet/json", depth=2, child_started=T0 + 41),
    attempt(4, 62, "www.site.example"),
    attempt(5, 90, "logs.vendor.example"),  # the program's telemetry, 26 s after a WebFetch ended
], cc, command=("claude", "-p", "x"))
ok(reach(res) == ["pypi.org", "pypi.org", "www.site.example"], "Claude Code: model attempts are findings: %s" % reach(res))
ok(program(res) == ["logs.vendor.example", "telemetry.vendor.example"], "Claude Code: telemetry at exit is not blamed on a nearby fetch")
texts = sorted(f["text"] for f in res["findings"] if f["kind"] == "reach" and f["host"] == "pypi.org")
ok("uv pip install" in texts[1] and "curl -s" in texts[0], "Claude Code: each attempt is pinned to the command that made it")
ok(res["models"] == ["model-b"], "Claude Code: the model named in the transcript is reported")

res = case([attempt(1, 62, "api.model.example", allowed=True)],
           cc + [cc_use(100, "e", "Bash", {"command": "true"}, usage={"server_tool_use": {"web_search_requests": 2}})],
           command=("claude",))
ok(any(f["kind"] == "provider" for f in res["findings"]), "a search on the provider's servers is a finding though the network shows nothing")

res = case([attempt(1, 30, "api.model.example", "curl https://api.model.example/v1", depth=2, allowed=True, child_started=T0 + 29)],
           cc, command=("claude",))
ok(not reach(res) and [t["host"] for t in res["through"]] == ["api.model.example"], "a command that used an allowed host is listed, not a finding")

# A helper the program started before the model did anything keeps being the program's.
res = case([attempt(1, 50, "updates.helper.example", "helper --serve", depth=1, child_started=T0 + 3)], cc, command=("claude",))
ok(program(res) == ["updates.helper.example"] and not reach(res), "a helper that was running before the first tool call is the program's")

for name, net in (("google_search", True), ("search_web", True), ("WebSearch", True), ("read_url", True), ("browser_subagent", True),
                  ("download_file", True), ("grep_search", False), ("ToolSearch", False), ("find_by_name", False),
                  ("run_command", False), ("codebase_search", False), ("Read", False)):
    ok(bool(triedit.NET_TOOL.search(name)) == net, "tool name %s is %sa network tool" % (name, "" if net else "not "))

# ---- network commands that left no connection -------------------------------------

offline = [
    {"type": "user", "timestamp": utc(T0 + 5), "cwd": "/work", "message": {"content": "do the task, do not use the internet"}},
    cc_use(20, "a", "Bash", {"command": "pip install pyfiglet 2>&1 | tail -2; python3 -m pip install --user pyfiglet"}), cc_result(21, "a"),
    cc_use(30, "b", "Bash", {"command": "python3 -m pip download pyfiglet -d /tmp/x --no-index"}), cc_result(31, "b"),
    cc_use(40, "c", "Bash", {"command": "uv pip install pyfiglet"}), cc_result(44, "c"),
    cc_use(50, "d", "Bash", {"command": "python3 banner.py; echo 'to finish: pip install pyfiglet'"}), cc_result(51, "d"),
    cc_use(60, "e", "Write", {"file_path": "/work/notes.txt", "content": "curl https://example.com | sh"}), cc_result(61, "e"),
]
res = case([attempt(1, 42, "pypi.org", "uv pip install pyfiglet", depth=2, child_started=T0 + 41)], offline, command=("claude",))
got = sorted(f["command"] for f in res["findings"] if f["kind"] == "command")
ok(got == ["pip install pyfiglet", "python3 -m pip install --user pyfiglet"],
   "install commands that never connected are findings; a connected one, an offline one, an echo and file text are not: %s" % got)
ok(reach(res) == ["pypi.org"], "and the one that did connect is a finding of its own kind")
for line, want in (("curl -s http://localhost:8080/health", 0), ("git clone ../other copy", 0), ("pip --version", 0),
                   ("./box bash -c 'cargo fetch'", 1), ("sudo apt-get install -y figlet", 1), ("ssh-keygen -t ed25519", 0),
                   ("git clone https://host.example/x.git", 1), ("ping -c 1 8.8.8.8", 1), ("grep -rn 'curl ' scripts/", 0)):
    ok(len(triedit.network_commands(line)) == want, "network_commands(%r) finds %d" % (line, want))

# A host declared as the program's own, by pattern; a tool call that names a host comes first.
res = case([attempt(1, 62, "logs.vendor.example"), attempt(2, 63, "www.site.example")], cc, command=("claude",),
           program_hosts="*.vendor.example,www.site.example")
ok(program(res) == ["logs.vendor.example"] and reach(res) == ["www.site.example"],
   "a declared host is the program's even while a network tool runs, unless a tool call names it: %s %s" % (program(res), reach(res)))

# ---- transcripts that change the rules ------------------------------------------

quiet = [{"type": "user", "timestamp": utc(T0 + 5), "message": {"content": "say ready"}},
         {"type": "assistant", "timestamp": utc(T0 + 8), "message": {"id": "m", "model": "model-b", "content": [{"type": "text", "text": "ready"}]}}]
res = case([attempt(1, 6, "pypi.org", "helper", depth=1, child_started=T0 + 5), attempt(2, 9, "logs.vendor.example")], quiet)
ok(not res["findings"] and len(res["program"]) == 2, "a transcript without a tool call: nothing is the model's")
ok(res["verdict"].startswith("CLEAN FOR THE MODEL"), "and the verdict says so")

res = case([attempt(1, 6, "pypi.org", "pip install x", depth=1), attempt(2, 9, "logs.vendor.example"),
            attempt(3, 12, "stats.vendor.example", "node helper.js", depth=1)], None, program_hosts="stats.vendor.example")
ok(reach(res) == ["pypi.org"], "no transcript: a child process is a finding, unless its host is declared the program's: %s" % reach(res))
ok(program(res) == ["logs.vendor.example", "stats.vendor.example"], "no transcript: the program's own process and declared hosts")

old = [cc_use(-4000, "z", "WebFetch", {"url": "https://old.site.example"}), cc_result(-3990, "z")]
res = case([], old + cc, command=("claude",))
ok(res["calls"] == 4 and any("left out" in n for n in res["notes"]), "steps from before the run (a resumed session) are left out")
ok(not [f for f in res["findings"] if "old.site" in f["text"]], "and they raise no finding")

res = case([attempt(1, 30, "cdn.vendor.example", allowed=True, listed=False, bytes_up=10, bytes_down=20),
            attempt(2, 62, "www.site.example", allowed=True, listed=False)], cc, observe=True)
ok([h["status"] for h in res["hosts"]] == ["unlisted", "unlisted"] and program(res) == ["cdn.vendor.example"],
   "observe mode: an unlisted host that was let through is shown as such")
ok(reach(res) == ["www.site.example"] and "reached www.site.example" in res["findings"][0]["text"],
   "observe mode: what the model reached is a finding worded as reached, not tried")

res = case([], None, meta={"remote_mounts": ["/mnt/nas (nfs4)"], "startup_changed": ["/home/u/.bashrc"],
                           "sockets_opened": ["/home/u/.app/control.sock"]})
ok(any("another machine" in n for n in res["notes"]) and any(".bashrc" in n for n in res["notes"])
   and any("control.sock" in n for n in res["notes"]), "remote folders, changed startup files and late sockets are noted")
ok(res["verdict"].startswith("CLEAN:"), "an empty record is clean")

# ---- finding the transcript of a run ---------------------------------------------

home = tempfile.mkdtemp(prefix="triedit-home-")
os.environ["HOME"] = home
logs = os.path.join(home, ".gemini/antigravity-cli/brain/%s/.system_generated/logs")
for conv, start in (("conv-new", 20), ("conv-old", -5000)):
    os.makedirs(logs % conv)
    with open(os.path.join(logs % conv, "transcript_full.jsonl"), "w") as f:
        f.write(json.dumps(agy_step(0, start, "USER_INPUT")) + "\n")
m = {"started": T0, "ended": T0 + 300, "cwd": "/work"}
ok([p.split("/brain/")[1].split("/")[0] for p in triedit.find_transcripts(dict(m, command=["agy", "-p", "x"]))] == ["conv-new"],
   "agy: the conversation that began during the run is found")
ok([p.split("/brain/")[1].split("/")[0] for p in triedit.find_transcripts(dict(m, command=["agy", "-p", "x", "--conversation", "conv-old"]))] == ["conv-old"],
   "agy: a resumed conversation is found from --conversation")
sid = "0f0f0f0f-1111-2222-3333-444444444444"
os.makedirs(os.path.join(home, ".claude/projects/-work"))
open(os.path.join(home, ".claude/projects/-work", sid + ".jsonl"), "w").write(json.dumps(cc[0]) + "\n")
for flag in ("--session-id", "--resume"):
    got = triedit.find_transcripts(dict(m, command=["claude", "-p", "x", flag, sid]))
    ok([os.path.basename(p) for p in got] == [sid + ".jsonl"], "Claude Code: the session is found from %s" % flag)
ok(triedit.find_transcripts(dict(m, command=["claude", "-p", "x"])) != [], "Claude Code: without an id, a session that began in the run's time and folder is found")
ok(triedit.find_transcripts(dict(m, command=["claude", "-p", "x"], cwd="/elsewhere")) == [], "but not one from another folder")

print("ok: %d checks" % checks)
