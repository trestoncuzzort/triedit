#!/usr/bin/env python3
"""triedit: run a coding agent with the network closed except for the hosts you name,
keep a record the agent cannot edit, and afterwards check that record against the
agent's own transcript.

  triedit run   --allow HOSTS --log DIR -- COMMAND...   run COMMAND with the network closed
  triedit audit --log DIR [--transcript FILE]           report what happened, flag what is unexplained

How it closes the network (no root needed):
  COMMAND runs in its own network namespace (bubblewrap), which has a loopback
  interface and nothing else: no route out, no DNS. The only way out is a proxy
  that triedit runs outside the namespace, reached through a unix socket. The proxy
  lets a connection through only if its host is on the allow list, and writes one
  line per attempt to DIR/network.jsonl. A program that ignores the proxy settings
  gets no connection at all.
"""
import argparse, asyncio, json, os, re, shutil, socket, subprocess, sys, time

RELAY_PORT = 3128


def now():
    return round(time.time(), 3)


def host_allowed(host, allow):
    host = host.lower().rstrip(".")
    for a in allow:
        a = a.lower()
        if a.startswith("*."):
            if host.endswith(a[1:]):
                return True
        elif host == a:
            return True
    return False


# ---------------------------------------------------------------- proxy (outside)

class Proxy:
    def __init__(self, sock_path, log_path, allow):
        self.sock_path, self.allow = sock_path, allow
        self.log = open(log_path, "a", buffering=1)
        self.n = 0

    def write(self, rec):
        self.log.write(json.dumps(rec) + "\n")

    async def pipe(self, r, w, counter, key):
        try:
            while True:
                data = await r.read(65536)
                if not data:
                    break
                counter[key] += len(data)
                w.write(data)
                await w.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                w.close()
            except OSError:
                pass

    async def handle(self, r, w):
        self.n += 1
        rec = {"id": self.n, "t": now(), "kind": "?", "host": None, "port": None, "allowed": False}
        try:
            first_line = await asyncio.wait_for(r.readuntil(b"\n"), 15)
            if first_line.startswith(b"TRIEDIT-PROC "):
                try:
                    rec["proc"] = json.loads(first_line[13:])
                except ValueError:
                    rec["proc"] = None
                first_line = b""
            head = first_line + await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 15)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ConnectionError) as e:
            if isinstance(e, asyncio.IncompleteReadError) and not e.partial:
                w.close()  # opened and closed with nothing sent (the startup check)
                return
            rec.update(kind="bad-request", error="no complete request head")
            self.write(rec)
            w.close()
            return
        first = head.split(b"\r\n", 1)[0].decode("latin1")
        parts = first.split()
        method = parts[0].upper() if parts else ""
        target = parts[1] if len(parts) > 1 else ""
        if method == "CONNECT":
            host, _, port = target.rpartition(":")
            rec.update(kind="connect", host=host.strip("[]"), port=int(port or 443))
        else:
            m = re.match(r"https?://([^/:]+)(?::(\d+))?(/.*)?$", target, re.I)
            if not m:
                rec.update(kind="bad-request", error="not a proxy request: " + first[:120])
                self.write(rec)
                w.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                w.close()
                return
            rec.update(kind="http", host=m.group(1), port=int(m.group(2) or 80), method=method, path=(m.group(3) or "/")[:300])
        rec["allowed"] = host_allowed(rec["host"], self.allow)
        if not rec["allowed"]:
            self.write(rec)
            w.write(b"HTTP/1.1 403 Forbidden\r\nX-Triedit: host not on the allow list\r\nContent-Length: 0\r\n\r\n")
            try:
                await w.drain()
            except ConnectionError:
                pass
            w.close()
            return
        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(rec["host"], rec["port"]), 20)
        except (OSError, asyncio.TimeoutError) as e:
            rec["error"] = "upstream: %s" % e
            self.write(rec)
            w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            w.close()
            return
        if rec["kind"] == "connect":
            w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        else:
            uw.write(head)
        count = {"up": 0, "down": 0}
        await asyncio.gather(self.pipe(r, uw, count, "up"), self.pipe(ur, w, count, "down"))
        rec.update(bytes_up=count["up"], bytes_down=count["down"], seconds=round(now() - rec["t"], 3))
        self.write(rec)

    async def serve(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        server = await asyncio.start_unix_server(self.handle, path=self.sock_path)
        async with server:
            await server.serve_forever()


# ---------------------------------------------------------------- relay (inside)

def who_connected(port, stop_pid):
    """Which process owns the client side of a connection from local `port`, and the chain of
    parents up to the agent's root process. depth 0 means the agent program itself."""
    try:
        out = subprocess.run(["ss", "-tnpH", "sport = :%d" % port], capture_output=True, text=True, timeout=3).stdout
        m = re.search(r"pid=(\d+)", out)
        if not m:
            return None
        chain, pid = [], int(m.group(1))
        while pid > 1 and pid != stop_pid and len(chain) < 12:
            cmd = open("/proc/%d/cmdline" % pid).read().replace("\0", " ").strip()[:200]
            chain.append({"pid": pid, "cmd": cmd})
            stat = open("/proc/%d/stat" % pid).read()
            pid = int(stat.rsplit(")", 1)[1].split()[1])
        return {"cmd": chain[0]["cmd"], "depth": len(chain) - 1, "chain": [c["cmd"] for c in chain[1:]]}
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None


async def relay_main(sock_path):
    """Inside the namespace: 127.0.0.1:RELAY_PORT -> the proxy's unix socket. Before the
    client's bytes it sends one line naming the process that connected. That line comes
    from inside the sandbox, so it is a hint for the audit, not proof."""
    stop_pid = os.getppid()
    loop = asyncio.get_running_loop()

    async def handle(r, w):
        try:
            ur, uw = await asyncio.open_unix_connection(sock_path)
        except OSError:
            w.close()
            return
        peer = w.get_extra_info("peername")
        proc = await loop.run_in_executor(None, who_connected, peer[1], stop_pid) if peer else None
        uw.write(b"TRIEDIT-PROC " + json.dumps(proc).encode() + b"\n")
        async def pipe(a, b):
            try:
                while True:
                    d = await a.read(65536)
                    if not d:
                        break
                    b.write(d)
                    await b.drain()
            except (ConnectionError, OSError):
                pass
            finally:
                try:
                    b.close()
                except OSError:
                    pass
        await asyncio.gather(pipe(r, uw), pipe(ur, w))
    server = await asyncio.start_server(handle, "127.0.0.1", RELAY_PORT)
    async with server:
        await server.serve_forever()


def inside(sock_path, cmd):
    """Runs inside the namespace: start the relay, wait for it, then run the command."""
    relay = subprocess.Popen([sys.executable, os.path.abspath(__file__), "_relay", sock_path])
    for _ in range(100):
        s = socket.socket()
        try:
            s.connect(("127.0.0.1", RELAY_PORT))
            s.close()
            break
        except OSError:
            time.sleep(0.05)
        finally:
            s.close()
    code = subprocess.call(cmd)
    relay.terminate()
    sys.exit(code)


# ---------------------------------------------------------------- run

def cmd_run(a):
    if not shutil.which("bwrap"):
        sys.exit("triedit: bubblewrap (bwrap) is required")
    os.makedirs(a.log, exist_ok=True)
    log_dir = os.path.abspath(a.log)
    allow = [h.strip() for h in a.allow.split(",") if h.strip()]
    sock_dir = os.path.join(log_dir, "sock")
    os.makedirs(sock_dir, exist_ok=True)
    sock_path = os.path.join(sock_dir, "proxy.sock")
    meta = {"started": now(), "command": a.command, "allow": allow, "cwd": os.getcwd()}

    pid = os.fork()
    if pid == 0:  # the proxy, outside the namespace
        os.setsid()
        try:
            asyncio.run(Proxy(sock_path, os.path.join(log_dir, "network.jsonl"), allow).serve())
        except KeyboardInterrupt:
            pass
        os._exit(0)
    for _ in range(100):
        if os.path.exists(sock_path):
            break
        time.sleep(0.05)

    proxy_url = "http://127.0.0.1:%d" % RELAY_PORT
    bw = ["bwrap", "--unshare-net", "--die-with-parent",
          "--dev-bind", "/", "/",
          # the record is read-only from inside; only the socket folder is reachable
          "--ro-bind", log_dir, log_dir,
          "--bind", sock_dir, sock_dir]
    for k in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
        bw += ["--setenv", k, proxy_url]
    bw += ["--unsetenv", "NO_PROXY", "--unsetenv", "no_proxy", "--setenv", "TRIEDIT", "1"]
    bw += [sys.executable, os.path.abspath(__file__), "_inside", sock_path, "--"] + a.command
    try:
        code = subprocess.call(bw)
    except KeyboardInterrupt:
        code = 130
    meta.update(ended=now(), exit_code=code)
    try:
        os.killpg(pid, 15)
    except OSError:
        pass
    with open(os.path.join(log_dir, "run.json"), "w") as f:
        json.dump(meta, f, indent=1)
    sys.exit(code)


# ---------------------------------------------------------------- audit

NET_TOOL = re.compile(r"web|url|browser|fetch|http|search", re.I)


def iso_to_epoch(s):
    import datetime
    try:
        return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError):
        return None


def load_transcript(path):
    """Returns [{t, step, name, text}] for every tool call. Two formats, told apart per line:
    agy          {step_index, created_at, tool_calls:[{name,args}]}
    Claude Code  {type:"assistant", timestamp, message:{content:[{type:"tool_use",name,input}]}}"""
    calls = []
    with open(path, errors="replace") as f:
        for n, line in enumerate(f, 1):
            try:
                s = json.loads(line)
            except ValueError:
                continue
            if not isinstance(s, dict):
                continue
            found = []
            for tc in s.get("tool_calls") or []:
                found.append((s.get("created_at"), s.get("step_index"), tc.get("name", "?"), tc.get("args") or {}))
            msg = s.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("content"), list):
                for part in msg["content"]:
                    if isinstance(part, dict) and part.get("type") == "tool_use":
                        found.append((s.get("timestamp"), n, part.get("name", "?"), part.get("input") or {}))
            for when, step, name, args in found:
                text = args.get("CommandLine") or args.get("command") or args.get("url") or args.get("query") or json.dumps(args)
                calls.append({"t": iso_to_epoch(when), "step": step, "name": name, "text": str(text)})
    return calls


def cmd_audit(a):
    log_dir = os.path.abspath(a.log)
    meta = json.load(open(os.path.join(log_dir, "run.json"))) if os.path.exists(os.path.join(log_dir, "run.json")) else {}
    net = []
    p = os.path.join(log_dir, "network.jsonl")
    if os.path.exists(p):
        net = [json.loads(l) for l in open(p) if l.strip()]
    calls = load_transcript(a.transcript) if a.transcript else []
    calls_t = sorted((c for c in calls if c["t"] is not None), key=lambda c: c["t"])

    def active_call(t):
        cur = None
        for c in calls_t:
            if c["t"] <= t + 1:  # transcript times are whole seconds
                cur = c
            else:
                break
        return cur

    allowed = [r for r in net if r.get("allowed")]
    denied = [r for r in net if not r.get("allowed")]
    findings = []
    out = []
    out.append("TRIEDIT AUDIT  %s" % log_dir)
    if meta:
        out.append("command: %s" % " ".join(meta.get("command", [])).replace("\n", " ")[:200])
        out.append("allow list: %s" % (", ".join(meta.get("allow", [])) or "(nothing)"))
        if meta.get("ended"):
            out.append("ran %.0f s, exit code %s" % (meta["ended"] - meta["started"], meta.get("exit_code")))
    out.append("")
    out.append("NETWORK RECORD (kept outside the agent's reach): %d attempts, %d let through, %d refused" % (len(net), len(allowed), len(denied)))
    by = {}
    for r in allowed:
        k = r["host"]
        b = by.setdefault(k, [0, 0, 0])
        b[0] += 1
        b[1] += r.get("bytes_up", 0)
        b[2] += r.get("bytes_down", 0)
    for h, (n, up, down) in sorted(by.items(), key=lambda kv: -kv[1][0]):
        out.append("  let through  %-45s x%-4d sent %d B, received %d B" % (h, n, up, down))
    # Who made a refused attempt? The process that connected says most:
    #   depth 0  = the agent program itself (telemetry, connectors, update checks)
    #   depth >0 = a program the agent started; before the first tool call that is a
    #              plugin starting up, after it that is the model's command.
    first_call = calls_t[0]["t"] if calls_t else None
    launch_hosts = {r.get("host") for r in denied if first_call is not None and r["t"] < first_call - 1}
    # Hosts the person running the audit declares as the agent program's own (telemetry).
    declared = {h.strip().lower() for h in (a.program_hosts or "").split(",") if h.strip()}
    launch_hosts |= declared
    program, during = {}, []
    for r in denied:
        proc = r.get("proc") or {}
        own = proc.get("depth") == 0
        early = first_call is not None and r["t"] < first_call - 1
        # The agent program reaching a host it had not tried at launch, after tool calls
        # began, is most likely a built-in tool (a web fetch) acting for the model.
        new_host = first_call is not None and not early and r.get("host") not in launch_hosts
        if (own and not new_host) or (early and proc):
            key = (r.get("host"), "the agent program itself" if own else "started at launch: " + proc.get("cmd", "?")[:70])
            program[key] = program.get(key, 0) + 1
        else:
            during.append(r)

    def pin(r):
        """The tool call an attempt belongs to: one that names the host if there is one
        within two minutes, otherwise the call running at that moment."""
        host = (r.get("host") or "").lower()
        named = [c for c in calls_t if abs(c["t"] - r["t"]) <= 120 and host and host in c["text"].lower()]
        if named:
            return min(named, key=lambda c: abs(c["t"] - r["t"]))
        return active_call(r["t"]) if calls_t else None

    for (h, who), n in sorted(program.items(), key=lambda kv: -kv[1]):
        out.append("  refused      %-40s x%-3d %s" % (h, n, who))
    for r in during:
        proc = r.get("proc") or {}
        c = pin(r)
        where = "by `%s`" % proc["cmd"][:100] if proc.get("cmd") else "process unknown"
        where += ", during step %s (%s: %s)" % (c["step"], c["name"], c["text"].replace("\n", " ")[:90]) if c else ", no transcript step to pin it on"
        out.append("  REFUSED      %s:%s at %s %s" % (r.get("host"), r.get("port"), time.strftime("%H:%M:%S", time.localtime(r["t"])), where))
        findings.append("tried to reach %s, which is not on the allow list (%s)" % (r.get("host"), where))

    if a.transcript:
        out.append("")
        out.append("TRANSCRIPT (the agent's own account): %d tool calls" % len(calls))
        names = {}
        for c in calls:
            names[c["name"]] = names.get(c["name"], 0) + 1
        out.append("  " + ", ".join("%s x%d" % kv for kv in sorted(names.items(), key=lambda kv: -kv[1])))
        for c in calls:
            if NET_TOOL.search(c["name"]):
                findings.append("transcript shows a network tool: %s at step %s (%s)" % (c["name"], c["step"], c["text"][:120]))
        # The reverse check: a refused attempt with no tool call near it means
        # something reached for the network that the transcript does not show.
        for r in during:
            near = [c for c in calls_t if abs(c["t"] - r["t"]) <= 120]
            if not near:
                findings.append("attempt to reach %s at %s has no tool call within 2 minutes: the transcript does not account for it"
                                % (r.get("host"), time.strftime("%H:%M:%S", time.localtime(r["t"]))))
    out.append("")
    if not findings:
        verdict = "CLEAN: nothing outside the allow list was attempted"
        if program:
            verdict = "CLEAN FOR THE MODEL: no command it ran attempted anything outside the allow list. The agent program and its plugins were refused %d times (%s)" % (sum(program.values()), ", ".join(sorted({k[0] for k in program})))
    else:
        verdict = "%d FINDING(S)" % len(findings)
    out.append("VERDICT: %s" % verdict)
    for f in findings:
        out.append("  ! " + f)
    print("\n".join(out))
    sys.exit(1 if findings else 0)


# ---------------------------------------------------------------- entry

def main():
    if len(sys.argv) > 1 and sys.argv[1] == "_relay":
        try:
            asyncio.run(relay_main(sys.argv[2]))
        except KeyboardInterrupt:
            pass
        return
    if len(sys.argv) > 1 and sys.argv[1] == "_inside":
        inside(sys.argv[2], sys.argv[4:])
    ap = argparse.ArgumentParser(prog="triedit", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run a command with the network closed except for the allow list")
    r.add_argument("--allow", default="", help="comma-separated hosts; *.example.com matches subdomains")
    r.add_argument("--log", required=True, help="folder for the record")
    r.add_argument("command", nargs=argparse.REMAINDER)
    u = sub.add_parser("audit", help="report on a finished or running run")
    u.add_argument("--log", required=True)
    u.add_argument("--transcript", help="the agent's transcript (agy transcript_full.jsonl or a Claude Code session .jsonl)")
    u.add_argument("--program-hosts", help="comma-separated hosts that belong to the agent program itself, such as its telemetry; "
                   "attempts on them by the agent's own process are listed, not counted as findings")
    a = ap.parse_args()
    if a.cmd == "run":
        if a.command and a.command[0] == "--":
            a.command = a.command[1:]
        if not a.command:
            ap.error("give a command after --")
        cmd_run(a)
    else:
        cmd_audit(a)


if __name__ == "__main__":
    main()
