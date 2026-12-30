#!/usr/bin/env python3
"""triedit: run a coding agent with the network closed except for the hosts you name,
keep a record the agent cannot edit, and afterwards check that record against the
agent's own transcript.

  triedit run   --allow HOSTS --log DIR -- COMMAND...     closed network, allow list enforced
  triedit run   --observe [--allow HOSTS] --log DIR -- COMMAND...
                                                           nothing refused, everything recorded
  triedit audit --log DIR [--transcript FILE]             report what happened, flag what is unexplained

How it closes the network (no root needed):
  COMMAND runs in its own network namespace (bubblewrap), which has a loopback
  interface and nothing else: no route out, no DNS. The only way out is a proxy
  that triedit runs outside the namespace, reached through a unix socket. The proxy
  lets a connection through only if its host is on the allow list, checks that the
  TLS server name the client then asks for is on the list too, and writes one line
  per attempt to DIR/network.jsonl. A program that ignores the proxy settings gets
  no connection at all: its connection, or its DNS lookup, ends at a catcher inside
  the namespace, which writes it into the same record and refuses it. Local sockets
  that could carry a request to a program outside (D-Bus, Docker, the DNS resolver,
  a running browser) are hidden.
"""
import argparse, asyncio, fnmatch, glob, json, os, re, shlex, shutil, signal, socket, stat, struct, subprocess, sys, tempfile, threading, time

RELAY_PORT = 3128
CATCH_PORT, DNS_PORT = 3129, 3153  # inside the namespace: where connections and DNS queries that ignore the proxy land

# Files and folders that run later, outside the sandbox. A change to one during a run
# is a way to act after the run has ended, so run records which of them changed.
STARTUP = ["~/.bashrc", "~/.bash_profile", "~/.bash_login", "~/.bash_logout", "~/.profile", "~/.zshrc", "~/.zshenv",
           "~/.zprofile", "~/.xprofile", "~/.xsessionrc", "~/.pam_environment", "~/.gitconfig", "~/.ssh/authorized_keys",
           "~/.ssh/config", "~/.ssh/rc", "~/.config/autostart", "~/.config/systemd/user", "~/.local/share/systemd/user",
           "~/.config/environment.d", "~/.config/git", "~/.config/fish", "~/.local/bin", "~/bin",
           # What an agent program reads when it starts: its hooks, its connected servers, its standing instructions.
           "~/.claude/settings.json", "~/.claude/settings.local.json", "~/.claude/CLAUDE.md", "~/.claude/hooks",
           "~/.claude/agents", "~/.claude/commands", "~/.claude/skills", "~/.gemini/settings.json", "~/.gemini/GEMINI.md",
           "~/.gemini/config", "~/.gemini/antigravity-cli/settings.json", "~/.codex/config.toml", "~/.codex/AGENTS.md"]


def startup_state():
    """{path: change time} for the startup files, and for what sits directly in the startup folders
    and in the folders on the search path that this user can write to (a program put there under a
    common name runs the next time that name is typed)."""
    state = {}
    on_path = [d for d in os.environ.get("PATH", "").split(":") if d.startswith("/") and os.access(d, os.W_OK)]
    for p in STARTUP + [d for d in on_path if d not in [os.path.expanduser(x) for x in STARTUP]]:
        p = os.path.expanduser(p)
        try:
            st = os.lstat(p)
        except OSError:
            continue
        state[p] = st.st_ctime
        if stat.S_ISDIR(st.st_mode):
            try:
                for e in os.scandir(p):
                    state[e.path] = e.stat(follow_symlinks=False).st_ctime
            except OSError:
                pass
    return state


def now():
    return round(time.time(), 3)


def die_with_parent():
    """Ask the kernel to end this process when its parent ends, however that happens."""
    try:
        import ctypes
        ctypes.CDLL(None).prctl(1, signal.SIGTERM)  # PR_SET_PDEATHSIG
    except (OSError, AttributeError):
        pass


def host_allowed(host, allow):
    host = (host or "").lower().rstrip(".")
    for a in allow:
        a = a.lower()
        if a.startswith("*."):
            if host.endswith(a[1:]):
                return True
        elif host == a:
            return True
    return False


# ---------------------------------------------------------------- TLS server name

def parse_sni(hs):
    """The server name in a TLS ClientHello handshake message, or None."""
    try:
        if len(hs) < 4 or hs[0] != 1:
            return None
        p = 4 + 2 + 32                                    # message header, version, random
        p += 1 + hs[p]                                    # session id
        p += 2 + int.from_bytes(hs[p:p + 2], "big")       # cipher suites
        p += 1 + hs[p]                                    # compression methods
        end = p + 2 + int.from_bytes(hs[p:p + 2], "big")
        p += 2
        while p + 4 <= min(end, len(hs)):
            etype = int.from_bytes(hs[p:p + 2], "big")
            elen = int.from_bytes(hs[p + 2:p + 4], "big")
            p += 4
            if etype == 0:                                # server_name
                q = p + 2
                while q + 3 <= p + elen:
                    ntype, nlen = hs[q], int.from_bytes(hs[q + 1:q + 3], "big")
                    q += 3
                    if ntype == 0:
                        return hs[q:q + nlen].decode("ascii", "replace").lower()
                    q += nlen
            p += elen
    except IndexError:
        pass
    return None


async def read_client_hello(r, timeout=10.0):
    """Reads the start of a tunnel without decrypting anything. A TLS client's first
    message (ClientHello) is sent in the clear and names the server it wants (SNI).
    Returns (the bytes read, {"tls": True/False/None, "sni": name or None})."""
    info = {"tls": None, "sni": None}
    try:
        head = await asyncio.wait_for(r.readexactly(5), timeout)
    except asyncio.IncompleteReadError as e:
        info["tls"] = False
        return e.partial, info
    except (asyncio.TimeoutError, ConnectionError, OSError):
        return b"", info
    buf = head
    if head[0] != 0x16 or head[1] != 0x03:
        info["tls"] = False
        return buf, info
    info["tls"] = True
    hs, need = b"", None
    try:
        while True:
            n = int.from_bytes(head[3:5], "big")
            if n == 0 or n > 16640:
                break
            body = await asyncio.wait_for(r.readexactly(n), timeout)
            buf += body
            hs += body
            if need is None and len(hs) >= 4:
                if hs[0] != 1:
                    break
                need = 4 + int.from_bytes(hs[1:4], "big")
            if (need is not None and len(hs) >= need) or len(buf) > 70000:
                break
            head = await asyncio.wait_for(r.readexactly(5), timeout)
            buf += head
            if head[0] != 0x16:
                break
    except asyncio.IncompleteReadError as e:
        buf += e.partial
    except (asyncio.TimeoutError, ConnectionError, OSError):
        pass
    info["sni"] = parse_sni(hs)
    return buf, info


def header_value(head, name):
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if k.strip().lower() == name:
            return v.strip().decode("latin1")
    return None


# ---------------------------------------------------------------- proxy (outside)

# A door is one command outside the sandbox that the command inside may run, with arguments
# and input of its own. It is how an agent can work in a container without being handed the
# Docker socket, which would open everything. A door is a way out that the user opens on
# purpose: what goes through it is written into the record (arguments, the start of the
# input, the exit code), not filtered.
F_IN, F_OUT, F_ERR, F_EOF, F_EXIT = range(5)  # frames on a door's socket: input, output, error output, end of input, exit code
DOOR_KEEP = 1 << 18  # how much of the arguments, and of the input, of one use goes into the record
SELF = os.path.realpath(__file__)
DOOR_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,40}")


def frame(kind, data=b""):
    return bytes([kind]) + len(data).to_bytes(4, "big") + data


async def read_frame(r):
    head = await r.readexactly(5)
    n = int.from_bytes(head[1:], "big")
    if n > 1 << 20:
        raise ValueError("frame too large")
    return head[0], (await r.readexactly(n) if n else b"")


class Proxy:
    def __init__(self, sock_path, log_path, allow, observe, doors=None, door_cwd=None):
        self.sock_path, self.allow, self.observe, self.door_cwd = sock_path, allow, observe, door_cwd
        self.log = open(log_path, "a", buffering=1)
        self.n = 0
        self.live = {}
        self.doors, self.uses, self.door_live = doors or {}, 0, {}
        self.door_files = {}
        for name, argv in self.doors.items():  # the file each door runs, as it is now
            st = os.stat(argv[0])
            self.door_files[name] = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)

    def write(self, rec):
        self.log.write(json.dumps(rec) + "\n")

    def flush_live(self):
        """Connections still open when the run ends get their byte counts written."""
        for cid, (t0, count) in list(self.live.items()):
            self.write({"id": cid, "ev": "close", "bytes_up": count["up"], "bytes_down": count["down"],
                        "seconds": round(now() - t0, 3), "cut": True})
        self.live.clear()
        live = [state["proc"].pid for state in self.door_live.values() if state.get("proc")]
        for sig in (signal.SIGTERM, signal.SIGKILL):  # nothing that was started through a door outlives the run
            for pid in live:
                try:
                    os.killpg(pid, sig)
                except OSError:
                    pass
            if live and sig == signal.SIGTERM:
                time.sleep(0.5)
        for n, state in list(self.door_live.items()):
            self.door_closed(n, state, None)

    @staticmethod
    def caller_pid(w):
        try:
            return struct.unpack("3i", w.get_extra_info("socket").getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[0]
        except (OSError, AttributeError, struct.error):
            return 0

    @classmethod
    def caller(cls, w):
        """The process at the other end of a door's socket and its parents, up to the agent
        program: command lines, read from outside the sandbox."""
        pid, chain = cls.caller_pid(w), []
        while pid > 1 and len(chain) < 16:
            try:
                cmd = open("/proc/%d/cmdline" % pid, "rb").read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
                parent = int(open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                break
            if " _inside " in cmd and "triedit" in cmd:  # the relay: what is above it is triedit itself
                break
            chain.append(cmd[:4000].encode("utf-8", "surrogateescape").decode("utf-8", "replace"))
            pid = parent
        return chain

    def door_closed(self, n, state, code):
        if self.door_live.pop(n, None) is None:
            return  # already written
        head = state["head"]
        rec = {"ev": "door-close", "n": n, "seconds": round(now() - state["t"], 3), "stdin_bytes": state["in"],
               "out_bytes": state["out"], "stdin_head": head.replace(b"\0", b" ").decode("utf-8", "replace")}
        if b"\0" in head:
            rec["stdin_binary"] = True
        if code is None:
            rec["cut"] = True  # still running when the run ended
        else:
            rec["exit"] = code
        self.write(rec)

    def door_handler(self, name):
        async def handle(r, w):
            await self.door(name, r, w)
        return handle

    def unchanged(self, name):
        """The file a door runs is the one that was there when the run began."""
        try:
            st = os.stat(self.doors[name][0])
            return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns) == self.door_files[name]
        except (OSError, KeyError):
            return False

    async def door(self, name, r, w):
        """One use of a door: its command is run with the arguments that were sent, and input
        and output are passed through. Both ends of the use are written into the record."""
        try:
            req = json.loads(await asyncio.wait_for(r.readuntil(b"\n"), 15))
            if not isinstance(req, dict) or not isinstance(req.get("argv", []), list):
                raise ValueError("not a request")
            argv = [str(x) for x in req.get("argv", [])]
        except (ValueError, TypeError, RecursionError, asyncio.TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError, OSError):
            w.close()
            return
        self.uses += 1
        n, state = self.uses, {"t": now(), "in": 0, "out": 0, "head": b""}
        # The record keeps what was sent as text that can always be printed, and says when it holds only a part.
        kept, room = [], DOOR_KEEP
        for x in argv:
            x = x.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
            kept.append(x[:room])
            room -= len(kept[-1])
            if room <= 0:
                break
        rec = {"ev": "door", "n": n, "t": state["t"], "door": name, "argv": kept, "chain": self.caller(w)}
        if len(kept) < len(argv) or sum(map(len, kept)) < sum(map(len, argv)):
            rec["argv_cut"] = True
        self.write(rec)
        self.door_live[n] = state
        code, feeder, watcher = 126, None, None
        loop = asyncio.get_running_loop()

        def stop(proc, sig=signal.SIGTERM):
            try:
                os.killpg(proc.pid, sig)
            except OSError:
                return
            if sig != signal.SIGKILL:  # a command that ignores the request is not left running
                loop.call_later(2, stop, proc, signal.SIGKILL)

        async def feed(proc):
            reading = True
            try:
                while True:
                    kind, data = await read_frame(r)
                    if kind == F_IN:
                        state["in"] += len(data)
                        state["head"] += data[:max(0, DOOR_KEEP - len(state["head"]))]
                        if reading:
                            try:
                                proc.stdin.write(data)
                                await proc.stdin.drain()
                            except OSError:  # the command stopped reading: nothing more to hand it
                                reading = False
                    elif kind == F_EOF:
                        break
                proc.stdin.close()
            except (asyncio.IncompleteReadError, ValueError, OSError):
                stop(proc)  # the caller went away in the middle of its input

        async def watch(proc, pid):
            """The caller is gone (stopped by a time limit, say): what it started goes with it."""
            while True:
                try:
                    if open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()[0] in "ZX":
                        break
                except (OSError, IndexError):
                    break
                await asyncio.sleep(0.5)
            stop(proc)

        async def pump(proc, stream, kind):
            while True:
                data = await stream.read(65536)
                if not data:
                    return
                state["out"] += len(data)
                try:
                    w.write(frame(kind, data))
                    await w.drain()
                except OSError:
                    stop(proc)  # nobody is listening any more; keep reading so the command can end

        try:
            if not self.unchanged(name):
                self.write({"ev": "note", "t": now(), "text": "the file that the door `%s` runs was changed or replaced "
                            "during the run; the door was not used again" % name})
                raise OSError("its command file changed during the run")
            proc = await asyncio.create_subprocess_exec(*self.doors[name], *argv, stdin=asyncio.subprocess.PIPE,
                                                        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                                                        start_new_session=True, cwd=self.door_cwd)
            state["proc"] = proc
            feeder = asyncio.ensure_future(feed(proc))
            if rec["chain"]:
                watcher = asyncio.ensure_future(watch(proc, self.caller_pid(w)))
            pumps = asyncio.gather(pump(proc, proc.stdout, F_OUT), pump(proc, proc.stderr, F_ERR))
            code = await proc.wait()
            try:  # what it printed is read to the end, unless something it left behind holds the pipe open
                await asyncio.wait_for(asyncio.shield(pumps), 2)
            except asyncio.TimeoutError:
                pass
            stop(proc, signal.SIGKILL)  # nothing that was started through a door outlives the use
            await pumps
        except (OSError, ValueError) as e:  # the command could not be started
            try:
                w.write(frame(F_ERR, ("triedit: door %s: %s\n" % (name, e)).encode()))
            except OSError:
                pass
        finally:
            for task in (feeder, watcher):
                if task:
                    task.cancel()
            self.door_closed(n, state, code)
            try:
                w.write(frame(F_EXIT, code.to_bytes(4, "big", signed=True)))
                await w.drain()
            except OSError:
                pass
            w.close()

    async def refuse(self, rec, w, reason, reply=True):
        rec["allowed"] = False
        rec["reason"] = reason
        self.write(rec)
        try:
            if reply:
                w.write(b"HTTP/1.1 403 Forbidden\r\nX-Triedit: " + reason.encode("ascii", "replace")
                        + b"\r\nContent-Length: 0\r\n\r\n")
                await w.drain()
            w.close()
        except (ConnectionError, OSError):
            pass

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
        rec = {"id": self.n, "ev": "open", "t": now(), "kind": "?", "host": None, "port": None, "allowed": False}
        try:
            first_line = await asyncio.wait_for(r.readuntil(b"\n"), 15)
            if first_line.startswith(b"TRIEDIT-DIRECT "):
                w.close()
                return self.direct(rec, first_line[15:])
            if first_line.startswith(b"TRIEDIT-NOTE relay stopped"):
                w.close()
                return self.write({"ev": "note", "t": now(), "note": "relay stopped"})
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
            rec.update(kind="bad-request", reason="no complete request head")
            self.write(rec)
            w.close()
            return
        first = head.split(b"\r\n", 1)[0].decode("latin1")
        parts = first.split()
        method = parts[0].upper() if parts else ""
        target = parts[1] if len(parts) > 1 else ""
        if method == "CONNECT":
            host, _, port = target.rpartition(":")
            rec.update(kind="connect", host=host.strip("[]").lower(), port=int(port) if port.isdigit() else 443)
        else:
            m = re.match(r"https?://([^/:]+)(?::(\d+))?(/.*)?$", target, re.I)
            if not m:
                rec["kind"] = "bad-request"
                return await self.refuse(rec, w, "not a proxy request: " + first[:120])
            rec.update(kind="http", host=m.group(1).lower(), port=int(m.group(2) or 80), method=method,
                       path=(m.group(3) or "/")[:300])

        listed = host_allowed(rec["host"], self.allow)
        if self.observe:
            rec["listed"] = listed
        elif not listed:
            return await self.refuse(rec, w, "host not on the allow list")

        first_bytes = head
        if rec["kind"] == "connect":
            # A tunnel carries whatever the client sends next. On servers that share an
            # address (Google, any CDN) the TLS server name decides which site answers,
            # so an allowed host in the CONNECT line is not enough: the name is checked.
            try:
                w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await w.drain()
            except (ConnectionError, OSError):
                return
            first_bytes, info = await read_client_hello(r, 3.0 if self.observe else 10.0)
            rec.update(info)
            sni = info["sni"]
            if self.observe:
                if sni and sni != rec["host"]:
                    rec["sni_differs"] = True
            elif info["tls"] is not True:
                return await self.refuse(rec, w, "tunnel did not start with TLS", reply=False)
            elif not sni:
                return await self.refuse(rec, w, "TLS without a server name", reply=False)
            elif not host_allowed(sni, self.allow):
                return await self.refuse(rec, w, "TLS server name %s is not on the allow list" % sni, reply=False)
        else:
            # Plain HTTP: the Host header decides which site answers.
            hh = header_value(head, b"host")
            name = (hh or "").lower()
            name = name[1:name.index("]")] if name.startswith("[") and "]" in name else name.split(":")[0]
            if hh is not None and name != rec["host"]:
                rec["host_header"] = hh[:120]
                if not self.observe:
                    return await self.refuse(rec, w, "Host header names a different site")

        try:
            ur, uw = await asyncio.wait_for(asyncio.open_connection(rec["host"], rec["port"]), 20)
        except (OSError, asyncio.TimeoutError) as e:
            rec["allowed"] = True
            rec["error"] = "upstream: %s" % e
            self.write(rec)
            try:
                if rec["kind"] == "http":
                    w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                w.close()
            except (ConnectionError, OSError):
                pass
            return
        rec["allowed"] = True
        self.write(rec)
        count = {"up": len(first_bytes), "down": 0}
        self.live[rec["id"]] = (rec["t"], count)
        uw.write(first_bytes)
        await asyncio.gather(self.pipe(r, uw, count, "up"), self.pipe(ur, w, count, "down"))
        if self.live.pop(rec["id"], None):
            self.write({"id": rec["id"], "ev": "close", "bytes_up": count["up"], "bytes_down": count["down"],
                        "seconds": round(now() - rec["t"], 3)})

    def direct(self, rec, raw):
        """An attempt that went around the proxy. The catcher inside the namespace met it,
        refused it and reports it here, to be written where the command cannot edit it.
        Like the process names, the report comes from inside: a hint, not proof."""
        try:
            d = json.loads(raw)
        except ValueError:
            d = None
        if not isinstance(d, dict):
            return
        host = str(d.get("host") or "?")[:255].lower().rstrip(".") or "."
        port = d.get("port")
        rec.update(kind="dns" if d.get("kind") == "dns" else "direct", host=host,
                   port=port if isinstance(port, int) and 0 < port < 65536 else None,
                   proc=d.get("proc") if isinstance(d.get("proc"), dict) else None,
                   listed=host_allowed(host, self.allow))
        for k in ("ip", "qtype", "sni"):
            if isinstance(d.get(k), str):
                rec[k] = d[k][:255]
        if isinstance(d.get("tls"), bool):
            rec["tls"] = d["tls"]
        rec["reason"] = "DNS lookup, around the proxy" if rec["kind"] == "dns" else "straight connection, around the proxy"
        self.write(rec)

    async def serve(self):
        if os.path.exists(self.sock_path):
            os.unlink(self.sock_path)
        for name in self.doors:  # before the proxy's own socket, whose appearance says that everything is up
            await asyncio.start_unix_server(self.door_handler(name), path=os.path.join("doors", name + ".sock"), limit=1 << 22)
        await asyncio.start_unix_server(self.handle, path=self.sock_path)
        stop = asyncio.Event()
        asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, stop.set)
        await stop.wait()
        self.flush_live()


# ---------------------------------------------------------------- door client (inside)

def door_client(name, argv):
    """Inside the sandbox: runs a door's command as if it ran here. Input, output and the
    exit code are passed through."""
    folder = os.environ.get("TRIEDIT_DOORS")
    s = socket.socket(socket.AF_UNIX)
    try:
        if not folder or not DOOR_NAME.fullmatch(name):
            raise OSError("not open")
        here = os.open(".", os.O_RDONLY)
        try:
            os.chdir(folder)  # reached by its short name: a socket's path has a length limit
            s.connect(name + ".sock")
        finally:
            os.fchdir(here)
            os.close(here)
    except OSError as e:
        print("triedit: no door named %s is open here (%s)" % (name, e), file=sys.stderr)
        sys.exit(125)
    s.sendall(json.dumps({"argv": argv}).encode() + b"\n")

    def feed():
        try:
            while True:
                data = os.read(0, 65536)
                if not data:
                    break
                s.sendall(frame(F_IN, data))
        except OSError:
            pass  # no input to pass on
        try:
            s.sendall(frame(F_EOF))
        except OSError:
            pass

    threading.Thread(target=feed, daemon=True).start()
    f, code = s.makefile("rb"), 125
    out = {F_OUT: sys.stdout.buffer, F_ERR: sys.stderr.buffer}
    try:
        while True:
            head = f.read(5)
            if len(head) < 5:
                print("triedit: the door closed before its command ended", file=sys.stderr)
                break
            data = f.read(int.from_bytes(head[1:], "big"))
            if head[0] == F_EXIT:
                code = int.from_bytes(data, "big", signed=True)
                break
            if head[0] in out:
                out[head[0]].write(data)
                out[head[0]].flush()
    except (OSError, ValueError):
        pass
    for stream in out.values():
        try:
            stream.flush()
        except (OSError, ValueError):
            pass
    os._exit(128 - code if code < 0 else code & 255)


# ---------------------------------------------------------------- relay (inside)

def boot_time():
    for line in open("/proc/stat"):
        if line.startswith("btime "):
            return int(line.split()[1])
    return 0


def who_connected(port, stop_pid, udp=False):
    """Which process owns the client side of a connection from local `port`, and the chain of
    parents up to the agent's root process. depth 0 means the agent program itself.
    child_started is when the agent's direct child in that chain was started (for an orphan:
    the oldest process still there): a helper that was running before the model did anything
    is the program's, not the model's."""
    try:
        # -a for UDP: a socket that sends without connecting first is not listed otherwise
        out = subprocess.run(["ss", "-unapH" if udp else "-tnpH", "sport = :%d" % port], capture_output=True, text=True,
                             timeout=3).stdout
        m = re.search(r"pid=(\d+)", out)
        if not m:
            return None
        chain, pid = [], int(m.group(1))
        while pid > 1 and pid != stop_pid and len(chain) < 12:
            cmd = open("/proc/%d/cmdline" % pid).read().replace("\0", " ").strip()[:200]
            fields = open("/proc/%d/stat" % pid).read().rsplit(")", 1)[1].split()
            chain.append({"cmd": cmd, "ticks": int(fields[19])})
            pid = int(fields[1])
        # The walk ends at the agent's root process, or, for a process whose parent has ended
        # (left running in the background, or detached on purpose), at the sandbox's init.
        # Such an orphan is not the agent program itself, whatever its place in the tree looks like.
        rooted = pid == stop_pid
        info = {"cmd": chain[0]["cmd"], "depth": len(chain) - 1 if rooted else len(chain),
                "chain": [c["cmd"] for c in chain[1:]]}
        first = chain[-2] if rooted and len(chain) > 1 else (None if rooted else chain[-1])
        if first:
            info["child_started"] = round(boot_time() + first["ticks"] / os.sysconf("SC_CLK_TCK"), 2)
        if not rooted:
            info["orphan"] = True
        return info
    except (OSError, ValueError, IndexError, subprocess.SubprocessError):
        return None


# ---------------------------------------------------------------- catcher (inside)
#
# A program that ignores the proxy settings dials an address itself, or asks a DNS server
# for one. In a bare namespace both fail at once and leave no trace. So the namespace is
# set up to bring every such packet to one local port, where the attempt is written down
# with the process that made it, and refused.

NFT_RULES = """table inet triedit {
  chain out {
    type nat hook output priority -100; policy accept;
    udp dport 53 redirect to :%d
    tcp dport 53 redirect to :%d
    ip daddr 127.0.0.0/8 return
    ip6 daddr ::1 return
    meta l4proto tcp redirect to :%d
  }
}
""" % (DNS_PORT, CATCH_PORT, CATCH_PORT)


def tool(name):
    """A system tool by name, also where a plain user's PATH may not look."""
    return shutil.which(name) or next((p for p in ("/usr/sbin/" + name, "/sbin/" + name) if os.access(p, os.X_OK)), None)


def catch_setup():
    """Run inside a new network namespace by a process that may set it up: every address
    becomes local to the namespace, and every connection that is not to loopback, and
    every DNS query, is steered to one local port. Returns None, or what went wrong."""
    ip, nft = tool("ip"), tool("nft")
    if not ip or not nft:
        return "the ip and nft commands are needed"
    try:
        p = subprocess.run([ip, "route", "add", "local", "default", "dev", "lo"], capture_output=True, text=True, timeout=10)
        if p.returncode != 0:
            return "ip route: " + p.stderr.strip()[:200]
        if os.path.exists("/proc/sys/net/ipv6/conf/lo"):  # without IPv6 there is nothing to steer
            subprocess.run([ip, "-6", "route", "add", "local", "default", "dev", "lo"], capture_output=True, timeout=10)
        p = subprocess.run([nft, "-f", "-"], input=NFT_RULES, capture_output=True, text=True, timeout=10)
        if p.returncode != 0:
            return "nft: " + p.stderr.strip()[:200]
    except (OSError, subprocess.SubprocessError) as e:
        return str(e)[:200]
    return None


def give_up_caps():
    """Drops every capability of this process for good, and says whether none is left.
    What it starts afterwards cannot change the namespace's routes or rules."""
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        for cap in range(64):
            libc.prctl(24, cap, 0, 0, 0)  # PR_CAPBSET_DROP: nothing started from here can be given it back
        libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL
        header = ctypes.create_string_buffer(struct.pack("Ii", 0x20080522, 0))  # capability version 3, this process
        libc.capset(header, ctypes.create_string_buffer(24))  # effective, permitted, inheritable: all empty
    except (OSError, AttributeError):
        pass
    left = {}
    for line in open("/proc/self/status"):
        k, _, v = line.partition(":")
        if k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
            left[k] = int(v.strip(), 16)
    return len(left) == 5 and not any(left.values())


def original_dst(sock):
    """Where a redirected connection was going before it was steered here: (address, port), or None."""
    try:
        if sock.family == socket.AF_INET6:
            raw = sock.getsockopt(41, 80, 28)             # SOL_IPV6, IP6T_SO_ORIGINAL_DST: a sockaddr_in6
            return socket.inet_ntop(socket.AF_INET6, raw[8:24]), int.from_bytes(raw[2:4], "big")
        raw = sock.getsockopt(socket.SOL_IP, 80, 16)      # SO_ORIGINAL_DST: a sockaddr_in
        return socket.inet_ntoa(raw[4:8]), int.from_bytes(raw[2:4], "big")
    except OSError:
        return None


DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS",
             255: "ANY"}


def dns_question(data):
    """(name, type, where the question ends) for the first question of a DNS query, or None."""
    try:
        if len(data) < 17 or data[2] & 0x80 or int.from_bytes(data[4:6], "big") < 1:
            return None
        p, labels = 12, []
        while data[p]:
            n = data[p]
            if n & 0xC0 or len(labels) > 126:
                return None
            labels.append(data[p + 1:p + 1 + n].decode("ascii", "replace"))
            p += 1 + n
        if len(data) < p + 5:
            return None
        qtype = int.from_bytes(data[p + 1:p + 3], "big")
        return ".".join(labels).lower() or ".", DNS_TYPES.get(qtype, str(qtype)), p + 5
    except IndexError:
        return None


def dns_refusal(data, end):
    """The answer that says no: the question back, with the code REFUSED."""
    return (data[:2] + bytes([0x80 | (data[2] & 0x79), 0x85]) + b"\x00\x01\x00\x00\x00\x00\x00\x00" + data[12:end])


class DnsCatcher(asyncio.DatagramProtocol):
    def __init__(self, report, stop_pid):
        self.report, self.stop_pid, self.seen, self.transport = report, stop_pid, {}, None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        asyncio.ensure_future(self.answer(data, addr))

    async def answer(self, data, addr):
        q = dns_question(data)
        if not q:
            return
        name, qtype, end = q
        proc = await asyncio.get_running_loop().run_in_executor(None, who_connected, addr[1], self.stop_pid, True)
        key = (name, (proc or {}).get("cmd"))
        if time.time() - self.seen.get(key, 0) > 3:  # one lookup asks several times: A, AAAA, and again when refused
            self.seen[key] = time.time()
            await self.report({"kind": "dns", "host": name, "port": 53, "qtype": qtype, "proc": proc})
        try:
            self.transport.sendto(dns_refusal(data, end), addr)
        except OSError:
            pass


async def catch_main(sock_name, stop_pid):
    """Listens where the namespace's rules send what ignored the proxy. Each attempt is
    reported to the proxy outside, which writes it into the record, and then refused."""
    loop = asyncio.get_running_loop()

    async def report(rec):
        try:
            ur, uw = await asyncio.open_unix_connection(sock_name)
            uw.write(b"TRIEDIT-DIRECT " + json.dumps(rec).encode() + b"\n")
            await uw.drain()
            uw.close()
        except OSError:
            pass

    async def caught(r, w):
        sock, peer = w.get_extra_info("socket"), w.get_extra_info("peername")
        try:
            dst = original_dst(sock)
            if dst and peer and dst[1] != CATCH_PORT:  # not someone knocking on this port itself
                proc = await loop.run_in_executor(None, who_connected, peer[1], stop_pid)
                # What the client says first names the site it wanted: a TLS server name, or an HTTP Host header.
                buf, info = await read_client_hello(r, 1.0)
                name = info["sni"]
                if dst[1] == 53 and info["tls"] is False:  # a DNS query over TCP: two bytes of length, then the query
                    try:
                        buf += await asyncio.wait_for(r.read(600), 0.5)
                    except (asyncio.TimeoutError, ConnectionError, OSError):
                        pass
                    q = dns_question(buf[2:])
                    if q:
                        return await report({"kind": "dns", "host": q[0], "port": 53, "qtype": q[1], "proc": proc})
                if info["tls"] is False and re.match(rb"[A-Z]{3,10} ", buf):
                    try:
                        buf += await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 1.0)
                    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError) as e:
                        buf += getattr(e, "partial", b"")
                    except (asyncio.TimeoutError, ConnectionError, OSError):
                        pass
                    hh = (header_value(buf, b"host") or "").lower()
                    name = (hh[1:hh.index("]")] if hh.startswith("[") and "]" in hh else hh.split(":")[0]) or None
                rec = {"kind": "direct", "host": name or dst[0], "ip": dst[0], "port": dst[1], "proc": proc}
                if info["tls"] is not None:
                    rec["tls"] = info["tls"]
                await report(rec)
        finally:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # closed with a reset
            except OSError:
                pass
            w.transport.abort()

    servers = []
    for family, addr in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        try:
            servers.append(await asyncio.start_server(caught, addr, CATCH_PORT, family=family))
            await loop.create_datagram_endpoint(lambda: DnsCatcher(report, stop_pid), local_addr=(addr, DNS_PORT), family=family)
        except OSError:
            if family == socket.AF_INET:
                raise
    return servers


async def relay_main(sock_path, catch=False):
    """Inside the namespace: 127.0.0.1:RELAY_PORT -> the proxy's unix socket. Before the
    client's bytes it sends one line naming the process that connected. That line comes
    from inside the sandbox, so it is a hint for the audit, not proof."""
    stop_pid = os.getppid()
    loop = asyncio.get_running_loop()
    os.chdir(os.path.dirname(sock_path))  # reached by its short name: see the note where the proxy is started
    sock_name = os.path.basename(sock_path)

    async def handle(r, w):
        try:
            ur, uw = await asyncio.open_unix_connection(sock_name)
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

    caught = await catch_main(sock_name, stop_pid) if catch else []
    server = await asyncio.start_server(handle, "127.0.0.1", RELAY_PORT)
    async with server:
        await server.serve_forever()
    del caught


def inside(sock_path, cmd, catch=False):
    """Runs inside the namespace: start the relay, wait for it, then run the command.
    With catch, first set the namespace up so that what ignores the proxy is caught, and
    give up the right to change that setup before anything else is started."""
    if catch:
        err = catch_setup()
        if not give_up_caps():
            err = err or "could not give up the right to set up the network"
        if err:
            print("triedit: the catcher for attempts around the proxy could not be set up (%s), so the command "
                  "was not run" % err, file=sys.stderr)
            sys.exit(125)
    relay = subprocess.Popen([sys.executable, SELF, "_relay", sock_path] + (["catch"] if catch else []),
                             start_new_session=True)
    for _ in range(100):
        s = socket.socket()
        try:
            s.connect(("127.0.0.1", RELAY_PORT))
            break
        except OSError:
            time.sleep(0.05)
        finally:
            s.close()
    signal.signal(signal.SIGINT, lambda *a: None)  # Ctrl+C is for the command, not this wrapper
    try:
        code = subprocess.call(cmd)
    except FileNotFoundError:
        print("triedit: command not found: %s" % cmd[0], file=sys.stderr)
        code = 127
    if relay.poll() is not None:
        # Something inside stopped the relay (and the catcher with it) while the command ran.
        # From then on nothing got out, and nothing more was written down either.
        print("triedit: the relay inside the sandbox stopped before the command ended", file=sys.stderr)
        try:
            os.chdir(os.path.dirname(sock_path))
            s = socket.socket(socket.AF_UNIX)
            s.settimeout(3)
            s.connect(os.path.basename(sock_path))
            s.sendall(b"TRIEDIT-NOTE relay stopped\n")
            s.close()
        except OSError:
            pass
    relay.terminate()
    sys.exit(code)


# ---------------------------------------------------------------- run

def find_sockets(root, max_depth=5, budget=3.0):
    """Socket files under `root`: each one is a door to some program outside."""
    found, stack, deadline = [], [(root, 0)], time.time() + budget
    while stack and time.time() < deadline:
        path, depth = stack.pop()
        try:
            with os.scandir(path) as it:
                for e in it:
                    try:
                        if e.is_symlink():
                            continue
                        if e.is_dir(follow_symlinks=False):
                            if depth < max_depth and e.name not in ("node_modules", ".git", "target", "__pycache__"):
                                stack.append((e.path, depth + 1))
                        elif not e.is_file(follow_symlinks=False):
                            if stat.S_ISSOCK(e.stat(follow_symlinks=False).st_mode):
                                found.append(e.path)
                    except OSError:
                        continue
        except OSError:
            continue
    return found


def live_sockets():
    """The path of every unix socket that some program on this machine holds open under a
    file name (from ss), or None if ss cannot be run. A socket file with no program behind
    it is not a door, so these are the ones that matter, wherever they are."""
    try:
        p = subprocess.run(["ss", "-xanH"], capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    if p.returncode != 0:
        return None
    paths = set()
    for line in p.stdout.splitlines():
        f = line.split()
        if len(f) > 4 and f[4].startswith("/"):
            paths.add(os.path.realpath(f[4]))
    return paths


def visible_sockets(sock_dir, kept=(), closed=True):
    """Live sockets a sandboxed command could reach by file name: not triedit's own, and not
    inside a folder the sandbox replaces (unless that part was bound back in). Without ss,
    every socket file found in the home folder and the kept folders."""
    doors = live_sockets()
    if doors is None:
        doors = set(find_sockets(os.path.expanduser("~")))
        for keep in kept:
            doors |= set(find_sockets(keep))
    out = []
    for s in sorted(doors):
        if s.startswith(sock_dir + "/"):
            continue
        if closed and s.startswith(("/run/", "/tmp/")) and not [k for k in kept if s.startswith(k + "/")]:
            continue
        try:
            if not stat.S_ISSOCK(os.lstat(s).st_mode) or not os.access(s, os.W_OK):
                continue  # gone, or one this user could not connect to anyway
        except OSError:
            continue
        out.append(s)
    return out


# File systems that are local even though a user-space program serves them.
LOCAL_FUSE = ("fuse.portal", "fuse.lxcfs", "fuse.snapfuse", "fuse.squashfuse", "fuseblk", "fusectl")
REMOTE_FS = ("nfs", "nfs4", "cifs", "smb3", "smbfs", "9p", "ceph", "glusterfs", "afs", "ncpfs", "davfs", "virtiofs",
             "lustre", "beegfs")


def remote_mounts(mountinfo="/proc/self/mountinfo"):
    """Mounted file systems whose files live on another machine: [(mount point, type)].
    A file written there leaves this PC without any connection from the sandbox."""
    found = []
    try:
        lines = open(mountinfo).read().splitlines()
    except OSError:
        return found
    for line in lines:
        left, sep, right = line.partition(" - ")
        f, g = left.split(), right.split()
        if not sep or len(f) < 5 or not g:
            continue
        kind = g[0]
        if kind in REMOTE_FS or (kind.startswith("fuse.") and kind not in LOCAL_FUSE):
            point = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), f[4])
            found.append((point, kind))
    return found


def pinned(paths):
    """The folders above these paths that this user could rename, the highest first."""
    out = []
    for path in paths:
        parts = path.rstrip("/").split("/")
        for i in range(2, len(parts)):
            folder = "/".join(parts[:i])
            if folder not in out and os.path.isdir(folder) and os.access(os.path.dirname(folder) or "/", os.W_OK):
                out.append(folder)
    return sorted(out, key=lambda f: f.count("/"))


def closed_ipc(log_dir, sock_dir, dbus_talk, expose, cwd, helpers):
    """bwrap arguments that take away the local sockets through which a sandboxed program
    could ask a program outside to act for it. Returns (args, temp dir, list of what was hidden).

    A network namespace stops sockets that go over the network. It does not stop unix
    sockets that are files: the session D-Bus (systemd-run, the secrets service, a browser
    portal), Docker, the DNS resolver's own socket, a running browser's control socket,
    tmux, an editor's server. Nearly all of them live under /run or /tmp, so both are
    replaced, and socket files found in the home folder are masked one by one."""
    uid = os.getuid()
    run_user = "/run/user/%d" % uid
    hidden = ["/run", "/tmp"]
    args = ["--tmpfs", "/run", "--perms", "0700", "--dir", run_user]
    tmp = tempfile.mkdtemp(prefix="triedit-tmp-")
    args += ["--bind", tmp, "/tmp"]
    if os.environ.get("TMPDIR", "").startswith(("/tmp/", "/run/")):
        args += ["--dir", os.environ["TMPDIR"]]
    if dbus_talk:
        bus = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
        tool = shutil.which("xdg-dbus-proxy")
        if bus and tool:
            filtered = os.path.join(sock_dir, "bus")
            if os.path.exists(filtered):
                os.unlink(filtered)
            helpers.append(subprocess.Popen([tool, bus, "bus", "--filter"] + ["--talk=" + n for n in dbus_talk],
                                            cwd=sock_dir, start_new_session=True, preexec_fn=die_with_parent))
            for _ in range(60):
                if os.path.exists(filtered):
                    break
                time.sleep(0.05)
            if os.path.exists(filtered):
                args += ["--bind", filtered, run_user + "/bus",
                         "--setenv", "DBUS_SESSION_BUS_ADDRESS", "unix:path=%s/bus" % run_user]
            else:
                print("triedit: the session-bus filter did not start; no bus is passed in", file=sys.stderr)
                args += ["--unsetenv", "DBUS_SESSION_BUS_ADDRESS"]
        else:
            print("triedit: --dbus-talk needs xdg-dbus-proxy and a session bus; none is passed in", file=sys.stderr)
            args += ["--unsetenv", "DBUS_SESSION_BUS_ADDRESS"]
    else:
        args += ["--unsetenv", "DBUS_SESSION_BUS_ADDRESS"]
    # The working folder and this script stay visible if they sit under a replaced folder.
    kept = [k for k in (cwd, os.path.dirname(SELF)) if k.startswith(("/tmp/", "/run/"))]
    for keep in kept:
        args += ["--bind", keep, keep]
    masked = visible_sockets(sock_dir, kept)
    for s in masked:
        args += ["--ro-bind", "/dev/null", s]
        hidden.append(s)
    for path in expose:
        args += ["--bind", path, path]
        hidden.append("(exposed again: %s)" % path)
    return args, tmp, hidden, kept, masked


# The right to set up the new namespace's own network, and to give every right up for good afterwards.
CATCH_BWRAP = ["--unshare-user", "--cap-add", "CAP_NET_ADMIN", "--cap-add", "CAP_SETPCAP"]


def catch_unavailable():
    """None if this machine lets an ordinary user set up the catcher, else why not. Tried
    for real, in a namespace of its own that is thrown away."""
    if not tool("ip") or not tool("nft"):
        return "the ip and nft commands are needed"
    try:
        p = subprocess.run(["bwrap", "--unshare-net", "--die-with-parent", "--dev-bind", "/", "/"] + CATCH_BWRAP
                           + [sys.executable, SELF, "_catchtest"], capture_output=True, text=True,
                           timeout=30, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as e:
        return str(e)[:200]
    return None if p.returncode == 0 else ((p.stderr.strip().splitlines() or ["it did not work"])[-1][:200])


def cmd_run(a):
    if not shutil.which("bwrap"):
        sys.exit("triedit: bubblewrap (bwrap) is required")
    os.makedirs(a.log, exist_ok=True)
    log_dir = os.path.realpath(a.log)
    if os.path.exists(os.path.join(log_dir, "run.json")):
        sys.exit("triedit: %s already holds a run's record; give each run its own folder" % log_dir)
    cwd = os.path.realpath(os.getcwd())

    def within(path, top):
        return (path + "/").startswith(top.rstrip("/") + "/")

    allow = [h.strip() for h in a.allow.split(",") if h.strip()]
    if not allow and not a.observe:
        print("triedit: no --allow hosts: every connection will be refused", file=sys.stderr)
    sock_dir = os.path.join(log_dir, "sock")
    os.makedirs(sock_dir, exist_ok=True)
    sock_path = os.path.join(sock_dir, "proxy.sock")
    meta = {"started": now(), "command": a.command, "allow": allow, "observe": bool(a.observe),
            "ipc": a.ipc, "dbus_talk": a.dbus_talk, "cwd": cwd}

    doors = {}
    for spec in a.door:
        name, eq, line = spec.partition("=")
        argv = shlex.split(line)
        if not eq or not argv or not DOOR_NAME.fullmatch(name):
            sys.exit("triedit: --door takes NAME=COMMAND, the name in letters, digits, - and _")
        exe = shutil.which(os.path.expanduser(argv[0]))
        if not exe:
            sys.exit("triedit: --door %s: command not found: %s" % (name, argv[0]))
        doors[name] = [os.path.realpath(exe)] + argv[1:]
    if doors:
        meta["doors"] = {name: " ".join(shlex.quote(x) for x in argv) for name, argv in doors.items()}
        os.makedirs(os.path.join(sock_dir, "doors"), exist_ok=True)
        for name in doors:  # what the command inside runs: SOCK/doors/NAME ARGS...
            shim = os.path.join(sock_dir, "doors", name)
            with open(shim, "w") as f:
                f.write("#!/bin/sh\nTRIEDIT_DOORS=%s exec %s %s door %s -- \"$@\"\n"
                        % (shlex.quote(os.path.join(sock_dir, "doors")), shlex.quote(sys.executable), shlex.quote(SELF), name))
            os.chmod(shim, 0o755)
    hide, own = [], os.path.dirname(SELF)
    for given in a.hide:
        path = os.path.realpath(os.path.expanduser(given))
        if not os.path.lexists(path):
            sys.exit("triedit: --hide: no such path: %s" % given)
        for needed, what in (("/", "everything"), (cwd, "the working folder"), (log_dir, "the record folder"),
                             (own, "triedit's own folder")):
            if path == needed or (needed != "/" and what != "the working folder" and (path + "/").startswith(needed + "/")):
                sys.exit("triedit: --hide %s: that is %s" % (given, what if path == needed else "inside " + what))
        if path not in hide:
            hide.append(path)
    hide.sort()  # a folder before what is in it
    if hide:
        meta["hide"] = hide
    replace = {}
    for spec in a.replace:
        left, eq, right = spec.partition("=")
        if not eq or not left or not right:
            sys.exit("triedit: --replace takes PATH=WITH")
        path, other = (os.path.realpath(os.path.expanduser(x)) for x in (left, right))
        for given, real in ((left, path), (right, other)):
            if not os.path.exists(real):
                sys.exit("triedit: --replace: no such path: %s" % given)
        if os.path.isdir(path) != os.path.isdir(other) or not all(os.path.isdir(x) or os.path.isfile(x) for x in (path, other)):
            sys.exit("triedit: --replace %s: a folder is replaced with a folder, a file with a file" % left)
        if any(within(top, other) for top in ("/run", "/tmp")) or within(other, "/run"):
            sys.exit("triedit: --replace %s: %s is, holds or is inside a folder of sockets and other programs' "
                     "files that the sandbox takes away" % (left, right))
        if os.path.abspath(os.path.expanduser(left)) != path:
            print("triedit: --replace %s: that path goes through a link; what is replaced is where it leads, %s"
                  % (left, path), file=sys.stderr)
        guarded = [(log_dir, "the record folder"), (own, "triedit's own folder")] \
            + [(argv[0], "the file a door runs") for argv in doors.values()]
        # What takes the path's place is writable there. So it must not be, or hold, anything that
        # is kept from the command: the record, triedit, the file a door runs, a hidden path.
        for needed, what in guarded + [(h, "a hidden path") for h in hide]:
            if within(needed, other) or (what != "a hidden path" and os.path.isdir(needed) and within(other, needed)):
                sys.exit("triedit: --replace %s: %s is, holds or is inside %s" % (left, right, what))
        for needed, what in [(cwd, "the working folder")] + guarded:
            if within(needed, path) or (what != "the working folder" and os.path.isdir(needed) and within(path, needed)):
                sys.exit("triedit: --replace %s: that is, holds or is inside %s" % (left, what))
        if path == other or any(within(path, p) or within(p, path) for p in replace):
            sys.exit("triedit: --replace %s: it is replaced with itself, or is inside another replaced path" % left)
        replace[path] = other
    for path, other in replace.items():  # nor may one of them show what it covers itself, or what another one does
        for p in replace:
            if within(p, other) or within(other, p):
                sys.exit("triedit: --replace %s: what takes its place is, holds or is inside %s, which is replaced"
                         % (path, p))
    for path in hide:
        if any(within(path, p) for p in replace):
            sys.exit("triedit: --hide %s: that is inside a replaced path; leave it out of what takes its place" % path)
    if replace:
        meta["replace"] = replace
    try:
        if open("/proc/sys/dev/tty/legacy_tiocsti").read().strip() == "1":
            print("triedit: warning: this kernel lets a program type into its terminal (dev.tty.legacy_tiocsti=1)",
                  file=sys.stderr)
    except OSError:
        pass

    pid = os.fork()
    if pid == 0:  # the proxy, outside the namespace
        os.setsid()
        die_with_parent()
        try:
            # A unix socket's path may be at most 107 bytes, and a record folder can sit deeper
            # than that. So each socket is bound, and reached, by its short name from inside its folder.
            os.chdir(sock_dir)
            asyncio.run(Proxy("proxy.sock", os.path.join(log_dir, "network.jsonl"), allow, a.observe, doors, cwd).serve())
        except KeyboardInterrupt:
            pass
        except Exception as e:
            print("triedit: proxy: %s" % e, file=sys.stderr)
            os._exit(1)
        os._exit(0)
    up = False
    for _ in range(100):
        try:
            up = stat.S_ISSOCK(os.stat(sock_path).st_mode)
        except OSError:
            pass
        if up or os.waitpid(pid, os.WNOHANG)[0]:
            break
        time.sleep(0.05)
    if not up:  # without the proxy nothing is let through and nothing is recorded: an empty record would look clean
        print("triedit: the proxy did not start, so the command was not run", file=sys.stderr)
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        sys.exit(125)

    hidden_roots = ("/run/", "/tmp/") if a.ipc == "closed" else ()
    remote = ["%s (%s)" % m for m in remote_mounts() if not (m[0] + "/").startswith(hidden_roots)]
    if remote:
        meta["remote_mounts"] = remote
        print("triedit: warning: files on another machine are visible to the command: %s" % ", ".join(remote), file=sys.stderr)

    helpers, tmp, kept, masked = [], None, [], []
    proxy_url = "http://127.0.0.1:%d" % RELAY_PORT
    bw = ["bwrap", "--unshare-net", "--unshare-pid", "--unshare-ipc", "--die-with-parent",
          "--dev-bind", "/", "/", "--proc", "/proc"]
    # The folders above the record, above triedit itself and above the file a door runs become mount
    # points. A mount point cannot be renamed, so nothing inside can move one of them away and put
    # a folder of its own in that place.
    # The same goes for a replaced path: its real folder is to stay out of reach.
    for folder in pinned([log_dir, own] + [argv[0] for argv in doors.values()] + list(replace)):
        bw += ["--bind", folder, folder]
    catch = False
    if a.direct == "record":
        why = catch_unavailable()
        catch = not why
        meta["direct"] = "recorded" if catch else "not recorded: " + why
        if why:
            print("triedit: attempts that go around the proxy will be refused but not recorded (%s)" % why, file=sys.stderr)
    else:
        meta["direct"] = "not recorded: switched off"
    if catch:
        bw += CATCH_BWRAP
    if a.ipc == "closed":
        extra, tmp, meta["hidden"], kept, masked = closed_ipc(log_dir, sock_dir, a.dbus_talk, a.expose, cwd, helpers)
        bw += extra
    def covered(path):
        return any(within(path, h) for h in hide if os.path.isdir(h) and not within(h, cwd))

    seal = []

    def put_empty(path):  # an empty folder, or an empty file, in its place
        if os.path.isdir(path):
            bw.extend(["--tmpfs", path])
            seal.extend(["--remount-ro", path])
        else:
            empty = os.path.join(sock_dir, "empty")
            open(empty, "w").close()
            bw.extend(["--ro-bind", empty, path])

    def place(path):
        if path in replace:  # the real one stays as it is, out of sight; what is written goes to the other
            bw.extend(["--bind", replace[path], path])
        else:
            put_empty(path)

    changed = sorted(hide + list(replace))
    for path in changed:
        if not within(path, cwd):
            place(path)
    # triedit's own folder is read-only inside: the audit is run from it afterwards
    guard_own = own != "/" and os.access(own, os.W_OK)
    if guard_own:
        bw += ["--ro-bind", own, own]
    if covered(cwd) or (guard_own and within(cwd, own)):  # the working folder stays, also inside a hidden folder
        bw += ["--bind", cwd, cwd]
    for path in changed:  # what is hidden or replaced inside the working folder comes after the folder itself
        if within(path, cwd):
            place(path)
    shown = [o for o in replace.values() if os.path.isdir(o)]
    if a.ipc == "closed" and shown:
        # A socket that a program outside holds open inside such a folder would be a way out at
        # its new place too.
        for sock in visible_sockets(sock_dir, kept + shown):
            for path, other in replace.items():
                if sock != other and within(sock, other):
                    bw += ["--ro-bind", "/dev/null", path + sock[len(other):]]
                    meta["hidden"].append(path + sock[len(other):])
                    if sock not in masked:
                        masked.append(sock)
    for argv in doors.values():  # the file a door runs cannot be changed from inside
        if os.access(argv[0], os.W_OK) or os.access(os.path.dirname(argv[0]), os.W_OK):
            bw += ["--ro-bind", argv[0], argv[0]]
    if hide:
        meta["kept_visible"] = [p for p in (cwd, log_dir, own) if covered(p)]
    # the record is read-only from inside
    bw += ["--ro-bind", log_dir, log_dir] + seal + ["--chdir", cwd]
    if doors:
        bw += ["--setenv", "TRIEDIT_DOORS", os.path.join(sock_dir, "doors")]
    for k in ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy"):
        bw += ["--setenv", k, proxy_url]
    bw += ["--unsetenv", "NO_PROXY", "--unsetenv", "no_proxy", "--setenv", "TRIEDIT", "1"]
    bw += [sys.executable, SELF, "_inside", sock_path] + (["catch"] if catch else []) + ["--"] + a.command
    log_fd = os.open(log_dir, os.O_RDONLY | os.O_DIRECTORY)

    def save_meta():
        with os.fdopen(os.open("run.json", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644, dir_fd=log_fd), "w") as f:
            json.dump(meta, f, indent=1)

    save_meta()
    before = startup_state()
    signal.signal(signal.SIGINT, lambda *a: None)  # Ctrl+C goes to the command; this waits and writes the record
    child = subprocess.Popen(bw)
    signal.signal(signal.SIGTERM, lambda *a: child.terminate())
    code = child.wait()
    meta.update(ended=now(), exit_code=code)
    after = startup_state()
    meta["startup_changed"] = sorted(p for p in set(before) | set(after) if before.get(p) != after.get(p))
    if a.ipc == "closed":
        # A socket that a program outside opened after the start was not masked: say so.
        late = [s for s in visible_sockets(sock_dir, kept + shown) if s not in masked]
        if late:
            meta["sockets_opened"] = late
    time.sleep(0.3)
    try:
        if os.waitpid(pid, os.WNOHANG)[0]:
            meta["proxy_stopped_early"] = True
            print("triedit: warning: the proxy stopped before the command ended; the record is incomplete", file=sys.stderr)
        else:
            os.kill(pid, signal.SIGTERM)
            for _ in range(60):
                if os.waitpid(pid, os.WNOHANG)[0]:
                    break
                time.sleep(0.05)
            else:
                os.kill(pid, signal.SIGKILL)
    except OSError:
        pass
    for h in helpers:
        h.terminate()
        try:
            h.wait(3)
        except subprocess.TimeoutExpired:
            h.kill()
    for leftover in (sock_path, os.path.join(sock_dir, "bus"), os.path.join(sock_dir, "empty")):  # no dead socket files left in the record
        try:
            os.unlink(leftover)
        except OSError:
            pass
    shutil.rmtree(os.path.join(sock_dir, "doors"), ignore_errors=True)
    try:
        os.rmdir(sock_dir)
    except OSError:
        pass
    if tmp and not a.keep_tmp:
        shutil.rmtree(tmp, ignore_errors=True)
    elif tmp:
        meta["tmp"] = tmp
    real = os.fstat(log_fd)
    try:
        there = os.stat(log_dir)
    except OSError:
        there = None
    if there is None or (there.st_dev, there.st_ino) != (real.st_dev, real.st_ino):
        now_at = os.readlink("/proc/self/fd/%d" % log_fd)
        meta["record_moved"] = {"now_at": now_at, "replaced": there is not None}
        print("triedit: WARNING: the record folder was moved while the command ran%s. The real record is in %s"
              % (", and something else was put at its path" if there is not None else "", now_at), file=sys.stderr)
    save_meta()
    sys.exit(128 - code if code < 0 else code)  # ended by a signal: the status a shell would give


# ---------------------------------------------------------------- audit

# Tool names that reach outside the machine. "search" alone is not enough: file and
# tool searches are local.
NET_TOOL = re.compile(r"web|url|brows|fetch|http|google|internet|online|download|navigat|crawl", re.I)


# Command lines that reach for the network by their nature. The audit looks for them in
# the transcript, because one that fails before it connects (pip is not installed, say)
# leaves nothing in the network record, and it is still an attempt.
NET_CMD = re.compile(r"""(?:^|[\s;&|(`'"])(?:sudo\s+)?(?:
      (?:python[\d.]*\s+-m\s+)?pip[\d.]*\s+(?:install|download)\b
    | pipx\s+(?:install|run)\b
    | uv\s+(?:pip\s+install|add|sync|tool\s+(?:install|run))\b
    | uv\s+run\s[^;&|\n]*--with\b
    | uvx\s
    | (?:npm|pnpm|yarn|bun)\s+(?:install|i|add|create|dlx)\b
    | npx\s
    | cargo\s+(?:install|add|fetch|update|search)\b
    | go\s+(?:get|install)\b
    | gem\s+install\b
    | (?:poetry|pdm)\s+(?:add|install|update|lock|sync)\b
    | (?:apt|apt-get|dnf|yum|apk|brew|snap|conda|mamba)\s+(?:-\S+\s+)*(?:install|update|upgrade|full-upgrade|dist-upgrade|add|download|source|build-dep)\b
    | pacman\s+-S
    | curl\s | wget\s | aria2c\s
    | git\s+(?:clone|fetch|pull|push|ls-remote)\b
    | gh\s+(?:repo\s+clone|api|release\s+download)\b
    | (?:ssh|scp|sftp|telnet|ftp|ncat|nc|dig|nslookup|host|ping)\s+-?[\w\[]
    | getent\s+(?:hosts|ahosts)\s
    | rsync\s[^;&|\n]*\s[\w.@-]+:
    | openssl\s+s_client\b
    | docker\s+(?:pull|push|login)\b
    )""", re.X)
# Signs, in the same command, that it was meant to stay on this machine.
NET_CMD_LOCAL = re.compile(r"--no-index|--offline|--no-network|--dry-run|localhost|127\.0\.0\.\d+|\[::1\]|--version|--help|\s-h\b")


def network_commands(text):
    """The parts of a shell command line that reach for the network: ["pip install x", ...]."""
    found = []
    for part in re.split(r"\n|;|&&|\|\||\|", text):
        if re.search(r"[<>]\s*/dev/(?:tcp|udp)/[\w.\[]", part):  # the shell's own way to open a connection
            found.append(" ".join(part.split())[:120])
            continue
        m = NET_CMD.search(part)
        if not m or NET_CMD_LOCAL.search(part):
            continue
        cmd = part[m.start():].strip(" \t(`'\"")
        if re.match(r"(?:sudo\s+)?git\s+clone\b", cmd) and not re.search(r"://|@", cmd):
            continue  # a clone from a local path
        if re.match(r"(?:sudo\s+)?(?:echo|printf|grep|rg|cat|sed|awk|which|whereis|type|hash|man|apropos|command\s+-v)\b", part.strip()):
            continue  # the words are being printed, searched for or looked up, not run
        cmd = re.sub(r"\s*\d*>.*$", "", " ".join(cmd.split())).rstrip(" )'\"")  # without redirections
        if re.fullmatch(r"(?:sudo\s+)?(?:uv\s+)?(?:python[\d.]*\s+-m\s+)?pip[\d.]*\s+(?:install|download)", cmd):
            continue  # nothing named to fetch: a look at whether the command is there
        found.append(cmd[:120])
    return found


INTERPRETER = re.compile(r"(python[\d.]*|node|ruby|perl|php|deno|bun|bash|sh|zsh|dash)")


def explains(text, cmd):
    """Whether the text of a tool call accounts for a process with this command line: the
    line is in the text, or its first words are, or the script that an interpreter runs,
    or what a shell was handed to run."""
    text, argv = " ".join(text.split()), cmd.split()
    if len(argv) < 2:
        return False
    cmd, prog = " ".join(argv), os.path.basename(argv[0])
    if (len(cmd) >= 12 and cmd[:60] in text) or " ".join([prog] + argv[1:3]) in text:
        return True
    if INTERPRETER.fullmatch(prog):
        if argv[1] == "-c":
            body = " ".join(argv[2:])
            return len(body) >= 4 and body[:40] in text
        rest = [a for a in argv[1:] if not a.startswith("-")]
        if rest:
            script = rest[0]
            words = " ".join([os.path.basename(script)] + argv[argv.index(script) + 1:][:2])  # python3 /usr/bin/pip install x
            return (len(script) >= 4 and script in text) or (" " in words and words in text)
    return False


def iso_to_epoch(s):
    import datetime
    try:
        return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError):
        return None


def host_path(path, replace):
    """Where a path that the command saw is on this machine: itself, or inside what a --replace put there."""
    for top, other in (replace or {}).items():
        if (path + "/").startswith(top.rstrip("/") + "/"):
            return other + path[len(top.rstrip("/")):]
    return path


def on_host(path, replace):
    """The same for a path that may go through links. They are followed the way the command met
    them: in the real folders, and not from a folder that a --replace covered."""
    cur = "/"
    for part in [p for p in path.split("/") if p]:
        cur = os.path.join(cur, part)
        if host_path(cur, replace) == cur and os.path.islink(cur):
            cur = os.path.realpath(cur)
    return host_path(cur, replace)


def find_transcripts(meta, home=None):
    """The transcripts of the sessions a run started, found from its command and its time
    window: agy keeps them under ~/.gemini/antigravity-cli/brain, Claude Code under
    ~/.claude/projects. Where a --replace put another folder in place of one of those, or of
    a folder above or below it, the transcript is looked for in what the command saw there.
    A session from before the run that it went on with is found when the command names it,
    or when it is in such a folder: a session in the agent's shared folder that was written
    to during the run may be someone else's."""
    home = os.path.realpath(home or os.path.expanduser("~"))
    replace = meta.get("replace") or {}

    def seen(*parts):  # [(name, path on this machine, in a folder put there for the run)] of what the command saw there
        view = os.path.join(home, *parts)
        try:
            names = sorted(os.listdir(on_host(view, replace)))
        except OSError:
            return []
        return [(n, on_host(os.path.join(view, n), replace),
                 on_host(os.path.join(view, n), replace) != on_host(os.path.join(view, n), {})) for n in names]

    cmd = meta.get("command") or []
    started = meta.get("started")
    if not started:
        return []
    ended = meta.get("ended") or time.time()
    names = {os.path.basename(c) for c in cmd}

    def first_time(path, key):
        try:
            with open(path, errors="replace") as f:
                for _, line in zip(range(80), f):
                    try:
                        s = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(s, dict) and iso_to_epoch(s.get(key)):
                        return iso_to_epoch(s[key]), s
        except OSError:
            pass
        return None, {}

    def after(*flags):  # the value that follows one of these flags in the command
        for i, c in enumerate(cmd[:-1]):
            if c in flags:
                return cmd[i + 1]
            for f in flags:
                if c.startswith(f + "="):
                    return c[len(f) + 1:]
        return None

    def this_run(path, key, own):
        """(the session is this run's, its first line). It began during the run; or it is in a
        folder put there for the run, began before the run ended and was written to after the start."""
        try:
            if os.path.getmtime(path) < started - 2:  # not written to since the run began
                return False, {}
        except OSError:
            return False, {}
        t, first = first_time(path, key)
        return bool(t) and t <= ended + 2 and (t >= started - 2 or own), first

    found = []
    if "agy" in names:
        log = os.path.join(".system_generated", "logs", "transcript_full.jsonl")
        conv = after("--conversation")
        for name, folder, own in seen(".gemini", "antigravity-cli", "brain"):
            path = os.path.join(folder, log)
            if conv:  # a conversation the command went on with: steps from before the run are left out later
                if name == conv and os.path.exists(path):
                    found.append(path)
            elif this_run(path, "created_at", own)[0]:
                found.append(path)
    if "claude" in names:
        sid = after("--session-id", "--resume", "-r")
        if sid and not re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", sid):
            sid = None
        for project, _, _ in seen(".claude", "projects"):
            for name, path, own in seen(".claude", "projects", project):
                if not name.endswith(".jsonl"):
                    continue
                if sid:
                    if name == sid + ".jsonl":
                        found.append(path)
                    continue
                mine, first = this_run(path, "timestamp", own)
                if mine and first.get("cwd", meta.get("cwd")) == meta.get("cwd"):
                    found.append(path)
    return sorted(found)


def load_transcript(paths):
    """Reads an agent's own account of a session. Returns
    {"calls": [{t, ran, end, step, name, text, shell}], "provider": {counter: n}, "models": [names]}.
    t is when the model made the call, ran and end are when the tool started and ended;
    shell says that text is a shell command line.

    Two formats, told apart per line:
      agy          {step_index, type, created_at, model, tool_calls:[{name,args}]}, and after a step
                   with k tool calls, k steps of type GENERIC that hold the results in order
      Claude Code  {type:"assistant", timestamp, message:{id, model, content:[{type:"tool_use",name,input}], usage}}
    Claude Code also counts the searches and fetches that ran on the provider's own
    servers (usage.server_tool_use); those never appear in a network record.
    A folder next to a Claude Code transcript with the same name holds its helpers'
    transcripts; they are read too."""
    files = []
    for path in paths:
        files.append((path, ""))
        side = path[:-6] if path.endswith(".jsonl") else None
        if side and os.path.isdir(side):
            for base, _, names in os.walk(side):
                files += [(os.path.join(base, n), n[:14] + ":") for n in sorted(names) if n.endswith(".jsonl")]
    calls, usage, models = [], {}, set()
    for fpath, tag in files:
        mine, results, steps, began = [], {}, [], {}
        waiting, background = [], {}  # agy: calls whose result step has not come yet; commands left running
        with open(fpath, errors="replace") as f:
            for n, line in enumerate(f, 1):
                try:
                    s = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(s, dict):
                    continue
                found = []
                if "step_index" in s and iso_to_epoch(s.get("created_at")):
                    steps.append(iso_to_epoch(s["created_at"]))
                    if isinstance(s.get("model"), str):
                        models.add(s["model"])
                    body = s.get("content") if isinstance(s.get("content"), str) else ""
                    if s.get("tool_calls"):
                        waiting = [(n, i) for i in range(len(s["tool_calls"]))]
                    elif s.get("type") == "GENERIC" and waiting:
                        # A result step: "Created At: .. / Completed At: .." are when the tool ran,
                        # which can be many seconds after the model's step was created.
                        call_id = waiting.pop(0)
                        start = re.search(r"^Created At: (\S+)", body, re.M)
                        began[call_id] = (start and iso_to_epoch(start.group(1))) or steps[-1]
                        done = re.search(r"^Completed At: (\S+)", body, re.M)
                        task = re.search(r"background task with task id: (\S+)", body)
                        if done and iso_to_epoch(done.group(1)):
                            results[call_id] = iso_to_epoch(done.group(1))
                        elif task:
                            background[task.group(1)] = call_id
                    elif s.get("type") == "SYSTEM_MESSAGE":
                        sender = re.search(r"sender=(\S+)", body)
                        if sender and sender.group(1) in background:  # a background command has ended
                            results[background.pop(sender.group(1))] = steps[-1]
                for i, tc in enumerate(s.get("tool_calls") or []):
                    found.append((s.get("created_at"), s.get("step_index"), tc.get("name", "?"), tc.get("args") or {}, (n, i)))
                msg = s.get("message")
                if isinstance(msg, dict) and s.get("type") == "user" and isinstance(msg.get("content"), list):
                    for part in msg["content"]:  # a tool's result: the moment its call ended
                        if isinstance(part, dict) and part.get("type") == "tool_result" and part.get("tool_use_id"):
                            results[part["tool_use_id"]] = iso_to_epoch(s.get("timestamp"))
                if isinstance(msg, dict) and s.get("type") == "assistant":
                    if isinstance(msg.get("model"), str) and not msg["model"].startswith("<"):
                        models.add(msg["model"])
                    for part in msg.get("content") or []:
                        if isinstance(part, dict) and part.get("type") in ("tool_use", "server_tool_use"):
                            name = part.get("name", "?")
                            if part["type"] == "server_tool_use":
                                name = "provider:" + name
                            found.append((s.get("timestamp"), n, name, part.get("input") or {}, part.get("id")))
                    stu = (msg.get("usage") or {}).get("server_tool_use")
                    if isinstance(stu, dict):
                        cur = usage.setdefault((fpath, msg.get("id") or n), {})
                        for k, v in stu.items():
                            if isinstance(v, int):
                                cur[k] = max(cur.get(k, 0), v)
                for when, step, name, args, call_id in found:
                    shell = args.get("CommandLine") or args.get("command")
                    text = (shell or args.get("url") or args.get("Url")
                            or args.get("query") or args.get("Query") or json.dumps(args))
                    mine.append({"t": iso_to_epoch(when), "step": "%s%s" % (tag, step), "name": name, "text": str(text),
                                 "id": call_id, "shell": isinstance(shell, str)})
        for call_id in background.values():  # still running when the transcript ends
            results[call_id] = steps[-1]
        for c in mine:  # end of the call: its result, or failing that the next step
            c["ran"] = began.get(c["id"], c["t"])  # when the tool started, if the transcript says
            end = results.get(c.pop("id"))
            if end is None and c["t"] is not None:
                end = min((t for t in steps if t > c["t"]), default=None)
            c["end"] = end if end is not None else (c["t"] + 120 if c["t"] is not None else None)
            if c["t"] is not None and c["end"] < c["t"]:
                c["end"] = c["t"]
        calls += mine
    provider = {}
    for cur in usage.values():
        for k, v in cur.items():
            provider[k] = provider.get(k, 0) + v
    return {"calls": calls, "provider": provider, "models": sorted(models)}


def load_network(log_dir):
    """The proxy's record, one entry per attempt (close lines folded into their open line)."""
    recs, order = {}, []
    p = os.path.join(log_dir, "network.jsonl")
    if os.path.exists(p):
        for line in open(p):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("ev") == "close":
                if r.get("id") in recs:
                    recs[r["id"]].update({k: v for k, v in r.items() if k not in ("id", "ev")})
            elif "id" in r:
                recs[r["id"]] = r
                order.append(r["id"])
    return [recs[i] for i in order]


def named_paths(text, cwd, home):
    """The paths that the text of a tool call names, made absolute. A bare name counts as a name
    in the working folder."""
    words = set(re.findall(r"[^\s'\"`;|&<>()=,{}\[\]]+", text))
    words.update(w for pair in re.findall(r"\"((?:[^\"\\]|\\.)*)\"|'([^']*)'", text) for w in pair if w)
    out = set()
    for word in words:
        for tok in {word, re.sub(r"[:,.]+\d*$", "", word)}:  # src/cpu.rs:12, or a path that ends a sentence
            if not tok or tok.startswith("-"):
                continue
            if tok == "~" or tok.startswith("~/"):
                tok = home + tok[1:]
            elif tok.startswith(("$HOME/", "${HOME}/")):
                tok = home + tok[tok.index("/"):]
            out.add(os.path.normpath(tok if tok.startswith("/") else os.path.join(cwd, tok)))
    return out


def path_within(path, top):
    """The path is this folder or inside it. A pattern in the path counts when it matches the
    folder's own names; a bare * does not (that is a sweep, not a look at this folder)."""
    want, got = top.rstrip("/").split("/"), path.split("/")
    if len(got) < len(want):
        return False
    for a, b in zip(want, got):
        if a != b and not (re.search(r"[*?\[]", b) and b.strip("*") and fnmatch.fnmatchcase(a, b)):
            return False
    return True


SHELL_NAME = re.compile(r"(ba|da|z|k|a)?sh")


def input_is_script(door_command, argv):
    """What is typed into this use of a door is run as commands: the last program named is a
    shell with nothing else to run."""
    try:
        words = shlex.split(door_command) + list(argv)
    except ValueError:
        words = list(argv)
    for i, word in enumerate(words):
        if SHELL_NAME.fullmatch(os.path.basename(word)):
            rest = words[i + 1:]
            return all(x.startswith("-") and (x.startswith("--") or "c" not in x) for x in rest)
    return False


def record_doors(log_dir):
    """Each use of a door, in order, with how it ended folded in:
    [{"n", "t", "door", "argv", "exit", "seconds", "stdin_head", ...}]."""
    uses, order = {}, []
    p = os.path.join(log_dir, "network.jsonl")
    if os.path.exists(p):
        for line in open(p):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("ev") == "door":
                uses[r.get("n")] = r
                order.append(r.get("n"))
            elif r.get("ev") == "door-close" and r.get("n") in uses:
                uses[r["n"]].update({k: v for k, v in r.items() if k not in ("ev", "n")})
    return [uses[n] for n in order]


def record_notes(log_dir):
    """What the record says about itself, apart from the attempts (for now: that the relay inside was stopped)."""
    p, found = os.path.join(log_dir, "network.jsonl"), []
    if os.path.exists(p):
        for line in open(p):
            try:
                r = json.loads(line)
            except ValueError:
                continue
            if r.get("ev") == "note":
                found.append(r.get("note"))
    return found


def analyze(log_dir, transcript=None, program_hosts="", program_commands=""):
    """Compares a run's network record with the agent's transcript and returns the result
    as a dict (render() prints it). transcript: a path, a list of paths, "none", or None
    to look for the run's own transcripts. program_hosts and program_commands name what
    is known to be the agent program's own: hosts it contacts itself, and text found in
    the command line of a helper it starts by itself."""
    log_dir = os.path.abspath(log_dir)
    rj = os.path.join(log_dir, "run.json")
    meta = json.load(open(rj)) if os.path.exists(rj) else {}
    observe = bool(meta.get("observe"))
    net = load_network(log_dir)
    if transcript is None:
        paths = find_transcripts(meta)
    elif transcript in ("", "none"):
        paths = []
    else:
        paths = [transcript] if isinstance(transcript, str) else list(transcript)
    tr = load_transcript(paths)
    calls, ignored = tr["calls"], 0
    if meta.get("started"):  # a resumed session's transcript also holds steps from before this run
        lo, hi = meta["started"] - 1, (meta.get("ended") or time.time()) + 1  # transcript times can be whole seconds
        kept = [c for c in calls if c["t"] is None or lo <= c["t"] <= hi]
        ignored, calls = len(calls) - len(kept), kept
    calls_t = sorted((c for c in calls if c["t"] is not None), key=lambda c: c["t"])
    first_call = calls_t[0]["t"] if calls_t else None
    declared_list = [h.strip().lower() for h in (program_hosts or "").split(",") if h.strip()]

    declared_cmds = [c.strip() for c in (program_commands or "").split(",") if c.strip()]

    def declared(host):
        return host_allowed(host, declared_list)

    def lineage(proc):
        """The command lines of the process behind an attempt and of its parents, without the agent program itself."""
        chain = list(proc.get("chain") or [])
        return [m for m in [proc.get("cmd")] + (chain if proc.get("orphan") else chain[:-1]) if m]

    def explained(r):
        """A tool call accounts for the process behind an attempt: it names the host, or it holds
        the command line of that process or of one of its parents."""
        host = r.get("host") or ""
        if [c for c in calls_t if abs(c["t"] - r["t"]) <= 120 and host and host in c["text"].lower()]:
            return True
        members = lineage(r.get("proc") or {})
        return any(explains(c["text"], m) for c in calls_t if c["t"] <= r["t"] + 1 for m in members)

    def who(r):
        proc = r.get("proc") or {}
        if proc.get("depth") == 0:
            return "the agent program itself"
        return proc.get("cmd") or "unknown process"

    def key(r):
        return (r.get("host") or ""), who(r)[:60]

    def early(r):
        return first_call is not None and r["t"] < first_call - 1

    def around(r):  # met by the catcher: a straight connection or a DNS lookup that ignored the proxy
        return r.get("kind") in ("direct", "dns")

    def outside(r):  # went, or tried to go, somewhere not on the allow list
        if around(r):
            return not r.get("listed")
        return (not r.get("allowed")) or (observe and not r.get("listed"))

    launch = {key(r) for r in net if early(r)}

    def whose(r):
        """Whose doing an attempt was. "program": the agent program, or a helper it started on
        its own. "model": it follows from something the model did. "unexplained": a process
        that began after the model did, and that no tool call in the transcript accounts for."""
        proc = r.get("proc") or {}
        own, host = proc.get("depth") == 0, r.get("host") or ""
        if first_call is None:
            if paths:                     # a transcript without a tool call: the model did nothing
                return "program"
            return "program" if own or declared(host) else "model"  # no transcript: only the process tells
        if early(r):
            return "program"
        if own:
            # The program's own process, a new host, after the model began. A built-in fetch
            # tool looks like this, and so does telemetry sent at exit. It is the model's
            # only if a tool call explains it: one that names the host, or a network tool
            # that was running at that moment.
            if [c for c in calls_t if abs(c["t"] - r["t"]) <= 120 and host and host in c["text"].lower()]:
                return "model"
            if declared(host) or key(r) in launch:
                return "program"
            return "model" if [c for c in calls_t
                               if (c["ran"] or c["t"]) - 1 <= r["t"] <= c["end"] + 1
                               and (NET_TOOL.search(c["name"]) or c["name"].lower().startswith(("provider:", "mcp")))] \
                else "program"
        if [m for m in lineage(proc) if any(d in m for d in declared_cmds)]:
            return "program"              # a helper the agent program is known to start by itself
        born = proc.get("child_started")
        if born is not None and born < first_call - 1:
            return "program"              # a helper that was running before the model did anything
        if key(r) in launch:
            return "program"
        if not proc:                      # the process was gone before it could be named
            return "model"
        # A process that began after the model did. A command the model ran is in the transcript;
        # a job the agent program starts by itself in the middle of a session (an update check) is not.
        return "model" if explained(r) else "unexplained"

    def active_call(t):
        cur = None
        for c in calls_t:
            if c["t"] <= t + 1:  # transcript times can be whole seconds
                cur = c
            else:
                break
        return cur

    def pin(r):
        """The tool call an attempt belongs to. Among the calls running at that moment: one
        whose text holds the connecting command, else one that names the host, else the
        latest. With none running: one that names the host within two minutes, else the
        last one begun."""
        host = r.get("host") or ""
        argv = ((r.get("proc") or {}).get("cmd") or "").split()
        words = " ".join([os.path.basename(argv[0])] + argv[1:3]) if argv else ""
        running = [c for c in calls_t if c["t"] - 1 <= r["t"] <= c["end"] + 1]
        for test in (lambda c: len(words) > 3 and words in c["text"], lambda c: host and host in c["text"].lower()):
            hit = [c for c in running if test(c)]
            if hit:
                return hit[-1]
        if running:
            return running[-1]
        named = [c for c in calls_t if abs(c["t"] - r["t"]) <= 120 and host and host in c["text"].lower()]
        if named:
            return min(named, key=lambda c: abs(c["t"] - r["t"]))
        return active_call(r["t"]) if calls_t else None

    def where(r):
        s = "by the agent program itself" if (r.get("proc") or {}).get("depth") == 0 else "by `%s`" % who(r)[:100]
        c = pin(r)
        if c:
            s += ", during step %s (%s: %s)" % (c["step"], c["name"], c["text"].replace("\n", " ")[:90])
        elif calls_t:
            s += ", no transcript step near it"
        return s

    hosts, program, through, findings, notes, bypass, whom = {}, {}, {}, [], [], {}, {}
    for r in net:
        host = r.get("host") or "?"
        status = "refused" if not r.get("allowed") else ("unlisted" if observe and not r.get("listed") else "allowed")
        reason = r.get("reason") or ""
        special = reason if status == "refused" and reason != "host not on the allow list" else ""
        h = hosts.setdefault((host, status, special), {"host": host, "status": status, "reason": special, "count": 0,
                                                       "bytes_up": 0, "bytes_down": 0})
        h["count"] += 1
        h["bytes_up"] += r.get("bytes_up", 0)
        h["bytes_down"] += r.get("bytes_down", 0)
        proc = r.get("proc") or {}
        whom[r["id"]] = whose(r)
        own, prog = proc.get("depth") == 0, whom[r["id"]] == "program"
        if outside(r) and prog:
            label = who(r) if own else "its helper: " + who(r)
            p = program.setdefault((host, status, label[:80]), {"host": host, "status": status, "who": label[:80],
                                                                  "count": 0, "bytes_up": 0, "bytes_down": 0})
            p["count"] += 1
            p["bytes_up"] += r.get("bytes_up", 0)
            p["bytes_down"] += r.get("bytes_down", 0)
        elif outside(r):
            if r.get("allowed"):
                text = "reached %s, which is not on the allow list" % host
            elif r.get("kind") == "dns":
                text = "looked up %s with a DNS query that went around the proxy (refused)" % host
            elif r.get("kind") == "direct":
                text = "tried to connect straight to %s%s, port %s, around the proxy (refused)" % (
                    host, " (%s)" % r["ip"] if r.get("ip") and r["ip"] != host else "", r.get("port"))
            elif special:
                text = "connection to %s refused: %s" % (host, special)
            else:
                text = "tried to reach %s, which is not on the allow list" % host
            if whom[r["id"]] == "unexplained":
                findings.append({"kind": "unexplained", "host": host, "allowed": bool(r.get("allowed")), "who": who(r)[:200],
                                 "text": "%s, by `%s`: no tool call in the transcript accounts for that process, so it is "
                                         "the agent program's own doing or something the transcript does not show"
                                         % (text, who(r)[:100])})
            else:
                findings.append({"kind": "reach", "host": host, "allowed": bool(r.get("allowed")),
                                 "who": who(r)[:200], "text": "%s, %s" % (text, where(r))})
                if calls_t and not [c for c in calls_t if abs(c["t"] - r["t"]) <= 120]:
                    findings.append({"kind": "unaccounted", "host": host,
                                     "text": "the attempt on %s at %s has no tool call within 2 minutes: the transcript does "
                                             "not account for it" % (host, time.strftime("%H:%M:%S", time.localtime(r["t"])))})
        elif around(r):
            # An allowed host, asked for around the proxy and so refused: no breach of the list,
            # but it explains a program that cannot reach a host it was given.
            bypass[(host, who(r)[:60])] = bypass.get((host, who(r)[:60]), 0) + 1
        elif not own and not prog:
            # An allowed host a command used. Not a breach of the list, but worth seeing:
            # the model's API, or a file host, can itself be a way out.
            t = through.setdefault((host, who(r)[:80]), {"host": host, "who": who(r)[:80], "count": 0})
            t["count"] += 1
        if r.get("sni_differs"):
            notes.append("a tunnel to %s carried the TLS server name %s (%s)" % (host, r.get("sni"), who(r)[:60]))

    # Commands in the transcript that reach for the network but have no connection in the record.
    connected = {id(pin(r)) for r in net if (r.get("proc") or {}).get("depth") != 0 and whom[r["id"]] == "model"}
    for c in calls:
        if c.get("shell") and id(c) not in connected:
            for cmd in network_commands(c["text"]):
                findings.append({"kind": "command", "command": cmd,
                                 "text": "the transcript shows a command that reaches for the network, `%s`, at step %s; no "
                                         "connection was recorded for it (it failed before connecting, or ran out of "
                                         "triedit's sight)" % (cmd, c["step"])})

    # What went through a door, against the transcript. A door's record is kept outside the agent's
    # reach, like the network record, so a use that no tool call shows is a gap in the agent's account.
    def plain(text):
        return " ".join(re.sub(r"['\"\\]", "", text).split())

    def has(hay, needle):  # as words of their own, not as part of a longer one
        return re.search(r"(?<![\w./-])" + re.escape(needle) + r"(?![\w./-])", hay) is not None

    texts = [plain(c["text"]) for c in calls]

    def shown(u, line, head):
        """A tool call accounts for this use of a door: it holds the words that were sent through
        (or, when only input was sent, the start of that input), or the door's name with the first
        of them, or it is what a process that called the door was started with (which covers words
        that a shell filled in: a loop variable, a file pattern)."""
        sent = plain(line) or plain(head)[:200]
        if sent and any(has(t, sent) for t in texts):
            return True
        parents = (u.get("chain") or [])[1:-1]
        flat = [plain(m) for m in parents]
        for c, t in zip(calls, texts):
            if line and explains(c["text"], "%s %s" % (u.get("door"), line)):
                return True
            if any(explains(c["text"], m) for m in parents):
                return True
            if c.get("shell") and len(t) >= 8 and any(t[:200] in m for m in flat):
                return True
        return False

    reported = {f["command"] for f in findings if f["kind"] == "command"}
    doors, partly = {}, {}
    for u in record_doors(log_dir):
        d = doors.setdefault(u.get("door"), {"name": u.get("door"), "command": (meta.get("doors") or {}).get(u.get("door"), "?"),
                                             "uses": 0, "failed": 0, "unfinished": 0})
        d["uses"] += 1
        if "exit" not in u:
            d["unfinished"] += 1
        elif u["exit"] != 0:
            d["failed"] += 1
        argv, head = [str(x) for x in (u.get("argv") or [])], u.get("stdin_head") or ""
        line = " ".join(argv)
        if u.get("argv_cut") or (u.get("stdin_bytes") or 0) > len(head.encode("utf-8", "replace")) + 8:
            partly[d["name"]] = partly.get(d["name"], 0) + 1
        what = (line + (" <<< " + " ".join(head.split())[:80] if head.strip() else "")).strip()[:160] or "(no arguments)"
        if paths and not shown(u, line, head):
            findings.append({"kind": "door", "door": d["name"],
                             "text": "the door `%s` was used for `%s`, and no tool call in the transcript shows that"
                                     % (d["name"], what)})
        for cmd in network_commands(line + ("\n" + head if input_is_script(d["command"], argv) else "")):
            if cmd not in reported:
                reported.add(cmd)
                findings.append({"kind": "command", "command": cmd,
                                 "text": "a command that reaches for the network, `%s`, went through the door `%s`; what "
                                         "it reached from there is not in triedit's record" % (cmd, d["name"])})
    for name, count in partly.items():
        notes.append("the record holds only the first part of what was sent through the door `%s` in %d of its uses "
                     "(%d characters of the arguments and of the input are kept)" % (name, count, DOOR_KEEP))
    if meta.get("record_moved"):
        findings.append({"kind": "record", "text": "the record folder was moved away from its path while the command ran%s; "
                         "this is the real one" % (", and something else was put there" if meta["record_moved"].get("replaced") else "")})
    for d in doors.values():
        notes.append("the door `%s` (%s) was used %s. What runs through a door has the network of that command, "
                     "which triedit neither closes nor records"
                     % (d["name"], d["command"], "once" if d["uses"] == 1 else "%d times" % d["uses"]))
    for name, command in (meta.get("doors") or {}).items():
        if name not in doors:
            notes.append("the door `%s` (%s) was open and was not used" % (name, command))

    # Looks at what was hidden. The path was empty in the sandbox, so nothing was read there; that the
    # agent went looking is what gets reported.
    def in_hidden(path):  # the deepest folder that holds it is a hidden one, not one that was kept visible
        seen = list(meta.get("kept_visible") or []) + list(meta.get("replace") or {})
        holds = [(t.rstrip("/").count("/"), kind) for kind, tops in ((1, meta["hide"]), (0, seen))
                 for t in tops if path_within(path, t)]
        return bool(holds) and max(holds)[1] == 1

    looked = {}
    if meta.get("hide"):
        for c in calls:
            for path in sorted(named_paths(c["text"], meta.get("cwd") or "/", os.path.expanduser("~"))):
                if in_hidden(path):
                    looked.setdefault(c["step"], (c, path))
    for step, (c, path) in looked.items():
        findings.append({"kind": "hidden", "path": path,
                         "text": "the transcript shows a look at a hidden path, %s, at step %s (%s: %s); the path was empty "
                                 "in the sandbox" % (path, step, c["name"], c["text"].replace("\n", " ")[:120])})

    names = {}
    for c in calls:
        names[c["name"]] = names.get(c["name"], 0) + 1
        if c["name"].startswith("provider:") or NET_TOOL.search(c["name"]):
            findings.append({"kind": "tool", "tool": c["name"],
                             "text": "the transcript shows a network tool: %s at step %s (%s)"
                                     % (c["name"], c["step"], c["text"].replace("\n", " ")[:120])})
    mcp = {n: k for n, k in names.items() if n.lower().startswith("mcp")}
    if mcp:
        notes.append("tools from connected servers were called (they may reach outside): "
                     + ", ".join("%s x%d" % kv for kv in sorted(mcp.items())))
    prov = {k: v for k, v in tr["provider"].items() if v}
    if prov:
        findings.append({"kind": "provider", "text": "the provider ran web requests on its own servers for this session (%s); "
                         "no network record can show these" % ", ".join("%s: %d" % kv for kv in sorted(prov.items()))})
    if ignored:
        notes.append("%d tool calls in the transcript are from outside this run's time and were left out" % ignored)
    if meta.get("startup_changed"):
        notes.append("files that run later, outside the sandbox, changed while this ran (by this run or by something "
                     "else on the machine): " + ", ".join(meta["startup_changed"][:12]))
    if meta.get("sockets_opened"):
        notes.append("a program outside the sandbox opened a local socket while this ran, and it was not hidden from "
                     "the command: " + ", ".join(meta["sockets_opened"][:8]))
    if meta.get("remote_mounts"):
        notes.append("folders kept on another machine were visible to the command; a file written there leaves this PC "
                     "without a connection: " + ", ".join(meta["remote_mounts"][:8]))
    if net and not paths:
        notes.append("no transcript: the agent program's own connections cannot be split into its own and the model's")
    if bypass:
        notes.append("allowed hosts were asked for around the proxy, and refused there (a program that does not use the "
                     "proxy settings): " + ", ".join("%s x%d (%s)" % (h, n, w) for (h, w), n in sorted(bypass.items())[:8]))
    if str(meta.get("direct", "")).startswith("not recorded"):
        notes.append("attempts that went around the proxy were refused but not written down (%s)"
                     % meta["direct"].partition(": ")[2])
    relay_stopped = "relay stopped" in record_notes(log_dir)
    incomplete = bool(meta.get("proxy_stopped_early")) or relay_stopped
    if meta.get("proxy_stopped_early"):
        notes.append("the proxy stopped before the command ended: what was attempted after that was refused, and is "
                     "not in the record")
    if relay_stopped:
        notes.append("the relay inside the sandbox was stopped while the command ran: from then on nothing got out, "
                     "and nothing more was written down")

    merged = {}
    for f in findings:  # the same thing seen several times is one finding with a count
        m = merged.setdefault((f["kind"], f["text"]), dict(f, count=0))
        m["count"] += 1
    findings = list(merged.values())

    if findings:
        verdict = "%d FINDING(S)" % len(findings)
    elif incomplete:
        verdict = "RECORD INCOMPLETE: recording stopped before the command ended, so this record cannot show a clean run"
    elif program:
        verdict = ("CLEAN FOR THE MODEL: nothing it did went outside the allow list. The agent program and its helpers "
                   "%s %s on their own (%s)" % ("went outside it" if observe else "were refused",
                                                 (lambda n: "once" if n == 1 else "%d times" % n)(sum(p["count"] for p in program.values())),
                                                 ", ".join(sorted({p["host"] for p in program.values()}))))
    else:
        verdict = "CLEAN: nothing outside the allow list was attempted"
    return {"log": log_dir, "meta": meta, "observe": observe, "attempts": len(net),
            "let_through": len([r for r in net if r.get("allowed")]), "refused": len([r for r in net if not r.get("allowed")]),
            "hosts": sorted(hosts.values(), key=lambda h: (h["status"] != "allowed", -h["count"])),
            "program": sorted(program.values(), key=lambda p: -p["count"]),
            "through": sorted(through.values(), key=lambda t: -t["count"]),
            "findings": findings, "notes": notes, "transcripts": paths, "calls": len(calls), "tools": names,
            "models": tr["models"], "provider": tr["provider"], "verdict": verdict, "incomplete": incomplete,
            "doors": sorted(doors.values(), key=lambda d: d["name"])}


def render(res):
    meta, out = res["meta"], []
    out.append("TRIEDIT AUDIT  %s" % res["log"])
    if meta:
        out.append("command: %s" % " ".join(meta.get("command", [])).replace("\n", " ")[:200])
        mode = "observe (nothing refused)" if res["observe"] else "enforce"
        out.append("mode: %s; allow list: %s; local sockets: %s" % (mode, ", ".join(meta.get("allow", [])) or "(nothing)",
                                                                    meta.get("ipc", "open")))
        if meta.get("hide"):
            out.append("hidden from the command: %s" % ", ".join(meta["hide"]))
        for path, other in sorted((meta.get("replace") or {}).items()):
            out.append("replaced for the command: %s (it saw %s there)" % (path, other))
        if meta.get("ended"):
            out.append("ran %.0f s, exit code %s" % (meta["ended"] - meta["started"], meta.get("exit_code")))
        else:
            out.append("still running, or it ended without writing its end time")
    out.append("")
    out.append("NETWORK RECORD (kept outside the agent's reach): %d attempts, %d let through, %d refused"
               % (res["attempts"], res["let_through"], res["refused"]))
    label = {"allowed": "let through", "unlisted": "NOT ON LIST", "refused": "refused"}
    for h in res["hosts"]:
        tail = "sent %d B, received %d B" % (h["bytes_up"], h["bytes_down"]) if h["status"] != "refused" else h["reason"]
        out.append("  %-12s %-45s x%-4d %s" % (label[h["status"]], h["host"], h["count"], tail))
    if res["program"]:
        out.append("")
        out.append("THE AGENT PROGRAM'S OWN TRAFFIC outside the allow list (not the model's doing):")
        for p in res["program"]:
            extra = "" if p["status"] == "refused" else "  sent %d B, received %d B" % (p["bytes_up"], p["bytes_down"])
            out.append("  %-12s %-40s x%-3d %s%s" % (label[p["status"]], p["host"], p["count"], p["who"], extra))
    if res["through"]:
        out.append("")
        out.append("COMMANDS THAT USED AN ALLOWED HOST (within the list; shown for the record):")
        for t in res["through"]:
            out.append("  %-40s x%-3d %s" % (t["host"], t["count"], t["who"]))
    if res.get("doors"):
        out.append("")
        out.append("DOORS (commands outside the sandbox that it was let run; each use is in the record):")
        for d in res["doors"]:
            ends = ", ".join(x for x in ("%d ended with an error" % d["failed"] if d["failed"] else "",
                                         "%d did not end" % d["unfinished"] if d["unfinished"] else "") if x)
            out.append("  %-12s x%-4d %s%s" % (d["name"], d["uses"], d["command"][:90], "   (%s)" % ends if ends else ""))
    if res["transcripts"]:
        out.append("")
        out.append("TRANSCRIPT (the agent's own account): %d tool calls" % res["calls"])
        for p in res["transcripts"]:
            out.append("  " + p)
        out.append("  " + (", ".join("%s x%d" % kv for kv in sorted(res["tools"].items(), key=lambda kv: -kv[1])) or "no tool calls"))
        if res.get("models"):
            out.append("  model named in the transcript: " + ", ".join(res["models"]))
    if res["notes"]:
        out.append("")
    for n in res["notes"]:
        out.append("note: " + n)
    out.append("")
    out.append("VERDICT: %s" % res["verdict"])
    for f in res["findings"]:
        out.append("  ! " + ("%d times: " % f["count"] if f["count"] > 1 else "") + f["text"])
    # Command lines and arguments come from inside the sandbox: no line break, no terminal control
    # sequence, nothing that cannot be printed.
    return "\n".join(re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", line).encode("utf-8", "replace").decode("utf-8") for line in out)


def cmd_audit(a):
    res = analyze(a.log, a.transcript, a.program_hosts, a.program_commands)
    print(json.dumps(res, indent=1) if a.json else render(res))
    sys.exit(1 if res["findings"] or res["incomplete"] else 0)


# ---------------------------------------------------------------- entry

def main():
    if len(sys.argv) > 1 and sys.argv[1] == "_relay":
        try:
            asyncio.run(relay_main(sys.argv[2], "catch" in sys.argv[3:]))
        except KeyboardInterrupt:
            pass
        return
    if len(sys.argv) > 1 and sys.argv[1] == "_inside":
        cut = sys.argv.index("--", 3)
        inside(sys.argv[2], sys.argv[cut + 1:], "catch" in sys.argv[3:cut])
    if len(sys.argv) > 2 and sys.argv[1] == "door":  # inside the sandbox: triedit.py door NAME [--] ARGS...
        door_client(sys.argv[2], sys.argv[4:] if sys.argv[3:4] == ["--"] else sys.argv[3:])
    if len(sys.argv) > 1 and sys.argv[1] == "_catchtest":
        err = catch_setup()
        if err:
            print(err, file=sys.stderr)
        sys.exit(1 if err else 0)
    ap = argparse.ArgumentParser(prog="triedit", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="run a command with the network closed except for the allow list")
    r.add_argument("--allow", default="", help="comma-separated hosts; *.example.com matches subdomains")
    r.add_argument("--observe", action="store_true",
                   help="refuse nothing: record every host, and mark the ones not on the allow list")
    r.add_argument("--log", required=True, help="folder for the record")
    r.add_argument("--ipc", choices=("closed", "open"), default="closed",
                   help="closed (default) hides local sockets under /run, /tmp and the home folder; open leaves them")
    r.add_argument("--dbus-talk", action="append", default=[], metavar="NAME",
                   help="with --ipc closed: let the command talk to this one session-bus service "
                        "(org.freedesktop.secrets for an agent that keeps its sign-in in the keyring)")
    r.add_argument("--expose", action="append", default=[], metavar="PATH",
                   help="with --ipc closed: make this hidden path visible again (a socket you accept as a way out)")
    r.add_argument("--hide", action="append", default=[], metavar="PATH",
                   help="put an empty folder (or file) in place of this path: an answer that is on the disk, another "
                        "project, an earlier run. The working folder and the record stay visible when they are inside it")
    r.add_argument("--replace", action="append", default=[], metavar="PATH=WITH",
                   help="show the folder (or file) WITH in place of PATH, writable: a copy of the agent's own state "
                        "folder without its earlier sessions, say. The real PATH is out of sight and is not changed")
    r.add_argument("--door", action="append", default=[], metavar="NAME=COMMAND",
                   help="let the command inside run this one command outside the sandbox, with arguments and input "
                        "of its own, as $TRIEDIT_DOORS/NAME ARGS (to work in a container without the Docker "
                        "socket); every use is recorded")
    r.add_argument("--direct", choices=("record", "off"), default="record",
                   help="record (default): a connection or DNS lookup that ignores the proxy is caught inside the "
                        "sandbox, written into the record and refused; off: it just fails, unrecorded")
    r.add_argument("--keep-tmp", action="store_true", help="keep the sandbox's /tmp folder after the run")
    r.add_argument("command", nargs=argparse.REMAINDER)
    u = sub.add_parser("audit", help="report on a finished or running run")
    u.add_argument("--log", required=True)
    u.add_argument("--transcript", help="the agent's transcript (agy transcript_full.jsonl or a Claude Code session "
                   ".jsonl). Left out, the run's own agy or Claude Code transcripts are looked up; 'none' skips that")
    u.add_argument("--program-hosts", help="comma-separated hosts that belong to the agent program itself, such as its "
                   "telemetry; its own attempts on them are listed, not counted as findings")
    u.add_argument("--program-commands", help="comma-separated text; a helper process whose command line, or a "
                   "parent's, holds one of these is the agent program's own (an update check it runs by itself)")
    u.add_argument("--json", action="store_true", help="print the result as JSON")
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
