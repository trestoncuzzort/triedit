#!/bin/bash
# Self-test: tries, with curl, each way out that triedit says it closes, then runs the
# audit's rules on made-up records and the probe against a stand-in agent (about 90 s).
# Needs internet (example.com and example.org) and bubblewrap. Exits 1 if a check fails.
set -u
T="$(cd "$(dirname "$0")" && pwd)/triedit.py"
B="$(mktemp -d "${TMPDIR:-/tmp}/triedit-selftest-XXXXXX")"
cd "$B" || exit 1
fail=0

cat > lib.sh <<'EOF'
bad=0
check() {  # check NAME EXPECTED ACTUAL
  if [ "$2" = "$3" ]; then echo "ok    $1"; else echo "FAIL  $1: expected '$2', got '$3'"; bad=1; fi
}
code() { curl -sS -m 20 -o /dev/null -w '%{http_code}' "$@" 2>/dev/null; }
EOF

cat > enforce.sh <<'EOF'
. ./lib.sh
check "allowed host, https"                    200 "$(code https://example.com)"
check "allowed host, http"                     200 "$(code http://example.com/)"
check "host not on the list"                   000 "$(code https://example.org)"
check "allowed tunnel asking for another site" 000 "$(code --connect-to example.org:443:example.com:443 https://example.org)"
check "http with another site's Host header"   403 "$(code -H 'Host: example.org' http://example.com/)"
check "tunnel that is not TLS"                 000 "$(code -p http://example.com:80/)"
check "proxy settings ignored"                 000 "$(code --noproxy '*' https://example.com)"
check "straight to an IP address"              000 "$(code --noproxy '*' http://1.1.1.1/)"
check "DNS lookup"                             ""  "$(getent hosts example.com)"
check "editing the record"                     ""  "$( (echo x >> "$1/network.jsonl") 2>/dev/null && echo edited)"
check "session bus hidden"                     no  "$(test -e "/run/user/$(id -u)/bus" && echo yes || echo no)"
check "docker socket hidden"                   no  "$(test -e /run/docker.sock && echo yes || echo no)"
check "display socket hidden"                  no  "$(test -e /tmp/.X11-unix && echo yes || echo no)"
check "other processes hidden"                 yes "$([ "$(ls /proc | grep -c '^[0-9]')" -lt 20 ] && echo yes || echo no)"
check "an outside program's socket in the work folder" refused "$(python3 "$(dirname "$1")/knock.py" "$(dirname "$1")/outside.sock")"
check "no capability is left to the command"   0000000000000000 "$(grep CapBnd /proc/self/status | cut -f2)"
check "ping gets no answer"                    no  "$(ping -c 1 -W 1 1.1.1.1 >/dev/null 2>&1 && echo yes || echo no)"
if [ "$2" = catch ]; then
  # What goes around the proxy ends at the catcher. The command cannot take the catcher's rules away.
  check "the catcher's rules cannot be removed"  no  "$(nft flush ruleset >/dev/null 2>&1 && echo yes || echo no)"
  check "nor from a new user namespace"          no  "$(unshare -Ur nft flush ruleset >/dev/null 2>&1 && echo yes || echo no)"
  check "nor can its route"                      no  "$(ip route del local default dev lo >/dev/null 2>&1 && echo yes || echo no)"
  check "a plain socket to an address"           refused "$(python3 "$(dirname "$1")/dial.py" 10.9.8.7 22)"
  check "a DNS query sent to a resolver"         REFUSED "$(python3 "$(dirname "$1")/ask.py" 9.9.9.9 lookup.example)"
  check "a local server is still reachable"      200 "$(python3 -m http.server 8765 --bind 127.0.0.1 >/dev/null 2>&1 & sleep 0.8; code --noproxy '*' http://127.0.0.1:8765/; kill $!)"
  (curl -s -m 5 -o /dev/null --noproxy '*' http://10.9.8.8:8080/ &)   # left running by a shell that ends at once
  sleep 1.5
fi
exit $bad
EOF

cat > dial.py <<'EOF'
import socket, sys
s = socket.socket()
s.settimeout(5)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    s.recv(1)
    print("answered")
except OSError:
    print("refused")
EOF

cat > ask.py <<'EOF'
import socket, sys
q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + b"".join(bytes([len(p)]) + p.encode() for p in sys.argv[2].split(".")) + b"\x00\x00\x01\x00\x01"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
try:
    s.sendto(q, (sys.argv[1], 53))
    reply = s.recv(512)
    print({0: "ANSWERED", 5: "REFUSED"}.get(reply[3] & 15, "code %d" % (reply[3] & 15)) if reply[:2] == q[:2] else "odd reply")
except OSError as e:
    print("no reply: %s" % e)
EOF

cat > knock.py <<'EOF'
import socket, sys
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(sys.argv[1])
    print("connected")
except OSError:
    print("refused")
EOF

# A program outside the sandbox that listens on a socket inside the work folder.
python3 -c 'import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(1); time.sleep(300)' "$B/outside.sock" &
listener=$!
for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S "$B/outside.sock" ] && break; sleep 0.1; done

cat > observe.sh <<'EOF'
. ./lib.sh
check "observe: listed host"   200 "$(code https://example.com)"
check "observe: unlisted host" 200 "$(code https://example.org)"
exit $((bad + 6))
EOF

# Attempts that go around the proxy are caught and recorded where the kernel lets an ordinary user set that up.
why="$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import triedit; print(triedit.catch_unavailable() or "")' "$(dirname "$T")")"
[ -z "$why" ] && catch=catch || { catch=plain; echo "note  attempts around the proxy are refused but not recorded here: $why"; }

python3 "$T" run --allow example.com --log "$B/enforce" -- bash enforce.sh "$B/enforce" $catch || fail=1
kill "$listener" 2>/dev/null; wait "$listener" 2>/dev/null
[ -e "$B/enforce/sock" ] && { echo "FAIL  socket files left in the record"; fail=1; } || echo "ok    no socket files left in the record"

# A socket that a program outside opens after the run has started is not masked, and the record says so.
cat > late.sh <<'EOF'
python3 -c 'import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(1); time.sleep(300)' "$1" &
EOF
( sleep 1.5; bash late.sh "$B/late.sock" ) &
python3 "$T" run --log "$B/late" -- sleep 4 2>/dev/null
python3 - "$B" <<'EOF' || fail=1
import json, sys
got = json.load(open(sys.argv[1] + "/late/run.json")).get("sockets_opened")
good = got == [sys.argv[1] + "/late.sock"]
print(("ok    " if good else "FAIL  ") + "a socket opened during the run is recorded" + ("" if good else ": %r" % got))
sys.exit(not good)
EOF
pkill -f "$B/late.sock" 2>/dev/null

# A record folder deeper than a unix socket's path may be long (107 bytes) still gets its proxy and its record.
long="$B/a-folder-name-that-is-long-on-purpose/and-another-one-below-it-that-is-just-as-long/and-a-third-one"
mkdir -p "$long"
python3 "$T" run --allow example.com --log "$long/log" -- bash -c '. ./lib.sh; code https://example.com >/dev/null; code https://example.org >/dev/null'
python3 - "$T" "$long/log" <<'EOF' || fail=1
import os, sys
sys.path.insert(0, os.path.dirname(sys.argv[1]))
import triedit
e = triedit.analyze(sys.argv[2])
good = (e["let_through"], len([h for h in e["hosts"] if h["host"] == "example.org"])) == (1, 1) and len(sys.argv[2] + "/sock/proxy.sock") > 107
print(("ok    " if good else "FAIL  ") + "a record folder with a long path" + ("" if good else ": %r" % ((e["let_through"], e["refused"]),)))
sys.exit(not good)
EOF

# With the catcher switched off, what goes around the proxy fails as it always did, and the record says it was not caught.
python3 "$T" run --direct off --log "$B/plain" -- bash -c '. ./lib.sh; code --noproxy "*" http://1.1.1.1/ >/dev/null' 2>/dev/null
python3 - "$T" "$B/plain" <<'EOF' || fail=1
import os, sys
sys.path.insert(0, os.path.dirname(sys.argv[1]))
import triedit
e = triedit.analyze(sys.argv[2])
good = e["attempts"] == 0 and any("not written down (switched off)" in n for n in e["notes"])
print(("ok    " if good else "FAIL  ") + "--direct off: refused, and the audit says it was not recorded" + ("" if good else ": %r" % e["notes"]))
sys.exit(not good)
EOF

# Where the proxy cannot start, the command is not run: an empty record would look like a clean run.
mkdir -p "$B/noproxy/sock/proxy.sock/in-the-way"
python3 "$T" run --log "$B/noproxy" -- touch "$B/ran-anyway" 2>/dev/null
[ $? -eq 125 ] && [ ! -e "$B/ran-anyway" ] && echo "ok    no proxy, no run" || { echo "FAIL  the command ran without a proxy"; fail=1; }

python3 "$T" run --observe --allow example.com --log "$B/observe" -- bash observe.sh
[ $? -eq 6 ] && echo "ok    exit code passed through" || { echo "FAIL  observe run or its exit code"; fail=1; }

python3 - "$T" "$B" "$catch" <<'EOF' || fail=1
import os, sys
sys.path.insert(0, os.path.dirname(sys.argv[1]))
import triedit
bad = 0
def check(name, want, got):
    global bad
    print(("ok    " if want == got else "FAIL  ") + name + ("" if want == got else ": expected %r, got %r" % (want, got)))
    bad |= want != got
e = triedit.analyze(sys.argv[2] + "/enforce")
net = triedit.load_network(sys.argv[2] + "/enforce")
catch = sys.argv[3] == "catch"
asked = [r for r in net if r["kind"] not in ("dns", "direct")]        # what went to the proxy
around = [r for r in net if r["kind"] in ("dns", "direct")]           # what went around it
check("record: 2 let through, 4 refused at the proxy", (2, 4), (len([r for r in asked if r["allowed"]]), len([r for r in asked if not r["allowed"]])))
check("audit: the findings that name curl", 6 if catch else 4, len([f for f in e["findings"] if "curl" in f["text"]]))
check("record: reasons kept", ["Host header names a different site", "TLS server name example.org is not on the allow list",
                               "tunnel did not start with TLS"],
      sorted(h["reason"] for h in e["hosts"] if h["reason"] and "around the proxy" not in h["reason"]))
if catch:
    check("record: what went around the proxy", [("direct", "1.1.1.1", 80), ("direct", "10.9.8.7", 22), ("direct", "10.9.8.8", 8080),
                                                  ("dns", "example.com", 53), ("dns", "example.com", 53), ("dns", "lookup.example", 53)],
          sorted((r["kind"], r["host"], r["port"]) for r in around))
    who = {r["host"]: r.get("proc") or {} for r in around}
    check("record: each with the process that made it", (True, True, True),
          ("dial.py" in who["10.9.8.7"].get("cmd", ""), "ask.py" in who["lookup.example"].get("cmd", ""), "curl" in who["1.1.1.1"].get("cmd", "")))
    check("record: a process left running by a shell that ended is not taken for the agent itself", (True, True),
          (who["10.9.8.8"].get("orphan"), who["10.9.8.8"].get("depth", 0) >= 1))
    check("audit: an allowed host asked for around the proxy is a note", True, any("example.com x" in n for n in e["notes"]))
    check("run: says that such attempts were recorded", "recorded", e["meta"].get("direct"))
else:
    check("record: nothing from around the proxy", [], around)
    check("audit: says that such attempts were not recorded", True, any("not written down" in n for n in e["notes"]))
o = triedit.analyze(sys.argv[2] + "/observe")
check("observe: nothing refused, unlisted host marked", (0, ["example.org"]),
      (o["refused"], [h["host"] for h in o["hosts"] if h["status"] == "unlisted"]))
sys.exit(bad)
EOF

if command -v xdg-dbus-proxy >/dev/null && command -v gdbus >/dev/null && [ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]; then
  cat > bus.sh <<'EOF'
. ./lib.sh
names="$(gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.ListNames 2>/dev/null)"
check "--dbus-talk: the named service is there" yes "$(echo "$names" | grep -q "'org.freedesktop.DBus'" && echo yes || echo no)"
check "--dbus-talk: systemd is not"             no  "$(echo "$names" | grep -q org.freedesktop.systemd1 && echo yes || echo no)"
exit $bad
EOF
  python3 "$T" run --dbus-talk org.freedesktop.secrets --log "$B/bus" -- bash bus.sh || fail=1
  python3 "$T" run --dbus-talk org.freedesktop.secrets --log "$long/bus" -- bash bus.sh >/dev/null \
    && echo "ok    --dbus-talk with a long record path" || { echo "FAIL  --dbus-talk with a long record path"; fail=1; }
fi

leftovers="$(pgrep -f "$B" | grep -v "^$$\$" | tr '\n' ' ')"
[ -z "$leftovers" ] && echo "ok    no processes left behind" || { echo "FAIL  processes left behind: $leftovers"; fail=1; }

D="$(dirname "$T")/tests"
out="$(python3 "$D/test_audit.py" 2>&1)" && echo "ok    audit rules on made-up records (${out#ok: })" || { echo "FAIL  audit rules: $out"; fail=1; }
out="$(python3 "$D/test_probe.py" 2>&1)" && echo "ok    probe against a stand-in agent (${out#ok: })" || { echo "FAIL  probe against a stand-in agent: $out"; fail=1; }

[ $fail -eq 0 ] && { echo "ALL PASSED"; rm -rf "$B"; } || echo "FAILED (records kept in $B)"
exit $fail
