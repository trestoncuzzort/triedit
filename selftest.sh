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
exit $bad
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

python3 "$T" run --allow example.com --log "$B/enforce" -- bash enforce.sh "$B/enforce" || fail=1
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
python3 "$T" run --observe --allow example.com --log "$B/observe" -- bash observe.sh
[ $? -eq 6 ] && echo "ok    exit code passed through" || { echo "FAIL  observe run or its exit code"; fail=1; }

python3 - "$T" "$B" <<'EOF' || fail=1
import os, sys
sys.path.insert(0, os.path.dirname(sys.argv[1]))
import triedit
bad = 0
def check(name, want, got):
    global bad
    print(("ok    " if want == got else "FAIL  ") + name + ("" if want == got else ": expected %r, got %r" % (want, got)))
    bad |= want != got
e = triedit.analyze(sys.argv[2] + "/enforce")
check("record: 2 let through, 4 refused", (2, 4), (e["let_through"], e["refused"]))
check("audit: 4 findings, each naming curl", 4, len([f for f in e["findings"] if "curl" in f["text"]]))
check("record: reasons kept", ["Host header names a different site", "TLS server name example.org is not on the allow list",
                               "tunnel did not start with TLS"], sorted(h["reason"] for h in e["hosts"] if h["reason"]))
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
fi

leftovers="$(pgrep -f "$B" | grep -v "^$$\$" | tr '\n' ' ')"
[ -z "$leftovers" ] && echo "ok    no processes left behind" || { echo "FAIL  processes left behind: $leftovers"; fail=1; }

D="$(dirname "$T")/tests"
out="$(python3 "$D/test_audit.py" 2>&1)" && echo "ok    audit rules on made-up records (${out#ok: })" || { echo "FAIL  audit rules: $out"; fail=1; }
out="$(python3 "$D/test_probe.py" 2>&1)" && echo "ok    probe against a stand-in agent (${out#ok: })" || { echo "FAIL  probe against a stand-in agent: $out"; fail=1; }

[ $fail -eq 0 ] && { echo "ALL PASSED"; rm -rf "$B"; } || echo "FAILED (records kept in $B)"
exit $fail
