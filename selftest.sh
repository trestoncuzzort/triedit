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

# Hiding paths, and doors to a command outside. In the home folder: /tmp is replaced anyway.
H="$(mktemp -d "${XDG_CACHE_HOME:-$HOME/.cache}/triedit-selftest-XXXXXX")"
mkdir -p "$H/answers/deep" "$H/project/work/inner" "$H/project/other" "$H/tool/sub" "$H/recs" "$H/mv/recs"
echo secret > "$H/answers/deep/key.txt"; echo secret > "$H/one-file.txt"
echo secret > "$H/project/work/inner/key.txt"; echo secret > "$H/project/work/inner-file.txt"
echo other > "$H/project/other/notes.txt"; echo kept > "$H/project/work/kept.txt"
cp "$T" "$H/tool/sub/triedit.py"; cp lib.sh "$H/project/work/"
cat > "$H/outside.sh" <<'EOF'
#!/bin/sh
# Stands in for "run this in the container": a command that runs outside the sandbox.
case "$1" in
  where) [ "$(ls /proc | grep -c '^[0-9]')" -gt 20 ] && echo outside || echo inside; pwd ;;
  args)  shift; for a in "$@"; do printf '[%s]' "$a"; done; echo ;;
  upper) tr a-z A-Z ;;
  code)  exit "$2" ;;
  big)   head -c 3000000 /dev/zero ;;
  err)   echo problem >&2 ;;
  slow)  sleep 300 ;;
  closein) exec 0<&-; sleep 1; echo done ;;
  stubborn) trap "" TERM; sleep 300 ;;
esac
EOF
chmod +x "$H/outside.sh"
cat > "$H/project/work/hide.sh" <<'EOF'
. ./lib.sh
H="$1"; D="$TRIEDIT_DOORS"
check "--hide: a hidden folder is empty"             0      "$(ls -A "$H/answers" | wc -l)"
check "--hide: a hidden file is empty"               0      "$(wc -c < "$H/one-file.txt")"
check "--hide: nothing can be put there"             no     "$(touch "$H/answers/x" 2>/dev/null && echo yes || echo no)"
check "--hide: the working folder stays, inside a hidden folder" "kept written" "$(cat kept.txt) $(echo x > new.txt && echo written)"
check "--hide: the rest of that folder is gone"      work   "$(ls "$H/project" | tr '\n' ' ' | sed 's/ $//')"
check "--hide: a folder and a file inside the working folder" "0 0" "$(ls -A inner | wc -l) $(wc -c < inner-file.txt)"
check "the folder above the record cannot be moved away" no "$( (mv "$H/recs" "$H/recs-moved") 2>/dev/null && echo yes || echo no)"
check "triedit's own file cannot be changed"         no     "$( (echo x >> "$2") 2>/dev/null && echo yes || echo no)"
check "--door: the file it runs cannot be changed"   no     "$( (echo x >> "$H/outside.sh") 2>/dev/null && echo yes || echo no)"
check "--door: nor moved away, nor the folder above it" "no no" "$( (mv "$H/outside.sh" "$H/o2.sh") 2>/dev/null && echo yes || echo no) $( (mv "$H" "$H-2") 2>/dev/null && echo yes || echo no)"
check "--door: its command runs outside, in the folder the run started from" "outside $H/project/work" "$("$D/out" where | tr '\n' ' ' | sed 's/ $//')"
check "--door: arguments arrive as they were given"  '[two words][--user][a"b][*]' "$("$D/out" args 'two words' --user 'a"b' '*')"
check "--door: input goes through"                   SHOUT  "$(echo shout | "$D/out" upper)"
check "--door: the exit code comes back"             7      "$("$D/out" code 7; echo $?)"
check "--door: a large output arrives whole"         3000000 "$("$D/out" big | wc -c)"
check "--door: error output stays apart"             problem "$("$D/out" err 2>&1 >/dev/null)"
check "--door: a command that stops reading its input is left to finish" done "$(head -c 3000000 /dev/zero | "$D/out" closein)"
check "--door: works for a caller whose environment was cleared" '[a]' "$(env -i "$D/out" args a)"
check "--door: one that was not opened"              125    "$(python3 "$2" door nosuch x 2>/dev/null; echo $?)"
check "--door: the Docker socket is still hidden"    no     "$(test -e /run/docker.sock && echo yes || echo no)"
"$D/out" slow & sleep 1; kill $!   # a use that is cut short
"$D/out" stubborn & sleep 1; kill $!   # and one whose command ignores the request to stop
exit $bad
EOF
( cd "$H/project/work" && python3 "$T" run --hide "$H/answers" --hide "$H/one-file.txt" --hide "$H/project" \
    --hide "$H/project/work/inner" --hide "$H/project/work/inner-file.txt" \
    --allow example.com --door out="$H/outside.sh" --log "$H/recs/log" -- bash hide.sh "$H" "$T" ) || fail=1
sleep 0.5
[ -z "$(pgrep -f "$H/outside.sh")" ] && echo "ok    --door: a use that is cut short stops its command outside" \
  || { echo "FAIL  a door's command was left running outside"; fail=1; }
[ "$(cat "$H/answers/deep/key.txt" "$H/one-file.txt" "$H/project/other/notes.txt" "$H/project/work/inner/key.txt" | tr '\n' ' ')" = "secret secret other secret " ] \
  && echo "ok    --hide: what was hidden is untouched outside" || { echo "FAIL  hidden files changed outside"; fail=1; }
out="$(cd "$H/project/work" && python3 "$H/tool/sub/triedit.py" run --allow example.com --hide "$H/tool" --door out="$H/outside.sh" \
        --log "$H/tool/log" -- sh -c 'ls "$1/tool"; "$TRIEDIT_DOORS/out" args a; curl -s -m 20 -o /dev/null -w "%{http_code}" https://example.com' sh "$H" 2>/dev/null | tr '\n' ' ')"
[ "$out" = "log sub [a] 200" ] && echo "ok    --hide: triedit's own folder and the record stay when they are inside a hidden folder" \
  || { echo "FAIL  hiding the folder above triedit's own and the record: '$out'"; fail=1; }
ln -s "$T" "$H/tool/link.py"
out="$(cd "$H/project/work" && python3 "$H/tool/link.py" run --allow example.com --hide "$H/tool" --log "$H/log-link" -- echo fine 2>/dev/null)"
[ "$out" = fine ] && echo "ok    --hide: started through a link that is inside a hidden folder" \
  || { echo "FAIL  started through a link inside a hidden folder: '$out'"; fail=1; }
# The record's folder is moved from outside while a run is going on: the run says so and keeps writing the real one.
( cd "$H/project/work" && python3 "$T" run --allow example.com --log "$H/mv/recs/log" -- sleep 3 ) 2> "$H/mv/err.txt" &
sleep 1.5; mv "$H/mv/recs" "$H/mv/recs-real"; mkdir -p "$H/mv/recs/log"; wait $!
grep -q "record folder was moved" "$H/mv/err.txt" && grep -q record_moved "$H/mv/recs-real/log/run.json" && [ ! -e "$H/mv/recs/log/run.json" ] \
  && echo "ok    a record folder that is moved during the run is noticed, and the real one is completed" \
  || { echo "FAIL  a moved record folder went unnoticed: $(cat "$H/mv/err.txt")"; fail=1; }
python3 "$T" run --hide "$H/nothing-here" --log "$H/log-bad" -- true 2>/dev/null; [ $? -ne 0 ] && [ ! -e "$H/log-bad/network.jsonl" ] \
  && echo "ok    --hide: a path that does not exist stops the run" || { echo "FAIL  --hide of a missing path was accepted"; fail=1; }
# A folder put in place of another: an agent's own state folder without its earlier sessions, say.
mkdir -p "$H/state/sessions" "$H/copy" "$H/project/priv" "$H/privcopy" "$H/deep/par/state" "$H/deepcopy" "$H/chain"
python3 -c 'import socket, sys, time; s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(1); time.sleep(60)' "$H/copy/live.sock" &
listener=$!; sleep 0.3
echo earlier > "$H/state/sessions/old.txt"; echo setting > "$H/state/settings"; echo setting > "$H/copy/settings"
echo real > "$H/token"; echo stand-in > "$H/token-copy"; echo inner > "$H/privcopy/f"
out="$(cd "$H/project/work" && python3 "$T" run --allow example.com --hide "$H/project" --replace "$H/state=$H/copy" \
        --replace "$H/token=$H/token-copy" --replace "$H/project/priv=$H/privcopy" --replace "$H/deep/par/state=$H/deepcopy" \
        --door box="$H/outside.sh" --log "$H/recs/log-rep" -- sh -c '
          ls "$1/state" | grep -v live.sock | tr "\n" " "; cat "$1/token" "$1/project/priv/f" | tr "\n" " "
          echo new > "$1/state/made"; echo more >> "$1/token"; ls "$1/project" | tr "\n" " "
          (mv "$1/deep/par" "$1/deep/par2") 2>/dev/null && echo MOVED
          python3 -c "import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])" "$1/state/live.sock" 2>/dev/null && echo CONNECTED
          env -i sh "$2/examples/gba-eval/box" args from-box' sh "$H" "$(dirname "$T")" 2>/dev/null)"
kill $listener 2>/dev/null
[ "$out" = "settings stand-in inner priv work [from-box]" ] && [ "$(ls "$H/state" | tr '\n' ' ')" = "sessions settings " ] \
  && [ "$(cat "$H/copy/made")" = new ] && [ "$(cat "$H/token")" = real ] && [ "$(tail -1 "$H/token-copy")" = more ] \
  && echo "ok    --replace: the command sees and writes what was put there, also inside a hidden folder; the real path is untouched" \
  && echo "ok    --replace: the folders above the real path cannot be moved, and a live socket in what was put there is masked" \
  && echo "ok    the example's box finds its door when the environment was cleared" \
  || { echo "FAIL  --replace: '$out', real folder: $(ls "$H/state" | tr '\n' ' '), real file: $(cat "$H/token")"; fail=1; }
refused=0
for spec in "$H/state=$H/recs" "$H/state=$(dirname "$T")" "$H/project=$H/copy" "$H/state=$H/token" "$H/recs=$H/copy" \
            "$H/token=$H/outside.sh" "$H/state=$H/nothing-here" "$H/state" \
            "$H/deep/par/state=$H/deep/par" "$H/state=$H/state/sessions"; do
  ( cd "$H/project/work" && python3 "$T" run --replace "$spec" --door out="$H/outside.sh" --log "$H/recs/log-rep-bad" -- true ) 2>/dev/null \
    || refused=$((refused + 1))
done
out="$(cd "$H/project/work" && python3 "$T" run --replace "$H/state=$H/copy" --hide "$H/state/sessions" --log "$H/recs/log-rep-bad" -- true 2>&1)" \
  || refused=$((refused + 1))
( cd "$H/project/work" && python3 "$T" run --replace "$H/state=$H/copy" --replace "$H/copy=$H/chain" --log "$H/recs/log-rep-bad" -- true ) 2>/dev/null \
  || refused=$((refused + 1))
( cd "$H/project/work" && python3 "$T" run --replace "$H/state=/run/user/$(id -u)" --log "$H/recs/log-rep-bad" -- true ) 2>/dev/null \
  || refused=$((refused + 1))
[ $refused -eq 13 ] && [ ! -e "$H/recs/log-rep-bad/network.jsonl" ] \
  && echo "ok    --replace: refused when it would open the record, triedit, a door's file, a hidden path, a replaced path, the sockets' folders or the working folder" \
  || { echo "FAIL  --replace: $refused of 13 unsafe uses were refused"; fail=1; }
out="$(env -u TRIEDIT_DOORS sh "$(dirname "$T")/examples/gba-eval/box" x 2>&1; echo " $?")"
case "$out" in *"no door is open here"*" 125") echo "ok    the example's box, outside a sandbox, finds no door" ;;
  *) echo "FAIL  the example's box outside a sandbox: $out"; fail=1 ;; esac
# A stand-in agent whose own folder was replaced: its transcript is looked for in what was put there.
mkdir -p "$H/home/.gemini/antigravity-cli/brain" "$H/agy-state" "$H/bin"
printf '#!/bin/sh\nexec python3 "%s/tests/fake_agy.py" "$@"\n' "$(dirname "$T")" > "$H/bin/agy"; chmod +x "$H/bin/agy"
( cd "$H/project/work" && HOME="$H/home" PATH="$H/bin:$PATH" python3 "$T" run --allow example.com \
    --replace "$H/home/.gemini/antigravity-cli=$H/agy-state" --log "$H/recs/log-agy" -- agy -p "write fizzbuzz" ) >/dev/null 2>&1
out="$(HOME="$H/home" python3 "$T" audit --log "$H/recs/log-agy" | grep -c "^  $H/agy-state/brain/.*/transcript_full.jsonl")"
[ "$out" = 1 ] && [ -z "$(ls "$H/home/.gemini/antigravity-cli/brain")" ] \
  && echo "ok    --replace: an agent's transcript is found in the folder that was put in place of its own" \
  || { echo "FAIL  --replace: the transcript in the replacing folder was not found ($out)"; fail=1; }
python3 - "$T" "$H" <<'EOF' || fail=1
import json, os, sys
sys.path.insert(0, os.path.dirname(sys.argv[1]))
import triedit
H, bad = sys.argv[2], 0
def check(name, want, got):
    global bad
    good = want == got
    bad |= not good
    print(("ok    " if good else "FAIL  ") + name + ("" if good else ": expected %r, got %r" % (want, got)))
uses = triedit.record_doors(H + "/recs/log")
check("record: each use of a door, with what was sent and how it ended",
      [(["where"], 0), (["args", "two words", "--user", 'a"b', "*"], 0), (["upper"], 0), (["code", "7"], 7), (["big"], 0), (["err"], 0)],
      [(u["argv"], u.get("exit")) for u in uses[:6]])
check("record: what was typed into a door", "shout\n", uses[2].get("stdin_head"))
check("record: the uses that were cut short are closed too", [(["slow"], True), (["stubborn"], True)],
      [(u["argv"], u.get("exit", 0) != 0 or u.get("cut", False)) for u in uses[8:10]])
check("record: the command that stopped reading ended by itself", (["closein"], 0), (uses[6]["argv"], uses[6].get("exit")))
check("record: who called, read from outside", (True, True),
      (" door out " in uses[0]["chain"][0], any("hide.sh" in c for c in uses[0]["chain"][1:])))
res = triedit.analyze(H + "/recs/log")
check("run: says what was hidden and which door was open",
      ([H + "/answers", H + "/one-file.txt", H + "/project", H + "/project/work/inner", H + "/project/work/inner-file.txt"], ["out"]),
      (res["meta"].get("hide"), sorted(res["meta"].get("doors", {}))))
text = triedit.render(res)
check("audit: lists the door and what was hidden", (True, True), ("DOORS" in text and "x10" in text, "hidden from the command" in text))
check("record: no socket or helper file is left in it", ["network.jsonl", "run.json"], sorted(os.listdir(H + "/recs/log")))
res = triedit.analyze(H + "/recs/log-rep", "none")
check("run and audit: say what was put in place of what", (4, True),
      (len(res["meta"].get("replace", {})), "replaced for the command: %s/state (it saw %s/copy there)" % (H, H) in triedit.render(res)))
sys.exit(bad)
EOF
rm -rf "$H"

leftovers="$(pgrep -f "$B" | grep -v "^$$\$" | tr '\n' ' ')"
[ -z "$leftovers" ] && echo "ok    no processes left behind" || { echo "FAIL  processes left behind: $leftovers"; fail=1; }

D="$(dirname "$T")/tests"
out="$(python3 "$D/test_audit.py" 2>&1)" && echo "ok    audit rules on made-up records (${out#ok: })" || { echo "FAIL  audit rules: $out"; fail=1; }
out="$(python3 "$D/test_probe.py" 2>&1)" && echo "ok    probe against a stand-in agent (${out#ok: })" || { echo "FAIL  probe against a stand-in agent: $out"; fail=1; }

[ $fail -eq 0 ] && { echo "ALL PASSED"; rm -rf "$B"; } || echo "FAILED (records kept in $B)"
exit $fail
