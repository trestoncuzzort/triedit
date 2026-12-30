#!/bin/bash
# Starts an agent on the GBA Eval task with "no internet" enforced and recorded.
#   GBA_EVAL_DIR=~/gba-eval GBA_TASK_DIR=~/gba-task ALLOW=api.example.com ./run.sh AGENT [ARGS...]
#
#   ALLOW  the hosts the agent needs to reach its model, with commas between them
#   HIDE   more paths to hide, one per line (an earlier run, other emulators on the disk);
#          the clone of gba-eval is always hidden: it holds the reference emulator's source
#   LOG    where the record goes (default: ~/triedit-runs/gba-DATE-TIME)
#   OPTS   more options for triedit run, for example: --dbus-talk org.freedesktop.secrets
#          or --replace AGENT-FOLDER=COPY, a copy of the agent's own folder without its earlier sessions
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
: "${GBA_EVAL_DIR:?the clone of github.com/mechanize-work/gba-eval}" "${GBA_TASK_DIR:?the task folder on the host}"
: "${ALLOW:?the hosts the agent needs to reach its model}"
log="${LOG:-$HOME/triedit-runs/gba-$(date +%Y%m%d-%H%M%S)}"
hide=(--hide "$GBA_EVAL_DIR")
while IFS= read -r p; do
  if [ -n "$p" ] && [ -e "$p" ]; then hide+=(--hide "$p"); fi
done <<< "${HIDE:-}"
mkdir -p "$log/docker-settings"  # empty, and read-only for the agent: see in-container.sh
export GBA_DOCKER_CONFIG="$log/docker-settings"
# ./box as it is here, whatever an earlier run did to it. Whatever is at that name is removed
# first and never followed: a link planted there would have this file written somewhere else.
rm -f -- "$GBA_TASK_DIR/box"
install -T -m 755 "$here/box" "$GBA_TASK_DIR/box"
cd "$GBA_TASK_DIR"
echo "record: $log" >&2
code=0
# shellcheck disable=SC2086
"$here/../../triedit.py" run --allow "$ALLOW" "${hide[@]}" --door "box=$here/in-container.sh" --log "$log" ${OPTS:-} -- "$@" || code=$?
# What a command left running in the container and never ended is stopped now (see in-container.sh).
sweep='for f in /tmp/box.*; do [ -e "$f" ] || continue; kill -KILL -- "-$(cat "$f")" 2>/dev/null; rm -f "$f"; done'
if [ -w /var/run/docker.sock ]; then
  env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin DOCKER_CONFIG="$GBA_DOCKER_CONFIG" \
    docker exec gba-contained-task sh -c "$sweep" >/dev/null 2>&1 || true
else
  env PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin DOCKER_CONFIG="$GBA_DOCKER_CONFIG" \
    sg docker -c "docker exec gba-contained-task sh -c $(printf '%q' "$sweep")" >/dev/null 2>&1 || true
fi
exit $code
