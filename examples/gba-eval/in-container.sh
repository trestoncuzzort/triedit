#!/bin/bash
# What the door runs, outside the sandbox: one command in the task container, and nothing else.
# The search path is fixed and the Docker settings folder is an empty one that the agent cannot
# write to, so nothing the agent can change decides what runs here.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export DOCKER_CONFIG="${GBA_DOCKER_CONFIG:?start the agent with run.sh}"
[ $# -gt 0 ] || { echo "box: give a command, for example: ./box cargo build" >&2; exit 2; }
d() { if [ -w /var/run/docker.sock ]; then "$@"; else sg docker -c "$(printf '%q ' "$@")"; fi; }
# In the container the command gets a process group of its own, and a file there holds its number.
# When the agent gives a command up, the door stops this script, and the script stops that group.
# Stopping `docker exec` alone would leave a silent endless loop running in the container.
mark="/tmp/box.$$.$RANDOM"
stop() {
  d docker exec gba-contained-task sh -c 'kill -KILL -- "-$(cat "$1")" 2>/dev/null; rm -f "$1"' sh "$mark" >/dev/null 2>&1 </dev/null
}
trap 'stop; exit 143' TERM INT HUP
d docker exec -i -w /task gba-contained-task setsid -w sh -c 'echo $$ > "$0"; "$@"; code=$?; rm -f "$0"; exit $code' "$mark" "$@" <&0 &
wait $!
