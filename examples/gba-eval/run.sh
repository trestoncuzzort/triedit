#!/bin/bash
# Starts an agent on the GBA Eval task with "no internet" enforced and recorded.
#   GBA_EVAL_DIR=~/gba-eval GBA_TASK_DIR=~/gba-task ALLOW=api.example.com ./run.sh AGENT [ARGS...]
#
#   ALLOW  the hosts the agent needs to reach its model, with commas between them
#   HIDE   more paths to hide, one per line (an earlier run, other emulators on the disk);
#          the clone of gba-eval is always hidden: it holds the reference emulator's source
#   LOG    where the record goes (default: ~/triedit-runs/gba-DATE-TIME)
#   OPTS   more options for triedit run, for example: --dbus-talk org.freedesktop.secrets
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
cd "$GBA_TASK_DIR"
echo "record: $log" >&2
# shellcheck disable=SC2086
exec "$here/../../triedit.py" run --allow "$ALLOW" "${hide[@]}" --door "box=$here/in-container.sh" --log "$log" ${OPTS:-} -- "$@"
