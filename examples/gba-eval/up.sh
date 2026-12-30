#!/bin/bash
# Makes a new task folder from the task image and starts the two containers on it.
#   GBA_EVAL_DIR=~/gba-eval GBA_TASK_DIR=~/gba-task ./up.sh
# Needs the quickstart's images (gba-eval/quickstart: docker compose build).
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
: "${GBA_EVAL_DIR:?the clone of github.com/mechanize-work/gba-eval}" "${GBA_TASK_DIR:?the task folder to make on the host}"
d() { if [ -w /var/run/docker.sock ]; then "$@"; else sg docker -c "$(printf '%q ' "$@")"; fi; }
if [ ! -e "$GBA_TASK_DIR/TASK.md" ]; then
  mkdir -p "$GBA_TASK_DIR"
  d docker run --rm --entrypoint tar gba-eval-task:latest -C /task -cf - . | tar -C "$GBA_TASK_DIR" -xf -
  cp "$here/box" "$GBA_TASK_DIR/box"
  chmod +x "$GBA_TASK_DIR/box"
fi
export GBA_TASK_DIR
d docker compose -p gba-contained --project-directory "$GBA_EVAL_DIR/quickstart" \
  -f "$GBA_EVAL_DIR/quickstart/docker-compose.yml" -f "$here/docker-compose.contained.yml" up -d
