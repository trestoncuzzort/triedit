#!/bin/bash
# The door's command. It runs its arguments in the task container and does nothing else:
# what follows the container's name is the command to run there, never an option to Docker.
# It runs outside the sandbox, so it takes nothing from a place the agent can write: the
# search path is fixed, and Docker's settings folder is an empty one inside the record.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export DOCKER_CONFIG="${GBA_DOCKER_CONFIG:?start the agent with run.sh}"
run=(docker exec -i -w /task gba-contained-task "$@")
if [ -w /var/run/docker.sock ]; then exec "${run[@]}"; fi
exec sg docker -c "$(printf '%q ' "${run[@]}")"  # a login session older than the user's docker group
