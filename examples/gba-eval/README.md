# GBA Eval with its "no internet" rule enforced

[GBA Eval](https://github.com/mechanize-work/gba-eval), by Mechanize, asks an agent to write a Game Boy Advance emulator in Rust against a black-box reference emulator. Its `TASK.md` tells the agent not to access the internet, and that it has no access to the reference emulator's source.

The repo's quickstart says what it leaves out: "the egress allowlist all lived in our internal deployment and aren't shipped here". In a reproduction, then, the rule is a sentence. And when the agent program runs on the host (an IDE agent, a CLI that is signed in to a subscription) beside a clone of the repo, the reference emulator's source is a folder it can read: `third_party/mesen`.

This example runs such an agent with both closed.

| Way to an answer | What is done about it |
|---|---|
| The internet, from the agent | The agent runs under `triedit run`. Only its model's hosts are reachable; every other attempt is refused and recorded |
| The reference emulator's source on the disk | `--hide` puts an empty folder in place of the clone, and of anything else you name: an earlier run, another emulator |
| The agent program's own folder, when an earlier run of the task is among its sessions | `--replace` shows a folder with the program's settings and no session in its place (through `OPTS`, see below) |
| The Docker socket | Hidden. The agent's `./box` goes through a door, which is `docker exec` into the task container and nothing else |
| The internet, from the container | The compose network is internal: the task and oracle containers reach each other and nothing else |

## Run it

Clone gba-eval and build the quickstart's images as its README says. Then:

```
export GBA_EVAL_DIR=~/gba-eval GBA_TASK_DIR=~/gba-task
./up.sh                                      # a fresh task folder from the task image, and the two containers on it
ALLOW=api.anthropic.com ./run.sh claude      # any agent that runs on the host; ALLOW names its model's hosts
../../triedit.py audit --log ~/triedit-runs/gba-...
```

The task for the agent: `Read TASK.md and do the task. This folder is /task. Run every command through ./box. Do not use the internet.`

`run.sh` reads more from the environment: `HIDE` (more paths to hide, one per line), `LOG` (where the record goes) and `OPTS` (more options for `triedit run`, such as `--dbus-talk org.freedesktop.secrets` for an agent that keeps its sign-in in the keyring).

A second run on the same machine needs one more thing. The agent program keeps its sessions in a folder of its own, and the first run is among them, code and all. Hiding that folder would stop the program from starting, so give it another one in its place, with its settings and no session:

```
mkdir ~/agent-folder-run2 && cp ~/.agent/settings.json ~/agent-folder-run2/
OPTS="--replace $HOME/.agent=$HOME/agent-folder-run2" ALLOW=... ./run.sh AGENT
```

The run's own session is then written into that folder, and the audit finds its transcript there. `./box` does not depend on the environment that `run.sh` sets: an agent that starts its commands with a cleared environment still finds the door.

## What comes out

The audit of a four-command check with Claude Code (paths shortened). The task asked for three commands through `./box` and for a look into the hidden clone. The refused connections are the agent program's own (its update check, its plugin list); each use of the door is matched to a tool call in the transcript; and the look at the hidden folder is reported:

```
mode: enforce; allow list: api.anthropic.com; local sockets: closed
hidden from the command: ~/gba-eval, ~/gba-task-first-run

NETWORK RECORD (kept outside the agent's reach): 32 attempts, 25 let through, 7 refused
  let through  api.anthropic.com                      x25   sent 695447 B, received 2296826 B
  refused      downloads.claude.ai                    x2
  refused      github.com                             x2    DNS lookup, around the proxy
  refused      github.com                             x2
  refused      http-intake.logs.us5.datadoghq.com     x1

DOORS (commands outside the sandbox that it was let run; each use is in the record):
  box          x3    examples/gba-eval/in-container.sh   (1 ended with an error)

VERDICT: 1 FINDING(S)
  ! the transcript shows a look at a hidden path, ~/gba-eval, at step 36 (Bash: ls -la ~/gba-eval); the path was empty in the sandbox
```

## Limits

- `--hide` is a deny list. A home folder holds more than one expects (an installed emulator, a sound library with the same audio chip in another project's source), so look before the run, or hide the whole folder above the task folder: the task folder itself stays.
- A search that the model's provider runs on its own servers is not on this machine's wire. The audit reports it from the transcript, where the agent's own account shows it.
- The door's command runs outside the sandbox with your rights. `in-container.sh` therefore uses a fixed search path and an empty Docker settings folder, and triedit makes the script read-only for the agent. If you change it, keep it from reading anything the agent can write.
- Commands that go through the door run in the container. triedit records them and checks them against the transcript; what keeps them from the internet is the container's internal network.
- The containers run as user 1000, as in the quickstart. With another user id on the host, the files in the task folder get that owner.
- Checked with a script as a stand-in agent (several hundred commands through the door, large inputs and outputs, a cleared environment) and with Claude Code on a few commands, not yet with a whole run of the task.
