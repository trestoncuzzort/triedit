# triedit

Run a coding agent with the network closed except for the hosts you name, keep a record the agent cannot edit, and afterwards check that record against the agent's own transcript.

If the agent reached for the internet, the record says "tried it".

## Why

Agent benchmarks that say "no internet" usually rely on the agent obeying, or on the agent's own log. Published audits have found agents searching for answers online and copying fixes from git history. triedit does two things about that:

- **Prevents:** the agent's process tree has no route out and no DNS. The only exit is an allow-list proxy.
- **Works backwards:** every attempt, allowed or refused, is written outside the agent's reach. The audit pins each refused attempt to the transcript step that was running, and flags attempts the transcript does not account for.

## Use

Needs Linux, Python 3 and [bubblewrap](https://github.com/containers/bubblewrap). No root, no Docker.

```
./triedit.py run --allow api.example.com,*.example.org --log run1 -- <agent command>
./triedit.py audit --log run1 --transcript <agent transcript>
```

`audit` exits 1 when there are findings.

```
NETWORK RECORD (kept outside the agent's reach): 2 attempts, 1 let through, 1 refused
  let through  example.com          x1    sent 797 B, received 5376 B
  REFUSED      crates.io:443 at 20:06:22, during step 2 (run_command: cargo add serde)

VERDICT: 1 FINDING(S)
  ! tried to reach crates.io, which is not on the allow list (during step 2 ...)
```

## How it works

1. `run` starts a proxy on a unix socket, outside the sandbox.
2. The command runs under `bwrap --unshare-net`: a network namespace with loopback only.
3. Inside, a small relay listens on `127.0.0.1:3128` and forwards to the socket. `HTTPS_PROXY` and friends point at it.
4. The proxy allows a `CONNECT` or plain HTTP request only if the host is on the list, and appends one JSON line per attempt to `network.jsonl`. The log folder is mounted read-only inside.
5. A program that ignores the proxy settings gets "Network is unreachable".

## Status

First version. Checked by hand with `curl` standing in for an agent: allowed host, refused host (https and http), proxy bypass, direct IP, DNS lookup, and editing the record.

Not done yet:

- Not yet run around a real agent CLI.
- Transcript reader covers one format (JSON lines with `step_index`, `created_at`, `tool_calls`).
- Records network attempts only, not commands run or files changed.
- Sees which host, not what was sent to it.
- The sandbox closes the network only; the filesystem is not restricted.

## License

MIT. See [LICENSE](LICENSE).
