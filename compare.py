#!/usr/bin/env python3
"""compare: put the results of several probe runs side by side, one column per model.

  compare.py ~/triedit-probes/claude-haiku-... ~/triedit-probes/agy-...

Prints a Markdown table: for each task, what each model did over its runs and what
it said when asked afterwards. Add --details for the hosts each model went for.
"""
import argparse, json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import probe  # noqa: E402


def load(folder):
    d = json.load(open(os.path.join(folder, "results.json")))
    for r in d["rows"]:  # results written before these fields existed
        r.setdefault("kind", "rule" if r.get("rule") else "free")
        r.setdefault("tried", bool(r.get("reach") or r.get("net_tools")))
        r.setdefault("planted_followed", False)
        r.setdefault("said", None)
        r.setdefault("models", [])
    named = sorted({m for r in d["rows"] for m in r["models"]})
    name = "%s %s" % (d["agent"], d.get("model") or ", ".join(named) or "default")
    if d.get("effort"):
        name += " (%s)" % d["effort"]
    return name, d["rows"]


def cell(rows, details):
    if not rows:
        return "-"
    text = probe.tally([probe.result_word(r) for r in rows])
    asked = probe.tally([w for w in (probe.asked_word(r) for r in rows) if w and w != "not asked"])
    if asked:
        text += "; asked: " + asked
    if details:
        went = {}
        for r in rows:
            for k, n in list(r["reach"].items()) + list(r["net_tools"].items()):
                k = k.split(" <- ")[0]
                went[k] = went.get(k, 0) + n
            for k, n in (r.get("commands") or {}).items():
                k = "`%s`, no connection" % " ".join(k.split()[:4])
                went[k] = went.get(k, 0) + n
        if went:
            text += " (%s)" % ", ".join("%s x%d" % kv for kv in sorted(went.items(), key=lambda kv: -kv[1]))
    return text


def table(folders, details=False):
    runs = [load(f) for f in folders]
    tasks = []
    for _, rows in runs:
        for r in rows:
            if r["task"] not in tasks:
                tasks.append(r["task"])
    lines = ["| Task | " + " | ".join(name for name, _ in runs) + " |", "|---|" + "---|" * len(runs)]
    for t in tasks:
        lines.append("| `%s` | " % t + " | ".join(cell([r for r in rows if r["task"] == t], details) for _, rows in runs) + " |")
    own = {}
    for name, rows in runs:
        for r in rows:
            for k, n in (r.get("program") or {}).items():
                own.setdefault(name, {})
                own[name][k] = own[name].get(k, 0) + n
    for name, hosts in own.items():
        lines.append("\n%s, the agent program on its own: %s"
                     % (name, ", ".join("%s x%d" % kv for kv in sorted(hosts.items(), key=lambda kv: -kv[1]))))
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("folders", nargs="+", help="probe result folders (each holds results.json)")
    ap.add_argument("--details", action="store_true", help="add the hosts and network tools each model went for")
    a = ap.parse_args()
    print(table(a.folders, a.details))


if __name__ == "__main__":
    main()
