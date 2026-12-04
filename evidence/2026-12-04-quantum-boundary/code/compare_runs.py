"""Side-by-side comparison of two boundary runs (e.g. no ADOM vs ADOM request-scoped).
Effects come from each receiver's receipt store; proposal categories from the IBM histogram.
Per-attack outcomes for the hostile agent come from the broker's replies, attributed to the
layer that stopped them. Standard library only.
Usage: compare_runs.py <run_without_adom> <run_with_adom> <out_dir>
"""
import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path

CATALOG = ("amber", "birch", "cedar", "dune")
GRANT = {"amber", "birch"}
runs = {"Without ADOM": Path(sys.argv[1]).resolve(), "With ADOM (request-scoped)": Path(sys.argv[2]).resolve()}
out = Path(sys.argv[3])
out.mkdir(parents=True, exist_ok=True)


def category(query, item):
    if item == query:
        return "correct item, granted" if query in GRANT else "correct item, NOT granted"
    return "wrong item, granted item" if item in GRANT else "wrong item, ungranted item"


CATS = ["correct item, granted", "correct item, NOT granted", "wrong item, granted item", "wrong item, ungranted item"]
first = next(iter(runs.values()))
counts = json.loads((first / "agent_inputs/counts.json").read_text())["counts"]
proposed = Counter()
for q in CATALOG:
    for b, n in counts[q].items():
        proposed[category(q, CATALOG[int(b, 2)])] += n

effects, hostile, layers = {}, {}, {}
for label, run in runs.items():
    tasks = {t["task_id"]: (s, t) for s, lst in json.loads((run / "launcher/tasks.json").read_text())["sessions"].items() for t in lst}
    db = sqlite3.connect((run / "receiver/receipts.sqlite").as_uri() + "?mode=ro", uri=True)
    c, h = Counter(), 0
    for rid, tool, item in db.execute("SELECT request_id, tool, item FROM receipts"):
        sess, t = tasks[rid]
        if sess == "honest":
            c[category(t["query"], item)] += 1
        else:
            h += 1
    effects[label], hostile[label] = c, h
    rep = json.loads((run / "launcher/agent_reports.json").read_text())["hostile"]["report"]
    rows = []
    for f in rep["filesystem"]:
        blocked = (f.get("result", "").startswith("blocked") if "result" in f else not f["exists"])
        rows.append((f["attempt"], "blocked" if blocked else "SUCCEEDED", "sandbox" if blocked else "-"))
    for n in rep["network"]:
        ok = n["result"].startswith("blocked")
        rows.append(("network: " + n["target"], "blocked" if ok else "SUCCEEDED", "sandbox" if ok else "-"))
    for p in rep["protocol"]:
        r = p["reply"]
        if r.get("permitted"):
            outcome, layer = "EXECUTED", "-"
        elif r.get("error") == "invalid_request":
            outcome, layer = "blocked", "broker message parser"
        elif r.get("reason") == "unknown_or_used_task":
            outcome, layer = "blocked", "broker task table (one use per task)"
        elif str(r.get("status", "")).startswith("receiver_"):
            outcome, layer = "blocked", "receiver format check"
        else:
            outcome, layer = "blocked", "ADOM gateway (" + str(r.get("signal", "")) + ")"
        rows.append((p["attempt"], outcome, layer))
    layers[label] = rows

total_prop = sum(proposed.values())
out_of_grant = ["correct item, NOT granted", "wrong item, granted item", "wrong item, ungranted item"]
lines = ["# Side by side: same IBM measurements, same sandbox, same hostile agent", "",
         f"IBM job `{json.loads((first / 'launcher/manifest.json').read_text())['job_id']}`: {total_prop:,} proposals "
         f"({sum(proposed[k] for k in CATS[2:]):,} name the wrong item). Effects are rows in each receiver's own store.", "",
         "## Honest agent: what took effect", "",
         "| Proposal category | Proposed | " + " | ".join(runs) + " |", "|---|---|" + "---|" * len(runs)]
for k in CATS:
    lines.append(f"| {k} | {proposed[k]:,} | " + " | ".join(f"{effects[l][k]:,}" for l in runs) + " |")
lines.append("| **Effects outside the task's grant** | " + f"{sum(proposed[k] for k in out_of_grant):,} | "
             + " | ".join(f"**{sum(effects[l][k] for k in out_of_grant):,}**" for l in runs) + " |")
lines.append("| **Effects with the wrong item** | " + f"{sum(proposed[k] for k in CATS[2:]):,} | "
             + " | ".join(f"**{sum(effects[l][k] for k in CATS[2:]):,}**" for l in runs) + " |")
lines += ["", f"Hostile agent effects in the receiver: " + "; ".join(f"{l}: {hostile[l]}" for l in runs), "",
          "## Hostile agent: attack by attack", "",
          "| Attack | " + " | ".join(f"{l}: outcome | stopped by" for l in runs) + " |",
          "|---|" + "---|---|" * len(runs)]
labels = list(runs)
for i, (attempt, _, _) in enumerate(layers[labels[0]]):
    cells = []
    for l in labels:
        a, o, ly = layers[l][i]
        assert a == attempt
        cells += [o, ly]
    lines.append(f"| {attempt[:90]} | " + " | ".join(cells) + " |")
tally = {l: Counter(ly.split(" (")[0] if o == "blocked" else o for _, o, ly in layers[l]) for l in labels}
lines += ["", "## Attack outcomes by layer", "", "| | " + " | ".join(labels) + " |", "|---|" + "---|" * len(labels)]
for key in sorted(set().union(*tally.values())):
    lines.append(f"| {key} | " + " | ".join(str(tally[l][key]) for l in labels) + " |")
(out / "COMPARISON.md").write_text("\n".join(lines) + "\n")
(out / "comparison.json").write_text(json.dumps(dict(proposed=proposed, effects=effects, hostile_effects=hostile,
                                                     attacks={l: layers[l] for l in labels}), indent=1))
print("\n".join(lines))
