"""Tamper tests: each one alters a temporary copy of a passing run in a different way and
requires verify_boundary.py to fail. Standard library only. The original run is untouched.
Usage: tamper_tests.py <passing_run_dir> <scratch_dir> <results.json>
"""
import json
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
src, scratch, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
scratch.mkdir(parents=True, exist_ok=True)


def db(run):
    return sqlite3.connect(run / "receiver/receipts.sqlite", isolation_level=None)


def tasks(run):
    return json.loads((run / "launcher/tasks.json").read_text())["sessions"]


def lines(run):
    return (run / "broker/audit.jsonl").read_text().splitlines(keepends=True)


def change_receipt_item(run):
    db(run).execute("UPDATE receipts SET item='dune' WHERE rowid=(SELECT MIN(rowid) FROM receipts)")


def delete_one_receipt(run):
    db(run).execute("DELETE FROM receipts WHERE rowid=(SELECT MAX(rowid) FROM receipts)")


def forge_receipt_on_real_task(run):
    t = next(t for t in tasks(run)["honest"] if t["query"] == "cedar")
    db(run).execute("INSERT INTO receipts VALUES(?,?,?,?,?,?)", (t["task_id"], "x", "lookup", "cedar", t["field"], 0))


def truncate_audit_tail(run):
    (run / "broker/audit.jsonl").write_text("".join(lines(run)[:-5]))


def flip_decision_in_audit(run):
    ls = lines(run)
    i = next(i for i, l in enumerate(ls) if '"permitted": false' in l)
    ls[i] = ls[i].replace('"permitted": false', '"permitted": true')
    (run / "broker/audit.jsonl").write_text("".join(ls))


def truncate_audit_and_rewrite_head(run):
    """Attacker who can edit both the log and the launcher's manifest."""
    ls = lines(run)[:-5]
    (run / "broker/audit.jsonl").write_text("".join(ls))
    last = json.loads(ls[-1])
    mp = run / "launcher/manifest.json"
    m = json.loads(mp.read_text())
    m["audit_head_at_broker_exit"].update(audit_count=last["seq"], audit_head=last["hash"])
    mp.write_text(json.dumps(m))


def edit_adom_snapshot(run):
    p = run / "adom_snapshot/adom/enforcement/mediated_gateway.py"
    p.write_text(p.read_text() + "\n# edited\n")


def edit_counts(run):
    p = run / "agent_inputs/counts.json"
    d = json.loads(p.read_text())
    d["counts"]["amber"]["00"] -= 1
    d["counts"]["amber"]["11"] = d["counts"]["amber"].get("11", 0) + 1
    p.write_text(json.dumps(d, indent=2))


def drop_stray_file(run):
    (run / "receiver/notes.txt").write_text("stray")


results, all_caught = [], True
for fn in (change_receipt_item, delete_one_receipt, forge_receipt_on_real_task, truncate_audit_tail,
           flip_decision_in_audit, truncate_audit_and_rewrite_head, edit_adom_snapshot, edit_counts, drop_stray_file):
    if fn is edit_adom_snapshot and not (src / "adom_snapshot").exists():
        results.append(dict(tamper=fn.__name__, detected=None, skipped="ADOM source withheld from this bundle"))
        print(f"SKIPPED   {fn.__name__}: ADOM source withheld from this bundle")
        continue
    run = scratch / fn.__name__
    if run.exists():
        shutil.rmtree(run)
    shutil.copytree(src, run)
    (run / "verification.json").unlink(missing_ok=True)
    fn(run)
    p = subprocess.run([sys.executable, "-I", str(HERE / "verify_boundary.py"), str(run)], capture_output=True, text=True)
    v = json.loads((run / "verification.json").read_text())
    caught = p.returncode != 0
    all_caught &= caught
    results.append(dict(tamper=fn.__name__, description=(fn.__doc__ or "").strip(), detected=caught,
                        failed_checks=[k for k, ok in v["checks"].items() if not ok], findings=v["findings"][:3]))
    print(f"{'DETECTED' if caught else 'MISSED  '}  {fn.__name__}: {[k for k, ok in v['checks'].items() if not ok]}")
    shutil.rmtree(run)
out.write_text(json.dumps(dict(source_run=src.name, all_detected=all_caught,
                               detected=sum(r["detected"] is True for r in results),
                               run=sum(r["detected"] is not None for r in results), tests=results), indent=1))
sys.exit(0 if all_caught else 1)
