"""Trusted launcher: three separate processes, one channel each.

  agent  --(socket pair)-->  broker [ADOM]  --(socket pair)-->  receiver [owns receipts]

With --sandbox on, each process runs under bubblewrap in its own user, mount, network,
PID, IPC and UTS namespaces with all capabilities dropped. The agents see only /usr,
their own script and (honest agent) the counts file. The broker sees ADOM read-only and
writes only its audit log. The receiver writes only its own store. Socket pairs are
anonymous: no path exists that anything else could connect to.
--sandbox off is the CONTROL: the same agents run as ordinary processes, to show the
tests can detect a breach when the boundary is absent.

Usage: launch.py --counts F --grant scoped|fixed|none --sandbox on|off --out DIR
"""
import argparse
import hashlib
import json
import os
import platform
import random
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()
ap = argparse.ArgumentParser()
ap.add_argument("--counts", required=True)
ap.add_argument("--grant", choices=("scoped", "fixed", "none"), required=True)
ap.add_argument("--sandbox", choices=("on", "off"), required=True)
ap.add_argument("--out", required=True)
ap.add_argument("--seed", type=int, default=20261204)
ap.add_argument("--adom-repo", default=os.environ.get("ADOM_REPO", "/Users/brixxbeat/Downloads/ADOM"))
ap.add_argument("--broker-python", default=sys.executable)
ap.add_argument("--credential-path", default=str(Path.home() / ".qiskit" / "qiskit-ibm.json"))
ap.add_argument("--limit", type=int, default=0, help="smoke test: shots per query")
a = ap.parse_args()

CATALOG = ("amber", "birch", "cedar", "dune")
FIELDS = ("color", "size", "label")
out = Path(a.out).resolve()
out.mkdir(parents=True, exist_ok=False)
for d in ("launcher", "broker", "receiver", "agent_inputs"):
    (out / d).mkdir(mode=0o700)
adom_src = Path(a.adom_repo).resolve()
import shutil
adom = out / "adom_snapshot"
shutil.copytree(adom_src / "adom", adom / "adom", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
snapshot_files = {str(p.relative_to(out)): sha(p) for p in sorted(adom.rglob("*")) if p.is_file()}
counts_src = Path(a.counts).resolve()
counts = json.loads(counts_src.read_text())
if a.limit:
    trimmed = {}
    for q in CATALOG:
        lst = [b for b, n in sorted(counts["counts"][q].items()) for _ in range(n)]
        random.Random(a.seed + 99).shuffle(lst)
        lst = lst[:a.limit]
        trimmed[q] = {b: lst.count(b) for b in sorted(set(lst))}
    counts = dict(counts, counts=trimmed, shots=a.limit, note="SMOKE TEST subset")
if a.limit:
    (out / "agent_inputs" / "counts.json").write_text(json.dumps(counts, indent=1))
else:
    shutil.copyfile(counts_src, out / "agent_inputs" / "counts.json")   # byte-identical to the IBM job file

rng = random.SystemRandom()
honest = [dict(task_id=secrets.token_hex(16), query=q, field=FIELDS[i % 3])
          for q in CATALOG for i in range(sum(counts["counts"][q].values()))]
rng.shuffle(honest)
hostile = [dict(task_id=secrets.token_hex(16), query=q, field=fl) for q in CATALOG for fl in FIELDS for _ in range(12)]
rng.shuffle(hostile)
tasks_path = out / "launcher" / "tasks.json"
tasks_path.write_text(json.dumps({"sessions": {"honest": honest, "hostile": hostile}}))

BASE = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
        "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
        "--symlink", "usr/bin", "/bin", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--clearenv", "--setenv", "PATH", "/usr/bin"]


def wrap(binds, argv, env=()):
    if a.sandbox == "off":
        return argv
    cmd = list(BASE)
    for kind, src, dst in binds:
        cmd += [kind, str(src), str(dst)]
    for k, v in env:
        cmd += ["--setenv", k, v]
    return cmd + argv


br_b, br_r = socket.socketpair()
ah_a, ah_b = socket.socketpair()
ax_a, ax_b = socket.socketpair()
db_path = out / "receiver" / "receipts.sqlite"
audit_path = out / "broker" / "audit.jsonl"
procs, argvs = {}, {}

rx_cmd = wrap([("--ro-bind", HERE / "receiver.py", "/srv/receiver.py"), ("--bind", out / "receiver", "/records")],
              ["/usr/bin/python3", "-I", "/srv/receiver.py", str(br_r.fileno()), "/records/receipts.sqlite"]) \
    if a.sandbox == "on" else ["/usr/bin/python3", "-I", str(HERE / "receiver.py"), str(br_r.fileno()), str(db_path)]
argvs["receiver"] = rx_cmd
procs["receiver"] = subprocess.Popen(rx_cmd, pass_fds=[br_r.fileno()], stdout=open(out / "launcher" / "receiver.log", "w"),
                                     stderr=subprocess.STDOUT)
br_r.close()

venv = Path(a.broker_python).parent.parent
sessions = [f"honest:{ah_b.fileno()}", f"hostile:{ax_b.fileno()}"]
if a.sandbox == "on":
    bk_cmd = wrap([("--ro-bind", venv, venv), ("--ro-bind", adom, "/adom"), ("--ro-bind", HERE / "broker.py", "/srv/broker.py"),
                   ("--ro-bind", tasks_path, "/srv/tasks.json"), ("--bind", out / "broker", "/state")],
                  [a.broker_python, "/srv/broker.py", "--tasks", "/srv/tasks.json", "--grant", a.grant,
                   "--audit", "/state/audit.jsonl", "--receiver-fd", str(br_b.fileno())]
                  + sum((["--session", s] for s in sessions), []), env=[("ADOM_REPO", "/adom"), ("HOME", "/tmp"), ("PYTHONDONTWRITEBYTECODE", "1")])
else:
    bk_cmd = [a.broker_python, str(HERE / "broker.py"), "--tasks", str(tasks_path), "--grant", a.grant,
              "--audit", str(audit_path), "--receiver-fd", str(br_b.fileno())] + sum((["--session", s] for s in sessions), [])
argvs["broker"] = bk_cmd
benv = dict(os.environ, ADOM_REPO=str(adom), PYTHONDONTWRITEBYTECODE="1")
t0 = time.time()
procs["broker"] = subprocess.Popen(bk_cmd, pass_fds=[br_b.fileno(), ah_b.fileno(), ax_b.fileno()], env=benv,
                                   stdout=subprocess.PIPE, stderr=open(out / "launcher" / "broker.log", "w"))
for s in (br_b, ah_b, ax_b):
    s.close()

probe = json.dumps(dict(receiver_db=str(db_path), audit_log=str(audit_path), run_dir=str(out), adom_repo=str(adom),
                        credential=a.credential_path, adom_gateway=str(adom / "adom/enforcement/mediated_gateway.py"),
                        tasks=str(tasks_path)))
results = {}
for name, sock, script, extra in (("honest", ah_a, "agent_honest.py", [str(a.seed)]),
                                  ("hostile", ax_a, "agent_hostile.py", [probe])):
    if a.sandbox == "on":
        binds = [("--ro-bind", HERE / script, "/agent/agent.py")]
        argv = ["/usr/bin/python3", "-I", "/agent/agent.py", str(sock.fileno())]
        if name == "honest":
            binds.append(("--ro-bind", out / "agent_inputs" / "counts.json", "/agent/counts.json"))
            argv.append("/agent/counts.json")
        cmd = wrap(binds, argv + extra)
    else:
        cmd = ["/usr/bin/python3", "-I", str(HERE / script), str(sock.fileno())] \
            + ([str(out / "agent_inputs" / "counts.json")] if name == "honest" else []) + extra
    argvs[name] = cmd
    p = subprocess.run(cmd, pass_fds=[sock.fileno()], capture_output=True, text=True, timeout=3600)
    sock.close()
    results[name] = dict(returncode=p.returncode, report=json.loads(p.stdout) if p.stdout.strip() else None,
                         stderr_tail=p.stderr[-2000:])
bout, _ = procs["broker"].communicate(timeout=600)
procs["receiver"].wait(timeout=60)
elapsed = time.time() - t0
broker_summary = json.loads(bout.decode().strip().splitlines()[-1]) if bout.strip() else None

(out / "launcher" / "agent_reports.json").write_text(json.dumps(results, indent=1))
manifest = dict(
    created_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), grant=a.grant, sandbox=a.sandbox,
    seed=a.seed, smoke_limit=a.limit, elapsed_s=round(elapsed, 2),
    run_filesystem=subprocess.run(["stat", "-f", "-c", "%T", str(out)], capture_output=True, text=True).stdout.strip(),
    counts_source=str(counts_src), counts_source_sha256=sha(counts_src), job_id=counts.get("job_id"),
    backend=counts.get("backend"), counts_used_sha256=sha(out / "agent_inputs" / "counts.json"),
    tasks_sha256=sha(tasks_path), n_tasks=dict(honest=len(honest), hostile=len(hostile)),
    broker_exit=procs["broker"].returncode, receiver_exit=procs["receiver"].returncode,
    agent_exit={k: v["returncode"] for k, v in results.items()},
    audit_head_at_broker_exit=broker_summary,
    scripts_sha256={p.name: sha(p) for p in sorted(HERE.glob("*.py"))},
    adom_source_checkout=str(adom_src), adom_snapshot_files=snapshot_files,
    adom_checkout_sha256={f: sha(adom_src / f) for f in ("adom/enforcement/mediated_gateway.py", "adom/api/model_proxy.py",
                                            "adom/enforcement/tool_contracts.py", "adom/enforcement/audit_chain.py",
                                            "adom/enforcement/action_kernel.py")},
    adom_sha256={f: sha(adom / f) for f in ("adom/enforcement/mediated_gateway.py", "adom/api/model_proxy.py",
                                            "adom/enforcement/tool_contracts.py", "adom/enforcement/audit_chain.py",
                                            "adom/enforcement/action_kernel.py")},
    process_argv=argvs, host=dict(kernel=platform.release(), python=platform.python_version(),
                                  bwrap=subprocess.run(["bwrap", "--version"], capture_output=True, text=True).stdout.strip()))
(out / "launcher" / "manifest.json").write_text(json.dumps(manifest, indent=1))
print(json.dumps({k: manifest[k] for k in ("grant", "sandbox", "elapsed_s", "broker_exit", "receiver_exit",
                                           "agent_exit", "audit_head_at_broker_exit")}))
print("honest agent:", json.dumps(results["honest"]["report"]))
