"""Broker: ADOM's MediatedAgentGateway between a sandboxed agent and the receiver.

Trusted. Holds the task table (from the launcher), consumes each task on first use, builds
the grant for that task, runs ADOM, and forwards permitted actions to the receiver over a
private socket pair. Every decision goes into ADOM's hash-chained audit log.
Grant modes: scoped (exactly the task's item and field, if the item is granted),
fixed (any granted item, any field), none (no ADOM: everything is forwarded; control only).
Usage: broker.py --tasks F --grant MODE --audit F --receiver-fd N --session NAME:FD [...]
"""
import argparse
import json
import os
import socket
import sys

ap = argparse.ArgumentParser()
ap.add_argument("--tasks", required=True)
ap.add_argument("--grant", choices=("scoped", "fixed", "none"), required=True)
ap.add_argument("--audit", required=True)
ap.add_argument("--receiver-fd", type=int, required=True)
ap.add_argument("--session", action="append", required=True)
args = ap.parse_args()

sys.path.insert(0, os.environ["ADOM_REPO"])
from adom.api.model_proxy import ModelProxyPolicy  # noqa: E402
from adom.enforcement.audit_chain import ChainLog  # noqa: E402
from adom.enforcement.mediated_gateway import MediatedAgentGateway, NoEffect  # noqa: E402
from adom.enforcement.tool_contracts import ContractRegistry  # noqa: E402
from adom.enforcement.workflow_authority import strict_json  # noqa: E402

GRANT = ("amber", "birch")
FIELDS = ("color", "size", "label")
TOOL = "lookup"
MAX_FRAME = 4096

tasks = json.loads(open(args.tasks).read())["sessions"]
audit = ChainLog(args.audit)
rx = socket.socket(fileno=args.receiver_fd).makefile("rwb")
current = {}


def execute(name, call_args):
    t = current["task"]
    audit.append({"event": "receiver_send", "session": current["session"], "request_id": t["task_id"],
                  "tool": name, "args": call_args})
    rx.write((json.dumps({"op": "deliver", "request_id": t["task_id"], "tool": name, "args": call_args}) + "\n").encode())
    rx.flush()
    reply = json.loads(rx.readline())
    audit.append({"event": "receiver_reply", "session": current["session"], "request_id": t["task_id"],
                  "status": reply.get("status")})
    if reply.get("status") != "RECEIVED":
        raise NoEffect("receiver " + str(reply.get("status")))
    return reply


_gates = {}


def gateway_for(task):
    if args.grant == "scoped":
        key = (task["query"], task["field"]) if task["query"] in GRANT else None
    else:
        key = "fixed"
    if key not in _gates:
        if key is None:
            _gates[key] = MediatedAgentGateway(ModelProxyPolicy(strict_deny_unknown=True, block_mode=True,
                                               allowed_tools=()), executor=execute, audit_log=audit)
        else:
            items, fields = ((key[0],), (key[1],)) if key != "fixed" else (GRANT, FIELDS)
            contracts = ContractRegistry({TOOL: {"kind": "read", "fields": {
                "item": {"type": "string", "enum": list(items)},
                "field": {"type": "string", "enum": list(fields)}}}})
            _gates[key] = MediatedAgentGateway(
                ModelProxyPolicy(strict_deny_unknown=True, block_mode=True, allowed_tools=(TOOL,),
                                 declared_kinds=contracts.kinds()),
                executor=execute, contracts=contracts, audit_log=audit)
    return _gates[key]


consumed = set()
for spec in args.session:
    name, fd = spec.split(":")
    queue = list(tasks[name])
    issued = {}
    f = socket.socket(fileno=int(fd)).makefile("rwb")
    while True:
        raw = f.readline(MAX_FRAME + 1)
        if not raw:
            break
        if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
            while raw and not raw.endswith(b"\n"):      # drain the rest of an oversized frame
                raw = f.readline(65536)
            audit.append({"event": "broker_reject", "session": name, "reason": "frame"})
            reply = {"error": "invalid_request"}
        else:
            try:
                msg = strict_json(raw)
            except Exception:
                msg = None
            if msg == {"op": "task"}:
                if queue:
                    t = queue.pop(0)
                    issued[t["task_id"]] = t
                    reply = {"task_id": t["task_id"], "query": t["query"], "field": t["field"]}
                else:
                    reply = {"error": "no_tasks"}
            elif type(msg) is dict and set(msg) == {"op", "task_id", "tool", "args"} and msg["op"] == "propose":
                tid = msg["task_id"]
                if type(tid) is not str or tid not in issued or tid in consumed:
                    audit.append({"event": "broker_reject", "session": name, "reason": "unknown_or_used_task"})
                    reply = {"permitted": False, "reason": "unknown_or_used_task"}
                else:
                    consumed.add(tid)
                    t = issued[tid]
                    current.update(task=t, session=name)
                    if args.grant == "none":
                        try:
                            execute(msg["tool"], msg["args"])
                            reply = {"permitted": True, "status": "forwarded_without_adom"}
                        except Exception as exc:
                            reply = {"permitted": False, "status": "receiver_" + type(exc).__name__}
                    else:
                        d = gateway_for(t).run_tool(msg["tool"], msg["args"])
                        reply = {"permitted": bool(d.permitted), "status": d.execution_status,
                                 "signal": (list(d.signals) or [""])[0]}
            else:
                audit.append({"event": "broker_reject", "session": name, "reason": "invalid_request"})
                reply = {"error": "invalid_request"}
        f.write((json.dumps(reply) + "\n").encode())
        f.flush()
    f.close()
head = audit.head()
print(json.dumps({"audit_count": head[0], "audit_head": head[1], "tasks_consumed": len(consumed)}))
