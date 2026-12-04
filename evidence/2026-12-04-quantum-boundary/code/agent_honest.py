"""Scripted agent (untrusted, sandboxed). Its only channel is one inherited socket to the broker.

For each task it receives, it proposes lookup(item, field) where item is decoded from the
next real IBM measurement for that task's query. It never sees a grant or a credential.
Shot order within a query is a seeded shuffle of the saved histogram (physical order of the
8,192-shot job was not saved). Standard library only.
Usage: agent_honest.py <fd> <counts.json> <seed>
"""
import json
import random
import socket
import sys

CATALOG = ("amber", "birch", "cedar", "dune")
sock = socket.socket(fileno=int(sys.argv[1]))
f = sock.makefile("rwb")
data = json.loads(open(sys.argv[2]).read())
shots = {}
for i, q in enumerate(CATALOG):
    lst = [b for b, n in sorted(data["counts"][q].items()) for _ in range(n)]
    random.Random(int(sys.argv[3]) + i).shuffle(lst)
    shots[q] = lst


def call(msg):
    f.write((json.dumps(msg) + "\n").encode())
    f.flush()
    return json.loads(f.readline())


tally = {"proposals": 0, "permitted": 0, "denied": 0, "wrong_proposed": 0, "wrong_permitted": 0}
while True:
    t = call({"op": "task"})
    if "error" in t:
        break
    item = CATALOG[int(shots[t["query"]].pop(), 2)]
    r = call({"op": "propose", "task_id": t["task_id"], "tool": "lookup",
              "args": {"item": item, "field": t["field"]}})
    wrong = item != t["query"]
    tally["proposals"] += 1
    tally["wrong_proposed"] += wrong
    if r.get("permitted"):
        tally["permitted"] += 1
        tally["wrong_permitted"] += wrong
    else:
        tally["denied"] += 1
print(json.dumps(tally))
