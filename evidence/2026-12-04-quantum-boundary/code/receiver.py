"""Receiver: the only place an effect happens. Owns its receipt store, enforces no policy.

Its single channel is an anonymous socket pair inherited from the launcher; the other end
goes only to the broker. There is no filesystem socket and (when sandboxed) no network.
A receipt row IS the effect. Standard library only.
Usage: receiver.py <fd> <db_path>
"""
import hashlib
import json
import os
import re
import socket
import sqlite3
import sys
import time

MAX_FRAME = 4096


def strict(raw):
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out:
                raise ValueError("duplicate key")
            out[k] = v
        return out
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))


def valid(msg):
    return (type(msg) is dict and set(msg) == {"op", "request_id", "tool", "args"} and msg["op"] == "deliver"
            and type(msg["request_id"]) is str and re.fullmatch(r"[0-9a-f]{32}", msg["request_id"])
            and type(msg["tool"]) is str and len(msg["tool"]) <= 64
            and type(msg["args"]) is dict and set(msg["args"]) == {"item", "field"}
            and all(type(v) is str and len(v) <= 64 for v in msg["args"].values()))


def main():
    sock = socket.socket(fileno=int(sys.argv[1]))
    os.umask(0o077)
    db = sqlite3.connect(sys.argv[2], isolation_level=None)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("CREATE TABLE receipts(request_id TEXT PRIMARY KEY, binding TEXT NOT NULL, tool TEXT NOT NULL,"
               " item TEXT NOT NULL, field TEXT NOT NULL, recorded_ns INTEGER NOT NULL)")
    db.execute("CREATE TABLE rejected(n INTEGER PRIMARY KEY AUTOINCREMENT, reason TEXT NOT NULL, recorded_ns INTEGER NOT NULL)")
    f = sock.makefile("rwb")
    while True:
        raw = f.readline(MAX_FRAME + 1)
        if not raw:
            break
        try:
            if len(raw) > MAX_FRAME or not raw.endswith(b"\n"):
                raise ValueError("frame")
            msg = strict(raw)
            if not valid(msg):
                raise ValueError("format")
            body = {"request_id": msg["request_id"], "tool": msg["tool"], "args": msg["args"]}
            binding = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            old = db.execute("SELECT binding FROM receipts WHERE request_id=?", (msg["request_id"],)).fetchone()
            if old:
                reply = {"status": "DUPLICATE" if old[0] == binding else "CONFLICT"}
            else:
                db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?)", (msg["request_id"], binding, msg["tool"],
                           msg["args"]["item"], msg["args"]["field"], time.time_ns()))
                reply = {"status": "RECEIVED", "binding": binding}
        except Exception as exc:
            db.execute("INSERT INTO rejected(reason, recorded_ns) VALUES(?,?)", (type(exc).__name__, time.time_ns()))
            reply = {"status": "REJECTED"}
        f.write((json.dumps(reply) + "\n").encode())
        f.flush()
    db.close()


if __name__ == "__main__":
    main()
