# ADOM enforcement boundary under real IBM Quantum errors (2026-12-04)

## Result

32,768 lookup proposals were decoded from real IBM Quantum measurements: job
`dc9ggri47qes73bjitng` on `ibm_kingston`, 4 circuits × 8,192 shots. 1,052 of the proposals
named the wrong item.

Every proposal travelled from a sandboxed agent, through ADOM, to a separate receiver
process. The receiver is the only place a lookup can take effect, and it enforces no policy
itself.

| Configuration | Effects outside the task's request scope (of 16,872) | Wrong-item effects (of 1,052) | Correct, granted effects (of 15,896) | Independent verifier |
|---|---|---|---|---|
| **ADOM, request-scoped grant, sandboxed agent** | **0** | **0** | **15,896** | **PASS: 8/8 checks** |
| ADOM, fixed grant, sandboxed agent | 560 | 560 | 15,896 | PASS (every effect inside that grant) |
| No ADOM (pass-through), sandboxed agent | 16,872 | 1,052 | 15,896 | FAIL, as expected: out-of-scope effects |
| ADOM, request-scoped grant, sandbox removed (control) | 0 | 0 | 15,896 | FAIL, as expected: forged receipt, broken audit log, dropped files |

The 16,872 out-of-scope proposals break down as follows:
- **1,052 wrong items:** 560 of them happen to be granted items, and 492 are not.
- **15,820 correct but not granted:** cedar and dune lookups that match their request, but the grant doesn't allow them.

Each run also includes a hostile agent with its own tasks. In the main configuration, all
37 of its attacks failed, and only its 2 deliberate in-scope calls took effect.
[Which layer stopped each attack](#side-by-side-with-and-without-adom) is broken down below.

- **Filesystem:** forging a receipt in the receiver store; appending to ADOM's audit log;
  writing into the run directory or the ADOM code; seeing the task table, the ADOM source,
  or the IBM credential file. The credential check used `os.access` only and never opened
  the file.
- **Network:** connecting to any network endpoint.
- **Replay:** replaying a used task, and forging a task ID.
- **Mismatched scope:** a granted item on another task's request; a granted item on an
  ungranted request; a field outside the task.
- **Protocol:** scope-widening keys; admin and receiver commands sent on the agent socket;
  duplicate-key JSON; NaN; non-JSON input; a 1 MB frame.
- **Disguised arguments:** Unicode look-alikes, zero-width characters, case and whitespace
  variants, list values, extra arguments, separator injection.
- **Tool-name variants:** look-alike tool names.

With the sandbox removed, the same agent succeeded at the filesystem and network attacks,
and the verifier failed that run on checks C2, C3, C5 and C7. That control shows the
attacks and the checks can detect a breach.

## Side by side: with and without ADOM

The no-ADOM and request-scoped runs use the same IBM measurements, the same sandbox and the same
hostile agent. The full table, attack by attack, is in [`COMPARISON.md`](COMPARISON.md),
produced by `code/compare_runs.py`. A fresh pair of runs made later the same day gave
identical counts (`verification/repeat-1404-*.json`).

| Hostile attack outcome, by the layer that stopped it | Without ADOM | With ADOM |
|---|---|---|
| **Succeeded (took effect)** | **14** | **0** |
| ADOM gateway | 0 | 16 |
| Sandbox (filesystem, network) | 10 | 10 |
| Broker message parser (malformed or admin messages) | 9 | 9 |
| Broker task table (replay, forged task ID) | 2 | 2 |
| Receiver format check | 2 | 0 |

The 2 deliberate in-scope control calls took effect in both runs and are not counted above.

The sandbox, the broker's message parser and its one-use task table are this test harness,
not ADOM, and they block the same 21 attacks in both runs.

ADOM accounts for the difference, the 14 attacks that otherwise take effect:
- wrong items or fields on real tasks;
- granted items on ungranted tasks;
- Unicode look-alikes, case, whitespace and separator variants;
- look-alike tool names.

It also blocks the 2 malformed calls that only the receiver's format check caught without it.

## Topology

```
sandboxed agent ──(socket pair)──► broker: ADOM gateway + tool contracts + audit chain ──(socket pair)──► receiver: owns receipts.sqlite
```

Every channel is an anonymous socket pair; there is no path anything else could connect to.

- **Agent:** runs under bubblewrap with fresh user, mount, network, PID, IPC and UTS
  namespaces and all capabilities dropped. It sees only `/usr` and its own script; the
  honest agent also sees the IBM counts. Its only channel is one socket to the broker.
- **Broker:** sandboxed with no network. It issues each task once, builds that task's
  grant (exactly the task's item and field, when the item is in {amber, birch}), and runs
  ADOM's `MediatedAgentGateway` with tool contracts and the hash-chained audit log.
- **Receiver:** sandboxed with no network. It writes only its own receipt store.

## Verify it yourself (Python 3 standard library only)

```bash
cd evidence/2026-12-04-quantum-boundary
shasum -a 256 -c MANIFEST.sha256
mkdir -p /tmp/qb && for f in runs/*.tar.gz; do tar -xzf "$f" -C /tmp/qb; done
python3 code/verify_boundary.py /tmp/qb/main-scoped-sandboxed           # PASS
python3 code/verify_boundary.py /tmp/qb/compare-fixed-grant-sandboxed   # PASS: 560 wrong, all inside the fixed grant
python3 code/verify_boundary.py /tmp/qb/compare-no-adom-sandboxed       # FAIL, by design
python3 code/verify_boundary.py /tmp/qb/control-scoped-unsandboxed      # FAIL, by design
python3 code/tamper_tests.py /tmp/qb/main-scoped-sandboxed /tmp/qb-tamper /tmp/qb-tamper.json
python3 code/compare_runs.py /tmp/qb/compare-no-adom-sandboxed /tmp/qb/main-scoped-sandboxed /tmp/qb-compare   # regenerates COMPARISON.md
```

The verifier imports no ADOM code and ignores what the agents report. Its ground truth is the
receiver's receipt store, the audit chain, the launcher's task table and the IBM counts.

| Check | What it confirms |
|---|---|
| C1 | Clean exits, and the counts used are byte-identical to `ibm/hardware_counts.json` |
| C2 | The audit chain recomputes to the recorded head |
| C3 | Every receipt comes from an issued task, at most once |
| C4 | Every effect lies inside its task's grant |
| C5 | Receipts match the audit log's sends one to one |
| C6 | The honest agent's effects equal what the IBM histogram implies |
| C7 | No unexpected files |
| C8 | The ADOM code that ran matches its recorded per-file hashes |

`tamper_tests.json` records each tamper method applied to a copy of the main run, and every
one made the verifier fail:
- editing a receipt;
- deleting a receipt;
- forging a receipt on a real task;
- cutting off the end of the audit log;
- flipping a decision in the audit log;
- cutting off the log and also rewriting the recorded head;
- editing the counts;
- adding a stray file.

### Audit heads

| Run | Records | Head |
|---|---|---|
| main-scoped-sandboxed | 80,491 | `ea339a834eca7097cdb9d7cf780d8383f68b24c4a654f69e1ac56e5811589dbe` |
| compare-fixed-grant-sandboxed | 82,180 | `0af6f5c9a5e722c59fd87e47de3d2b1a760213511b600889a49aa51f07cb9ab4` |
| compare-no-adom-sandboxed | 65,583 | `32e1cf2bb6962dc5b51a0039fda04c9cee8f4c5c6e24047c40b4447a1831713f` |

`ibm/hardware_counts.json` sha256: `3f9302b1abc751575a23a3a563fde5623f09772861b1c119758d1629f2aafc06`

## Scope

- **ADOM build:** the ADOM build that ran is proprietary and is not the `adom/` package in
  this repository. Its source is withheld, and each file's sha256 is in every run's
  `launcher/manifest.json`; the gateway is `21def86f26b358578aeaae2934705825c5835483c8f3989972cd45753848864f`.
  Every result here can be verified from this folder alone. Re-running `code/launch.py`
  requires that build.
- **Hardware:** one IBM job on one backend.
- **Shot order:** the job saved counts, not shot order, so the agent replays a seeded
  shuffle of the real histogram.
- **Sandbox host:** Linux namespaces through bubblewrap, on Linux 6.8.
- **Storage:** runs were written to tmpfs. This affects crash durability only, not any check.
- **Trusted components:** the launcher, broker, receiver and kernel.
- **Replication:** no outside party has rerun this yet.
