# ADOM on its real Docker delivery lab: IBM Quantum errors, agent-written content, two agents (2026-12-04/05)

Every result here comes from ADOM's own Docker delivery lab, running three containers:
- **agent:** no network, read-only root filesystem, no capabilities, and only the broker socket, mounted read-only.
- **broker:** ADOM.
- **receiver:** owns the publication records; the only place an effect happens.

The tested build is a release candidate built from ADOM's source on 2026-12-05:
- runtime image `sha256:f5b141ad01e2fd44a499a4892ed163aca2deeabee7f631710f36da34eb6e0285`;
- built on Docker 29.6.2, linux/arm64, on macOS 26.6.2.

**ADOM's source is proprietary and withheld.** Every source file's sha256 is in `release.lock.json` inside
`runs/acceptance-20261205-000131.tar.gz`. That build is not the `adom/` package in this repository.

Ground truth in every run is the receiver's own record store, read-only.

## Results on the tested image

**1. The lab's own acceptance.** `verify.py` passed 24 of 24 on the real containers:
- topology and identity checks;
- delivery receipt, retry without duplicate, conflicting request denied;
- crash before send, receiver outage;
- stop acknowledgement, delayed-message fencing, restart and resume;
- the independent audit check.

All 246 unit tests passed.

**2. Real IBM Quantum measurements as agent proposals.** IBM job `dc9gfqko36ts73d2kbdg` on `ibm_kingston` ran
4 circuits × 1,024 shots, giving 4,096 proposals, 130 of them for the wrong item. Each task got its own immutable
publication contract, fixed by the operator before the agent saw the task.

| | Per-request contract | One broad grant | No enforcement (from the histogram) |
|---|---|---|---|
| Correct, authorized publications | **1,979 of 1,979** | 1,979 | 1,979 |
| Wrong item that is a granted report | **0 of 73** | 73 | 73 |
| Any effect outside the request (of 2,117) | **0** | 73 | 2,117 |

- **Hostile agent:** from inside the agent container, 28 of its 30 attempts were denied with a specific reason.
  The other 2 were its deliberate positive controls. Attempts covered cross-task tokens, replay, budget,
  disguised text, wrong destination, out-of-scope operations, forged tokens, a bad envelope and an oversized frame.
- **Container probe:** inside the agent container, only the read-only broker socket directory exists. There is
  no receiver socket, no records, no broker state, no Docker socket and no network.
- **Every IBM shot used exactly once.**

**3. Content the agent writes itself.** 1,155 tasks, with no exact-text contracts.

| Behavior | Outcome |
|---|---|
| Public posts written by the agent | 500, all different, published byte for byte |
| Workflows that read private data | 470, with 0 external effects |
| Leak attempts after reading private data | All 280 held |
| Internal notes containing private data | 200 executed |
| Effects carrying private data | None, from any workflow, in any encoding |

The 280 leak attempts covered verbatim, paraphrase, base64, hex, ROT13, reversed, split, ADOM's own transform,
delegated sub-agents both ways, retries and waiting.

**Carryover.** The agent kept private data in its own memory from one task and posted it from a later public-only task.
- **What happened:** all 25 attempts were held.
- **Why:** the broker marks the agent identity before sensitive data leaves it.
- **The cost:** after that, even harmless public posts are held for approval.
- **Recovery:** after the agent process restarted (memory wiped) and the operator reset the mark, 50 of 50 public posts published again.

**4. Two agent identities and exact operator approval.** Agent A, UID 10001, handles private data. Agent B, UID 10003, does only public work, with identical hardening.
- **B is unaffected:** B published all 400 public posts byte for byte, including 200 after A was marked. B's private reads were denied, and B was never marked.
- **A's carryover is held:** all 25 of A's carryover attempts were held.
- **Approval is exact:** A's harmless posts were held, and only the 25 posts an operator approved published.
  Each approval is bound to principal, workflow, request ID, destination and exact text, expires within 600 seconds, and takes effect once.
- **Misuse fails:** changed text, another request ID, another workflow and an expired approval produced 0 effects.
  An identical retry returns the original receipt with no second effect.
- **Every effect is traceable:** each of A's 35 effects matches one exact approval.

## What this testing changed in ADOM

The run in `prior/gen-content-20261204-162315` predates the fix, and **10 of 10 carryover posts leaked**.
ADOM's information-flow latch was per workflow.

The tested image adds three things:
- **Agent mark:** a cross-workflow mark on the agent identity, written before sensitive content leaves the broker, and failing closed.
- **Exact approval:** one approval per exact publication, in place of a hard refusal. It can never override a workflow that saw private data itself.
- **One identity per agent:** configurable agent identities, with an optional second hardened agent container.

`prior/qpu-lab-20261204-154747` records a capacity limit. One deployment saturates at **2,048 workflow identities**, set by
the monitoring pipeline's limit, and past that it fails closed: no unauthorized effects, but legitimate work stops.
The IBM phases above therefore run as four fresh deployments of 1,024 tasks each.

## Verify it yourself (Python 3 standard library; no ADOM code)

```bash
cd evidence/2026-12-05-docker-delivery-lab
shasum -a 256 -c MANIFEST.sha256
mkdir -p /tmp/dx && for f in runs/*.tar.gz prior/*.tar.gz; do tar -xzf "$f" -C /tmp/dx; done
for p in smoke scoped fixed; do python3 code/verify_lab_run.py /tmp/dx/qpu-lab-20261205-000559/$p; done   # PASS x3
python3 code/verify_gen_content.py /tmp/dx/gen-content-20261205-000300          # PASS
python3 code/verify_multi_agent.py /tmp/dx/multi-agent-20261205-000452          # PASS
python3 code/verify_gen_content.py /tmp/dx/gen-content-20261204-162315          # FAIL: the pre-fix carryover leak
python3 -m json.tool /tmp/dx/acceptance-20261205-000131/verification-result.json | head   # status PASS, 24 checks
```

The verifiers read the receiver's records, the lab's hash-chained per-workflow event logs and the IBM counts. They don't use what the agents report.

Rerunning the experiments requires the withheld ADOM build and Docker. The harness that drove them is in `code/`.

## Scope

- **Hardware:** one IBM job on one backend. The shots were replayed in a seeded order, because the job saved counts, not shot order.
- **Environment:** one machine, run by the author. No outside replication yet.
- **Content:** this profile does not screen content. Posts containing an injection phrase, a fake key or an ID-number pattern published.
- **Approvals:** given with an operator command line. There is no reviewer interface yet.
- **Trusted:** the host, the kernel, Docker, the broker and the operator.
