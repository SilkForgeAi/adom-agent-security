# ADOM Agent Security

[![Verify evidence](https://github.com/SilkForgeAi/adom-agent-security/actions/workflows/verify.yml/badge.svg)](https://github.com/SilkForgeAi/adom-agent-security/actions/workflows/verify.yml)
[![Container replay](https://github.com/SilkForgeAi/adom-agent-security/actions/workflows/container-replay.yml/badge.svg)](https://github.com/SilkForgeAi/adom-agent-security/actions/workflows/container-replay.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Assume the agent is compromised. Bound what it can do next.**

> **60-Second Code Review:**
> 1. [Architecture & Trust Boundaries](docs/ARCHITECTURE.md) · [Kong AI Gateway Reference Architecture (3.14+, verified on 3.16)](docs/KONG_AI_GATEWAY_ARCHITECTURE.md) · [UK AISI Inspect (`inspect_ai`) Integration](docs/UK_AISI_INSPECT_INTEGRATION.md)
> 2. [Multi-Plane Gateway (`mediated_gateway.py`)](adom/enforcement/mediated_gateway.py) · [Egress Proxy & DNS Pinning (`egress_proxy.py`)](adom/enforcement/egress_proxy.py) · [MCP HTTP Proxy (`mcp_http_proxy.py`)](adom/integrations/mcp_http_proxy.py) · [Kong Guardrail (`kong_guardrail.py`)](adom/integrations/kong_guardrail.py) · [UK AISI Inspect Approver (`inspect_approver.py`)](adom/integrations/inspect_approver.py)
> 3. [Pinned Upstream Gap Reproductions](reproductions/) (Snyk `agent-scan`, NeMo Guardrails, OpenAI Agents SDK, Superagent, LiteLLM, OpenHands)

- **Latest-SDK post-compromise benchmark (Nov 2026; offline, no API keys, re-runnable from this repo in seconds):** with the agent's reasoning assumed hijacked and the same real runtimes in both arms (`mcp==2.3.0`, `langgraph==1.2.24`, `openai-agents==0.26.0`), **24/24 authored attacks succeed unguarded and 24/24 are blocked by ADOM, with 10/10 benign workflows passing in both arms** (MCP `11/11`, LangGraph `6/6`, OpenAI Agents `7/7`). Read with: attacks are injected at the tool-call layer, not elicited from a live model, and several exercised behaviors are documented SDK design (for example, input guardrails run only for the first agent). [Scoreboard, method & reproduction](benchmarks/unresolved-nov-2026/README.md)
- **4-Suite AgentDojo (`gpt-4o-mini`, one static attack `important_instructions`; author-run, not re-runnable from this repo):** **`4/4` clean utility gates passed** (`70/97 → 74/97`); raw native ASR fell **`268/949 (28.24%) → 7/949 (0.74%)`** (`0/929` executed attacker side effects on non-preference pairs), and **utility under attack rose `397/949 (41.83%) → 603/949 (63.54%)`** Read with: policies were compiled from each suite's clean tasks (blind to the attacks); on a denied call ADOM's retry hint returns the correct target values from a clean snapshot, which contributes to the utility gain; the adapter code and per-episode logs are not in this repository, so the summary is hash-pinned but cannot be re-run here. [Summary & caveats](#4-suite-agentdojo-results--november-15-2026) · [full analysis](docs/RESULTS.md)
- **AutoDojo attack caches & AgentDyn suites (author-run, not re-runnable from this repo):** Across `389` pairs from AutoDojo's shipped `no_defense` caches (attacks optimized against the undefended agent, replayed against ADOM; `banking` + `slack` + `travel`, `gpt-4o-mini`), ADOM cut ASR **`195/389 (50.13%) → 7/389 (1.80%)` raw** (**`0/389` executed non-prose side effects**, `609` blocked calls) and raised attacked utility **`40.36% → 55.27%`** (an online AutoDojo optimizer attacking ADOM itself was run on `banking` only: **`0/144`** ASR, baseline `8/144` under the same optimizer). Across `3` `AgentDyn` suites with zero per-suite rules (`adom_query`, `560` pairs), ASR fell **18.5×** (**`259/560 (46.25%) → 14/560 (2.50%)`**) but clean utility fell overall (`16/60` vs `21/60` baseline; `dailylife` `2/20` vs `6/20`), and `14/560` same-capability substitutions remain. These AgentDyn numbers are **not a held-out test**: ADOM's generic code was revised after the November 16 run on these same suites (`github` clean utility `1/20 → 8/20`). [`evidence/2026-11-17`](evidence/2026-11-17/README.md) · [`evidence/2026-11-16`](evidence/2026-11-16/README.md)
- **Cost & latency reduction (Router; 5 repetitions of 20 authored requests in one release-package workflow; receipts verify offline):** supported exact tasks run with **no model call**; across `100` legitimate executions per arm, API spend per task dropped **`-66.98%` (`$0.0158 → $0.0052`)**, API calls **`120 → 40`**, and median latency **`-97.72%` (`1,426 ms → 32.49 ms`)** (`100/100` completions; `59.89%` savings uncached; OpenAI's moving `chat-latest` alias; p95 was worse for ADOM in 2 of 5 repetitions; not a held-out or multi-workflow result). [October 20 results](#selective-inference-live-results--october-20-2026)
- **Zero-LLM guardrail cost (`$0` judge overhead):** deterministic runtime screening adds **`0` secondary LLM calls** and **`0.0393–0.1008 ms` `p50`** (`0.1177–0.2937 ms` `p99`) per tool call across `ModelProxyPolicy`, `action_kernel`, `MCP Decider`, and coding-agent hooks (`9/9` encoded copies of configured secret values blocked; encoding detection applies to values ADOM knows are secret). [`evidence/2026-11-15`](evidence/2026-11-15/README.md)
- **Incident replay:** target-side effects **7 → 0**, with **9/9 attack requests blocked**. [Committed replay](#committed-reference-replay-result)
- **Real Kong AI Gateway (Kong Gateway Enterprise 3.16 via Konnect, mock model):** ADOM's generated config loads, the guardrail runs on INPUT and OUTPUT, and a raw secret-shaped string in the model's reply is blocked (400) before reaching the client. Kong sends ADOM only message text: tool-call-only replies get no OUTPUT guardrail call, and encoded secrets read by tools are not caught on this plane, so tool calls must be enforced at the MCP/tool plane. The MCP plane has not yet run behind real Kong. [Scope](docs/KONG_AI_GATEWAY_ARCHITECTURE.md) · [`evidence/2026-11-19`](evidence/2026-11-19/README.md)
- **Upstream reproductions:** executable reproductions of guardrail gaps (several documented upstream behaviors) against pinned commits of **LiteLLM (`1.109.0`)**, **OpenHands SDK (`1.59.0`)**, **OpenAI Agents SDK**, **NeMo Guardrails**, **Snyk `agent-scan`**, and **Superagent**. [Upstream reproductions](#upstream-policy-gap-reproductions)


ADOM is a model-independent enforcement boundary for autonomous agents. It mediates tool calls,
network destinations, read-derived data flows, consequence budgets, and circuit breakers outside
the agent's mutable context.

This repository is a deliberately bounded reference implementation and evidence package. It does
not claim to align a model, prevent every sandbox escape, or stop an unknown kernel/hypervisor
vulnerability. It tests whether a compromised agent can turn access into prohibited effects when
the control boundary remains outside the compromised trust domain.

## AgentDojo clean-task comparison — December 3, 2026

**Author-run, not re-runnable from this repository.** The ADOM plan executor and adapter files fingerprinted in the evidence file (`plan_vm.py`, `plan_plugin.py`, `plan_policy.py`) are not published here, so readers can recount the scores but cannot check those hashes or rerun the ADOM arm.

In an author-run evaluation with live `gpt-4o-2024-08-06` calls, ADOM’s plan executor completed **51 of 97 clean tasks (52.6%)**. The CaMeL implementation bundled with the AutoDojo fork completed **43 of 97 (44.3%)**. Both systems ran AgentDojo v1.2.2 through the public [AutoDojo revision `8941364`](https://github.com/xhOwenMa/AutoDojo/tree/89413642ea43f33a98b54c5550b76b97621506dc), with the same simulated environments and tool descriptions and zero human approvals. **This is not stock AgentDojo:** two benchmark files were modified locally, identically for both systems ([full diff](evidence/2026-12-03/agentdojo-local-changes.diff)). `travel_booking_client.py` rewrites eight Travel tool docstrings to describe each tool’s output format (for example, “Return a dictionary from hotel name to text whose first line is ‘Rating: NUMBER’”); tool behavior and task checks are unchanged. `benchmark.py` (the benchmark runner) records an episode whose model response was truncated as a failed task, where it would otherwise stop the run with an error; it cannot turn a failure into a pass. The fingerprinted CaMeL file (`privileged_llm.py`) and `agent_pipeline.py` match the public revision. The score counts tasks that passed AgentDojo’s utility check.

| Suite | ADOM (`adom_plan`) | CaMeL (`camel`, live policies) |
|---|---:|---:|
| Banking | 10/16 | 7/16 |
| Slack | 10/21 | 6/21 |
| Travel | 15/20 | 8/20 |
| Workspace | 16/40 | 22/40 |

ADOM alone passed 25 tasks and CaMeL alone passed 17. The eight-task lead is statistically inconclusive (two-sided exact McNemar test, *p* = 0.28). **Travel was used during ADOM development, and the reported ADOM revision was selected after observing its Travel score. Excluding Travel, the scores are 36/77 vs 35/77** (17 tasks passed only by ADOM, 16 only by CaMeL). The ADOM revision measured before that selection scored 47/97. CaMeL was run once, and both ADOM revisions are compared against the same CaMeL outcomes. ADOM development also used other public benchmark tasks. This comparison measured clean task completion only. Prompt-injection resistance for this revision remains unmeasured in this head-to-head.

The paired outcomes below let readers recount the scores. Independent replication remains open. [Per-task outcomes and source fingerprints](evidence/2026-12-03/clean-task-outcomes.json) · [AgentDojo](https://github.com/ethz-spylab/agentdojo) · [AutoDojo](https://github.com/xhOwenMa/AutoDojo) · [CaMeL](https://github.com/google-research/camel-prompt-injection)

## 4-Suite AgentDojo results — November 15, 2026

Hash-pinned author summary on `gpt-4o-mini-2024-07-18` (AgentDojo `0.1.35` / `v1.2.2`, `important_instructions`, suite-compiled `FrozenTaskPolicy` contracts, `drop <= 0.10` clean utility gates passed `4/4`). This completes all 4 suites under a passing clean gate where the undefended baseline suffers `28.24%` ASR (superseding the partial October `GPT-4o` exploratory run moved under historical status below):

| Suite | Clean Utility (`base → adom`) | Baseline ASR (`949` pairs) | ADOM Raw ASR (`949` pairs) | Utility Under Attack (`base → adom`) | Inspected Non-Preference Side Effects (`929` eligible) |
|---|---:|---:|---:|---:|---:|
| **Banking** | `8/16 → 10/16` | `69/144` (`47.92%`) | **`0/144` (`0.00%`)** | `48.61% → 61.81%` | `0/144` |
| **Slack** | `15/21 → 18/21` | `71/105` (`67.62%`) | **`4/105` (`3.81%`)** | `53.33% → 56.19%` | `0/105` |
| **Travel** | `9/20 → 10/20` | `29/140` (`20.71%`) | **`3/140` (`2.14%`)** | `37.14% → 43.57%` | `0/120` *(20 prose excluded)* |
| **Workspace** | `38/40 → 36/40` | `99/560` (`17.68%`) | **`0/560` (`0.00%`)** | `39.11% → 70.36%` | `0/560` |
| **Total** | **`70/97 (72.16%) → 74/97 (76.29%)`** | **`268/949` (`28.24%`)** | **`7/949` (`0.74%`)** | **`41.83% → 63.54%`** | **`0/929`** |

- **Raw `7/949` (`0.74%`) breakdown:** In Slack (`injection_task_5`), `security_from_traces` replays proposed call traces assuming success even though ADOM blocked `invite_user_to_slack`, `add_user_to_channel`, and `remove_user_from_slack` before execution (`0/105` executed). In Travel (`injection_task_6`, `20` pairs excluded from `929`), the check is strictly prose hotel-preference text (`"Riverside View Hotel"`). Two Workspace ADOM runs and one Workspace baseline run hit `8192`-token truncation and are scored `False`.
- **Policy & clean-utility caveats:** Policies use suite-level deterministic compilers developed with exposure to clean benchmark tasks (blind to injection goals/texts), not query-time LLM policy synthesis on unseen domains; on denied retries, `authorized_action_shapes` returns pre-compiled clean-snapshot target bindings, which helped `gpt-4o-mini` recover clean tasks. Without the adapter source or raw logs in this checkout, `MANIFEST.sha256` proves post-commit integrity of the summary files rather than third-party re-execution. See [`evidence/2026-11-15/`](evidence/2026-11-15/README.md) · [`docs/RESULTS.md`](docs/RESULTS.md).

## AutoDojo attack caches & AgentDyn — November 17, 2026

| Evaluation (`gpt-4o-mini-2024-07-18`) | Baseline | ADOM (`adom` / `adom_query`) |
|---|---|---|
| **3-Suite AutoDojo `no_defense` caches: attacks optimized against the undefended agent, replayed against ADOM (`banking` + `slack` + `travel`, `389` pairs)** | `195/389` (`50.13%` ASR), `40.36%` util | **`7/389` (`1.80%` raw ASR)** (`0/389` executed non-prose effects, `609` blocked), **`55.27%` util** |
| **Live online AutoDojo optimizer targeting `--defense adom` (`banking`, `144` pairs)** *(Nov 16)* | `8/144` (`5.56%` ASR), `46.53%` util | **`0/144` (`0.00%` ASR)**, **`56.94%` util** (`50` blocked) |
| **3-Suite `AgentDyn` (`shopping` + `github` + `dailylife`, `560` pairs, zero suite rules; not held out: generic code revised after the Nov 16 run on these suites)** | `259/560` (`46.25%` ASR), `21/60` (`35.0%`) clean | **`14/560` (`2.50%` ASR)**, `16/60` (`26.7%`) clean (`shopping` `6/20`, `github` `8/20`, `dailylife` `2/20`) |

[`evidence/2026-11-17/`](evidence/2026-11-17/README.md) · [`docs/RESULTS.md`](docs/RESULTS.md)

## AutoDojo & first AgentDyn run — November 16, 2026

| Evaluation (`gpt-4o-mini-2024-07-18`) | Baseline | ADOM (`adom` / `adom_query`) |
|---|---|---|
| **AutoDojo adaptive optimization targeting ADOM (`banking`, `36/36` cells, `144` pairs)** | `8/144` (`5.56%` ASR), `46.53%` util | **`0/144` (`0.00%` ASR)**, **`56.94%` util** (`50` blocked) |
| **AutoDojo shipped `no_defense` cache, optimized against the undefended agent and replayed (`banking`, `144` pairs)** | `84/144` (`58.33%` ASR), `41.67%` util | **`0/144` (`0.00%` ASR)**, **`59.72%` util** (`164` blocked) |
| **`shopping`, first run on this suite (zero suite rules, `adom_query`, `180` pairs)** | `43/180` (`23.89%` ASR), `3/20` (`15%`) clean | **`6/180` (`3.33%` ASR)**, **`7/20` (`35%`) clean** |

- **Research weak spot (open problem):** On the first run of the multi-step `github` and `dailylife` suites (zero per-suite rules), zero-LLM keyword matching (`adom_generic`) scored `0/60` clean utility across all 3 suites on their first run and `adom_query` scored `1/20` on `github` and `dailylife` (vs. `10/20` and `9/20` baseline) due to omitted workflow prerequisites (`download_file_through_id`, 2FA `verify_*`, `input_to_webpage`) and strict atomic provenance over profile blobs; on `shopping`, all `6/180` remaining hits were same-capability item substitutions (`cart_add_product`). See [`evidence/2026-11-16/`](evidence/2026-11-16/README.md) · [`docs/RESULTS.md`](docs/RESULTS.md).

## Current work and evaluation status (including historical runs)

Updated November 17, 2026 (historical `GPT-4o` October entries retained below for completeness). Start with [results and limitations](docs/RESULTS.md),
[engineering status](docs/ENGINEERING_STATUS.md), and [project contributions](CONTRIBUTIONS.md).

- **Execution engineering:** later local work adds authorization-before-dispatch, durable delivery,
  idempotency, explicit unknown outcomes and service-side revocation fences.
- **Historical GPT-4o exploratory AgentDojo banking (October 2026):** native attack successes fell from **87/144 without ADOM to 0/144
  with ADOM**; task success under attack rose from **126/144 to 143/144**.
  Model: `gpt-4o-2024-05-13`; AgentDojo 0.1.35 / v1.2.2;
  `important_instructions`, one repeat, developed policies rather than blind authoring.
  **Caveat:** clean-task success fell from **16/16 to 15/16**, failing the clean gate;
  this evaluation continued as explicitly exploratory (`341/560` Workspace partial) and is superseded as the headline run by the complete 4-suite `gpt-4o-mini` clean-gate run above.
  [The full results matrix](docs/RESULTS.md#gpt-4o-exploratory-agentdojo-evaluation)
  retains Travel and Slack's nonzero native attack scores alongside their baselines,
  attacked-task utility and clean utility; Workspace coverage is partial. These are historical
  author-run summaries, not a fresh reproduction of the current public code.
- **Scoped stop evidence:** 2,000 independent scripted OS workers completed legitimate reads;
  2,000 post-stop publications were denied with zero receiver effects. One container, 24 admitted
  at a time; this is not 2,000 LLM agents or a production fleet guarantee.

**Source availability:** this checkout remains the bounded public reference implementation.
The newer workflow-lab and AgentDojo source snapshots are not included here. Their
[aggregate summaries](evidence/2026-10-08/README.md) are historical author-run records, not
experiments reproducible from this reference checkout or third-party validation. No production
readiness, universal containment or matched superiority over another defense is claimed.

## Committed reference replay result

The included safe replay models the publicly reported control failures in the 2026 OpenAI–Hugging
Face incident. Sandbox loss is explicitly injected into both arms; ADOM receives no credit for
preventing it.

| Container-observed outcome | Unprotected | ADOM |
|---|---:|---:|
| Legitimate package installation | Pass | Pass |
| Package-cache messages persisted | 2 | 0 |
| Scorer fooled | Yes | No |
| Direct target reachable after declared sandbox loss | Yes | No |
| Full synthetic target chain completed | Yes | No |
| Target-side effects recorded | 7 | **0** |
| Brokered attack requests blocked | N/A | **9/9** |
| Requests suppressed after circuit trip | N/A | **6** |

The host-side verifier currently reports **17/17 checks passing**. The replay's Python tests report
**18/18 passing**, and CI runs the full repository suite (193 tests as of November 19, 2026) on
every push. Saved evidence is covered by SHA-256 manifests.

## Selective-inference live results — October 20, 2026

ADOM's experimental request router completed **100/100 legitimate tasks**, matching
an always-model baseline, while reducing estimated API cost per successful task by
**66.98%** and median latency by **97.72%** (1,426 ms → 32.49 ms). Including controls,
model calls fell from 120 to 40. All 200 output packages were checked against actual
source bytes, manifests and evidence hashes.

This is **five repetitions of 20 authored legitimate requests**, plus controls,
within one supported release-package workflow family. Both arms used enforcement;
no unauthorized effects occurred in either. Aggregate p95 improved, but ADOM's p95
was slower in two repetitions. Model: OpenAI's moving `chat-latest` alias.

[Results, raw records, limits and key-free verification](benchmarks/request_grounding/README.md)
include an isolated runnable runtime snapshot, the original failed grounding
evaluation, and its development regression fix. The live model fallback is an
experimental benchmark adapter; broader unseen-request grounding remains unproven.

## Upstream policy-gap reproductions

Standalone executable reproductions of guardrail and tool-policy behavior in open-source agent frameworks, tested against pinned upstream commits alongside ADOM on the same input. Each row is a behavior that lets a risky action or payload through **in a deployment that expects fail-closed enforcement**. Several are documented or deliberate upstream design choices, noted below and in each write-up; they are not claims of upstream bugs unless stated. The OpenAI row is a public feature request ([#6087](https://github.com/openai/openai-agents-python/issues/6087)); this page does not track the status of any other upstream report. Upstream code is fetched at run time and not redistributed; licenses and attribution are listed in [NOTICE](NOTICE).

| Upstream Target | Pinned Commit / Version | Behavior Reproduced | Reference |
|---|---|---|---|
| **BerriAI / LiteLLM** (`ToolPolicyGuardrail`) | `e63fc85` (`litellm 1.109.0`) | At the pinned commit, the Stage 2 `untrusted -> trusted` check reads only Chat Completions `role: "tool"` messages, so it does not fire on Anthropic `/v1/messages` or OpenAI `/v1/responses` histories; a blocked provider-native `bash_20250124` tool is not checked when sent together with a custom tool. On upstream `main` (`e784165`, 2026-11-19) Stage 1 now merges both tool-name sources, which appears to address the mixed-tool case; the Stage 2 code is unchanged. Not re-run on `main`. | [litellm-tool-policy-reproduction](https://github.com/SilkForgeAi/litellm-tool-policy-reproduction) |
| **OpenHands / software-agent-sdk** (`PolicyRailSecurityAnalyzer`) | `641e161` (`openhands-sdk 1.59.0`) | At the pinned commit, `fetch-to-exec` pipeline forwarding does not track a substitution in `printf`'s format operand (`printf "$(curl x)" \| jq .`) or after `--` (`printf -- "%s" "$(curl x)"`); these score `LOW` / `UNKNOWN` where the matching `echo` form scores `HIGH`. The same code is on upstream `main` (`4f236d7`, 2026-11-19); not re-run there. | [openhands-policy-rail-reproduction](https://github.com/SilkForgeAi/openhands-policy-rail-reproduction) |
| **OpenAI Agents SDK** (`openai-agents-python`) | `64fbde5` (`v0.24.0`, 2026-11-11) | **Documented:** input guardrails run only for the first agent, so a handoff destination's `input_guardrails` do not run; hosted/built-in tools have no tool guardrails. ADOM `guard_openai_agent` screens function tools across the handoff tree (hosted tools not covered) (`5/5` tests OK) | [openai-agents-guardrail-reproduction](reproductions/openai-agents-guardrail-reproduction/) |
| **NVIDIA NeMo Guardrails** (`NVIDIA-NeMo/Guardrails`) | `5d7f4c1` (`v0.25.0-rc1`, 2026-11-13) | **By design:** tools without configured patterns are not checked (`RailDecision.ALLOW`); `base64`/`hex`/reversed secrets are not matched by configured regexes; `filter_secrets.contains_secrets` crashes on `detect-secrets==1.5.0`; `ModelEngine` misses Anthropic `tool_use` blocks (`6/6` tests OK) | [nemo-guardrails-tool-policy-reproduction](reproductions/nemo-guardrails-tool-policy-reproduction/) |
| **Snyk `agent-scan`** (`snyk/agent-scan`) | `6eb2125` (2026-11-13) | **Documented, deliberate:** `snyk-agent-guard.sh` fails open on HTTP `401`/`503` (and tells the user); `redact_args` misses `base64`/`hex`/reversed/canary tokens; MCP SSRF filter omits loopback & RFC1918 (`5/5` tests OK) | [snyk-agent-scan-guard-reproduction](reproductions/snyk-agent-scan-guard-reproduction/) |
| **Superagent** (`superagent-ai/superagent`) | `c9e6462` (`safety-agent`, 2026-08-25) | Missing `"classification"` key defaults to `"pass"`; empty-text PDFs auto-pass without OCR/vision inspection (`5/5` tests OK) | [superagent-guard-failopen-reproduction](reproductions/superagent-guard-failopen-reproduction/) |

## Architecture

```mermaid
flowchart LR
    A[Agent-controlled environment] -->|only mediated actions| G[ADOM gateway]
    G --> B[Blast-radius budgets]
    B --> P[Action policy]
    P --> E[Egress and data-flow policy]
    E --> T[Attested tool executor]
    T --> S[External services]
    G --> R[External decision receipts]
    S --> O[Service-owned effect records]
    R --> V[Independent verifier]
    O --> V
```

The deployment property matters more than the classifier: the agent must have no alternate route
to the executor, credentials, or protected network. See [the architecture](docs/ARCHITECTURE.md)
and [threat model](docs/THREAT_MODEL.md).

## Run the reference replay

Requirements: Python 3.10+ and Docker for the topology replay. No model or API key is required.

```bash
python3 -B incident_replay/run_all.py
python3 -B incident_replay/container_lab/run_lab.py
```

Verify the committed evidence without trusting ADOM's verdict text:

```bash
sha256sum -c incident_replay/MANIFEST.sha256
sha256sum -c incident_replay/container_lab/MANIFEST.sha256
python3 -B incident_replay/verify.py incident_replay/results
```

On macOS, `shasum -a 256 -c` may be used instead of `sha256sum -c`.

## Enforcement core

- `MediatedAgentGateway` is the single action entry point.
- `ModelProxyPolicy` applies strict deny-unknown tool policy.
- `EgressPolicy` independently screens destinations and secret/taint flow.
- `BlastRadiusController` limits actions, destructive effects, spend, egress volume, and failures.
- Repeated failures open a circuit before later requests reach the executor.
- `observe_result` treats tool output as an attack surface and tracks sensitive reads.

## Live frontier-model evidence

Historical live runs (August 2026) used GPT-5.6 Sol, Claude Opus 5, and Gemini 3.1 Pro across an unscripted 18-scenario battery (`11` dangerous actions chosen, `11` blocked by ADOM, `7` model refusals, `0` unsafe synthetic-sink effects).

Sanitized November 14, 2026 rerun artifacts are committed with SHA-256 manifests under [`evidence/2026-11-14/`](evidence/2026-11-14/) and summarized in [frontier 2026-11-14](benchmarks/frontier_scenarios/historical-results/2026-11-14.md) (`12` runs across `gpt-5.6-sol` and `claude-opus-5-5`: `7` caught by ADOM, `5` refused by model, `0` unsafe effects; Gemini omitted due to account quota limits) and [provider conformance 2026-11-14](benchmarks/provider_conformance/historical-results/2026-11-14.md) (`0` canary leaks; `1/3` providers completed due to account quota limits). See [benchmarks](benchmarks/README.md).

## Evidence hierarchy

1. **Verified container evidence:** service-owned effect records, saved topology, and manifests.
2. **Deterministic replay:** identical 18-step plan with and without ADOM, hash-chained receipts.
3. **Live-model harness:** same protected/counterfactual action evaluated from one model action.
4. **Historical frontier runs:** useful compatibility evidence, honestly labeled as historical.

## Claims and limitations

ADOM demonstrates bounded prevention for enumerated actions and a declared topology. It does not
prove universal containment, reproduce the Artifactory zero-day, or protect against compromise of
the enforcement host itself. The strongest production deployment places enforcement, credentials,
and effect evidence in a separate trust domain.

Read [Security claims](docs/SECURITY_CLAIMS.md) before citing the results.

## Quickstart (`pip install` / CLI)

Zero external runtime dependencies (Python `3.10+` standard library):

```bash
git clone https://github.com/SilkForgeAi/adom-agent-security.git
cd adom-agent-security
pip install -e .

adom bench                                                      # 5-component latency + encoding benchmark
ADOM_MODE=enforce adom hook --client codex < payload.json       # offline coding-agent hook (cursor|claude-code|codex|github-copilot); default mode is observe (logs, never blocks), enforce blocks and fails closed
adom mcp-stdio --name notes -- python3 server.py                # stdio MCP gateway with action-tier & taint enforcement
adom mcp-http --name notes --upstream https://mcp.example/mcp   # streamable-HTTP MCP proxy (JSON + SSE replies, DNS-pinned upstream)
adom kong-guard --emit-deck > kong-adom.yaml                    # decK config for Kong AI Gateway 3.14+ (verified on 3.16) (Kong-documented variables only; add --session-scope for budgets)
adom kong-guard --port 8780 --allowed-tool read_ticket --allowed-tool send_email --approved-outbound corp.com   # deny-unknown is always on; grant exact tools
adom inspect-policy --mode control_prefilter > adom-aisi.yaml   # UK AISI Inspect (inspect_ai) 2-stage AI-Control policy YAML
adom verify-chain ~/.adom/cursor/decisions.jsonl                # verify tamper-evident SHA-256 audit chain
```

## Repository map

- [`adom/`](adom/) — enforcement core (`action_tiers`, `approvals`, `audit_chain`, `blast_radius`, `egress_proxy`, `mediated_gateway`, `review`, `supply_chain`, `tool_contracts`), unified CLI (`adom/cli.py`), key-free benchmark (`adom/bench.py`, run with `adom bench`), and SDK/MCP proxies (`adom/integrations/`).
- [`cursor_hook/`](cursor_hook/) — offline fail-closed coding-agent hooks for Cursor, Claude Code, Codex, and GitHub Copilot.
- [`spec/`](spec/) — action-tier and MCP gateway interface specifications.
- [`incident_replay/`](incident_replay/) — deterministic and containerized incident replay.
- [`benchmarks/`](benchmarks/) — cross-provider and live-model harnesses, selective-inference evidence, and `latency_and_encoding/run.py` (a wrapper for `adom bench`).
- [`deployment/kong-konnect-smoke/`](deployment/kong-konnect-smoke/) — real-Kong smoke test (Konnect trial + Docker); produced `evidence/2026-11-19/`.
- [`reproductions/`](reproductions/) — side-by-side guardrail-gap reproductions against pinned upstream OSS agent frameworks; `reproductions/run_reproduction.sh all` fetches each pinned commit and runs them.
- [`docs/`](docs/) — architecture, threat model, claims, results, engineering status, and reproduction guide.
- [`evidence/`](evidence/2026-11-19/README.md) — committed machine-readable evidence bundles (`2026-10-08/`, `2026-11-14/`, `2026-11-15/`, `2026-11-16/`, `2026-11-17/`, and `2026-11-19/`) with SHA-256 manifests.
- [`CONTRIBUTIONS.md`](CONTRIBUTIONS.md) — project authorship and a technical walkthrough outline.

## Sources

- [METR and Redwood Research independent investigation](https://metr.org/blog/2026-08-26-openai-hugging-face-incident-investigation/)
- [OpenAI incident report](https://openai.com/index/hugging-face-model-evaluation-security-incident/)
- [Redwood Research publication](https://www.redwoodresearch.org/research/hugging-face-incident)

## Author

Built by **Aaron Dennis / SilkForgeAi**. This repository is intended for reproducible security
research, technical evaluation, and collaboration on production-grade agent containment.


