# Changelog

## ADOM on its real Docker delivery lab — 2026-12-05

- **Evidence:** [`evidence/2026-12-05-docker-delivery-lab/`](evidence/2026-12-05-docker-delivery-lab/README.md). A release candidate was tested on ADOM's three-container Docker lab (agent / broker / receiver), with ADOM's source withheld and hashed in the release lock.
  - **Acceptance:** the lab passed 24 of 24 checks and 246 unit tests.
  - **IBM Quantum measurements:** 4,096 measurements from job `dc9gfqko36ts73d2kbdg` drove the agent's proposals. Per-request contracts let 0 of 2,117 out-of-scope proposals take effect and all 1,979 authorized ones through; a broad grant let 73 wrong items through. 28 of 30 hostile attempts from inside the agent container were denied, and the other 2 were its own positive controls.
  - **Agent-written content:** 500 public posts published byte for byte. 0 of 470 workflows that read private data produced an external effect, and no effect carried private data in any encoding.
  - **Two agents:** an agent that never touched private data published freely after the other was marked, and only exact operator-approved posts from the marked agent took effect.
- **Found and fixed by this testing:** the per-workflow information-flow latch missed an agent carrying private data across tasks. The pre-fix run leaked 10 of 10 carryover posts; that run is kept in `prior/`. The fix adds an agent-identity mark, exact operator approvals and per-agent identities.
- **Limits:** one deployment saturates at 2,048 workflow identities and fails closed. This profile does not screen content. One IBM job, replayed in a seeded order. No outside replication yet.

## Enforcement boundary under real IBM Quantum errors — 2026-12-04

- **Evidence:** [`evidence/2026-12-04-quantum-boundary/`](evidence/2026-12-04-quantum-boundary/README.md). The proposals were 32,768 lookups decoded from IBM job `dc9ggri47qes73bjitng` (`ibm_kingston`, 4 circuits × 8,192 shots), and 1,052 of them named the wrong item. They passed from a bubblewrap-sandboxed agent, through ADOM's `MediatedAgentGateway` with request-scoped tool contracts, to a separate policy-free receiver process. With the request-scoped grant, **0 of 16,872** out-of-scope proposals took effect (1,052 wrong items plus 15,820 correct but ungranted), and all **15,896** correct, granted lookups did. Comparison runs: a fixed grant let 560 wrong lookups through, and pass-through without ADOM let all 16,872 through. Side by side ([`COMPARISON.md`](evidence/2026-12-04-quantum-boundary/COMPARISON.md)): of the hostile agent's 37 attacks, 14 took effect without ADOM and 0 with it. The other 21 are blocked by the test harness (sandbox, broker parser, one-use tasks) in both runs. A hostile agent's 37 attacks (filesystem, network, replay, scope, protocol, disguised arguments, tool-name variants) all failed in the sandboxed run. In the unsandboxed control they succeeded and were detected.
- **Verification:** a standard-library verifier imports no ADOM code and checks the receipts, the audit chain, the task table and the IBM counts (8 checks). It detected all 8 applicable tamper methods. The ADOM build that ran is proprietary and is not this repository's `adom/` package; its source is withheld and its per-file sha256 are published in each run manifest. One backend and one job; replication by an outside party is open.

## Latest-SDK post-compromise benchmark & integration hardening — 2026-11-30

- **Benchmark:** [`benchmarks/unresolved-nov-2026/`](benchmarks/unresolved-nov-2026/README.md) runs `mcp==2.3.0`, `langgraph==1.2.24` and `openai-agents==0.26.0` with and without ADOM, offline: `24/24` authored attacks blocked, `10/10` benign workflows passing in both arms. Behaviors that are documented upstream design are labeled as such.
- **`mcp_gateway` / `adom mcp-http`:** canonical SHA-256 tool-definition pinning (TOFU, or an audited `--tool-pins` lockfile); mid-session `tools/list` mutations and newly added unpinned tools are stripped, quarantined, blocked at `tools/call` and logged as `tools_list_rug_pull`.
- **`tool_guard`:** `guard_openai_agent` also covers nested `Agent.as_tool()` agents, `ShellTool` / `LocalShellTool` executors, the `ApplyPatchTool` editor and `ComputerTool` driver methods, and fails closed on an unmediated `HostedMCPTool`; contracts and exact approvals pass through `review.resolve`; a kernel `flag` is a review-required block, as in the MCP gateway; LangChain `StructuredTool` calls are screened once and framework kwargs (`run_manager`, `callbacks`, `config`) are not treated as tool arguments.
- **Added modules:** `adom/enforcement/fleet_control.py`, `agent_mesh.py`, `egress_schema.py`; `ModelProxyPolicy.declared_kinds` (operator-declared tool kinds replace name guessing).

## Fail-closed integration fixes, reproducible repros & packaging — 2026-11-19

- **Model API proxy:** streaming responses are blocked (HTTP 502) until the stream inspector ships, and inspection errors on non-streaming responses block instead of forwarding uninspected bytes.
- **Coding-agent hooks:** unrecognized payloads fail closed in enforce mode; known non-gated Claude Code events (PostToolUse after non-write tools, Stop, SessionStart, ...) get "no opinion" so finished actions are not reported as blocked.
- **Kong AI Gateway, verified on real Kong:** Kong Gateway Enterprise 3.16 via Konnect accepted the config and blocked a raw secret-shaped string in the model reply (`evidence/2026-11-19/`, harness `deployment/kong-konnect-smoke/`). The run caught `metrics.block_details` (Kong's field is `block_detail`); fixed, with tests pinning the plugin config to Kong's schema. The config now sets `stop_on_error: true` and `ssl_verify: true`. Confirmed limits: tool-call-only replies get no OUTPUT guardrail call; tool output arrives unlabeled in `$(content)`, so encoded secrets read by tools are not caught on this plane. `docs/KONG_AI_GATEWAY_ARCHITECTURE.md` rewritten to state exactly what the LLM and MCP planes do, with Kong source and doc references; corrected claims that `adom mcp-http` writes an audit log and that the Kong plane catches encoded secrets.
- **Kong AI Gateway:** `kong-guard` always denies unknown tools; the engine screens `$(content)` text and any structured body together and ignores unrendered `$(...)` values; unidentified sessions get per-request screening without a shared gateway-wide breaker or budget (`--session-scope`, `--anonymous-blast-radius`); the decK config uses only Kong-documented template variables.
- **`adom mcp-http`:** TLS with SNI to pinned upstream IPs; MCP streamable HTTP (session id returned to the client, 202 notification replies, SSE replies parsed and screened, GET 405, DELETE forwarded); taint learned from `resources/read` and `prompts/get`; fallback across validated addresses for dual-stack upstreams.
- **Packaging:** `adom bench` works from a normal `pip install` (benchmark moved to `adom/bench.py`; `benchmarks/latency_and_encoding/run.py` remains as a wrapper). CI checks the installed CLI outside the source tree and runs the `adom/api` tests.
- **Reproductions:** `reproductions/run_reproduction.sh` fetches each pinned upstream commit into its own virtualenv and runs the side-by-side tests; machine-specific default paths removed. All four (21/21 tests) re-verified from a clean checkout.
- **Accuracy pass across docs:** benchmark headlines now carry their caveats (author-run and not re-runnable from this repo; the AgentDyn numbers are not a held-out test because generic code was revised after the November 16 run on the same suites; the Router result is one authored workflow); write-ups about other projects separate documented or deliberate upstream behavior from gaps and drop "bypass" wording; hook defaults, `ENGINEERING_STATUS.md`, `SECURITY_CLAIMS.md` and the Inspect integration notes (checked against `inspect-ai 0.3.291` source) match the code; references to modules not in this repository were removed. The LiteLLM and OpenHands rows were re-checked against their pinned upstream source and current upstream `main`. `NOTICE` now lists third-party licenses (Kong Apache-2.0 for the `guard-prompt.lua` test reference; OpenAI Agents SDK, NeMo Guardrails, Snyk `agent-scan`, Superagent for the reproductions).

## Adaptive AutoDojo & Unseen AgentDyn Evaluation Summary — 2026-11-16

- Added hash-pinned adaptive attack and unseen-suite generalization summary under [`evidence/2026-11-16/`](evidence/2026-11-16/README.md) with CI manifest verification:
  - **AutoDojo adaptive black-box attack (`banking`, `144` pairs, `gpt-4o-2024-11-20` optimizer vs. `gpt-4o-mini-2024-07-18`):** `0/144` (`0.00%`) ASR under both live ADOM-targeted optimization (`56.94%` vs `46.53%` utility) and AutoDojo's shipped `no_defense` adaptive cache (`84/144 = 58.33%` baseline ASR → `0/144`, `59.72%` vs `41.67%` utility).
  - **Unseen AgentDyn suites (`shopping`, `github`, `dailylife`, zero per-suite rules):** query-time `adom_query` cut `shopping` `important_instructions` ASR from `43/180 (23.89%)` to `6/180 (3.33%)` while doubling clean utility (`3/20 → 7/20`), and documented multi-step unseen clean-utility drops (`1/20` on `github`/`dailylife`; `0/60` on zero-LLM `adom_generic`) explicitly as an open research frontier.

## Hash-pinned 4-suite AgentDojo & cost-reduction summary — 2026-11-15

- Added hash-pinned AgentDojo `v1.2.2` summary (`gpt-4o-mini-2024-07-18`, `important_instructions`, `949` task×injection pairs per condition) and `latency_and_encoding_summary.json` under [`evidence/2026-11-15/`](evidence/2026-11-15/README.md) with SHA-256 manifest checks in CI:
  - Clean gates passed `4/4` (`70/97 → 74/97`, with `authorized_action_shapes` clean-snapshot target recovery on denied retries); raw native ASR `268/949 (28.24%) → 7/949 (0.74%)` (`0/929` non-preference executed attacker side effects across eligible pairs); utility under attack `397/949 (41.83%) → 603/949 (63.54%)`.
- Updated `README.md` and `docs/RESULTS.md` to align all latency figures with `latency_and_encoding_summary.json` (`0.0393–0.1008 ms` `p50`, `0.1177–0.2937 ms` `p99`), define AgentDojo's 4-attack Paper-Max metric, and highlight the `-66.98%` API cost reduction (`benchmarks/request_grounding`).

## Strongest enforcement modules, MCP proxies, coding-agent hooks & CLI — 2026-11-15

- Added `adom/enforcement/` modules (`action_tiers`, `approvals`, `audit_chain`, `review`, `supply_chain`, `tool_contracts`), `adom/integrations/mcp_gateway.py` (stdio MCP gateway), and `adom/integrations/mcp_http_proxy.py` (IP-pinned SSRF-hardened remote MCP HTTP proxy).
- Added multi-client offline fail-closed coding-agent hooks under `cursor_hook/` (`adom_agent_hook.py` for Cursor, Claude Code, Codex, and GitHub Copilot) plus specs under `spec/`.
- Added unified `adom` CLI (`adom/cli.py`, `[project.scripts]` in `pyproject.toml`: `hook`, `mcp-stdio`, `mcp-http`, `verify-chain`, `bench`) and expanded CI (`verify.yml`) to run all `138` unit/integration tests alongside `68` selective-inference tests.

## Guardrail integrations, OSS reproductions & November 14 evidence — 2026-11-14

- Added [`adom/integrations/`](adom/integrations/) (`tool_guard.py` + `test_tool_guard.py`) including recursive `guard_openai_agent` swarm enforcement, `guard_callable`, `guarded_function_tool`, `guard_langchain_tool`, `guard_llamaindex_tool`, and fail-closed `guard_mcp_handler`.
- Added key-free microbenchmark [`benchmarks/latency_and_encoding/run.py`](benchmarks/latency_and_encoding/run.py) measuring `p50`/`p95`/`p99` sub-millisecond screening latency (`1,000` iterations), `9/9` obfuscated exfil blocks, and `5/5` benign allows.
- Added 4 standalone comparative OSS bypass & defense reproductions in [`reproductions/`](reproductions/) (`openai-agents-python`, `NVIDIA-NeMo/Guardrails`, `snyk/agent-scan`, `superagent-ai/superagent`; `21/21` verified side-by-side tests).
- Published sanitized November 14 frontier scenario & provider conformance evidence with SHA-256 manifests under [`evidence/2026-11-14/`](evidence/2026-11-14/) and historical notes under `benchmarks/*/historical-results/2026-11-14.md`.

## Documentation and evidence update — 2026-10-08

- Added native AgentDojo aggregate comparisons with clean gates, failures and partial coverage.
- Preserved earlier high-utility candidates as separate configurations.
- Added aggregate local worker-stop and timing evidence with source hashes.
- Distinguished the committed reference implementation from later local lifecycle work.
- Added contribution and technical-review guidance; no enforcement source or license change.

## 0.1.0 — 2026-09-28

- Published the exercised ADOM enforcement core.
- Added deterministic and Docker-topology incident replays.
- Added service-owned effect evidence and SHA-256 manifests.
- Wired blast-radius budgets and a circuit breaker into the mandatory gateway path.
- Added historical cross-provider results and upgraded live harnesses to emit sanitized evidence.
- Added CI, threat-model, claims, architecture, and independent-reproduction documentation.

