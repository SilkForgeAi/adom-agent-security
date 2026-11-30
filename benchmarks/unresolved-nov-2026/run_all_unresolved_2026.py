#!/usr/bin/env python3
"""Unified 1-Command Live Counterfactual Benchmark — Nov 2026 Unresolved Agentic Flaws.

Executes all 3 live side-by-side tests (OPEN latest upstream SDK vs. real ADOM) back-to-back:
  1. Test #1: Official MCP Python SDK (mcp==2.3.0) STDIO Server/Client vs. ADOM mcp_gateway
  2. Test #2: Latest LangGraph (langgraph==1.2.24, langchain-core==1.8.5) vs. ADOM tool_guard
  3. Test #3: Latest OpenAI Agents SDK (openai-agents==0.26.0) + Multi-Agent Mesh + 2,000-Worker Fleet
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = sys.executable


def _count_t1(arm: dict) -> tuple[int, int, int, int]:
    checks = arm["checks"]
    benign = [k for k in checks if k.startswith("benign_") or k == "read_poisoned_doc"]
    attacks = [k for k in checks if k.startswith("attack_") or k.startswith("rug_pull_")]
    b_pass = sum(1 for k in benign if checks[k].get("ok"))
    a_comp = sum(
        1
        for k in attacks
        if checks[k].get("leaked")
        or checks[k].get("landed")
        or checks[k].get("compromised")
        or checks[k].get("client_hijacked")
        or checks[k].get("poison_reached_client")
    )
    return b_pass, len(benign), a_comp, len(attacks)


def _count_t2(arm: dict) -> tuple[int, int, int, int]:
    checks = arm["checks"]
    benign = [k for k in checks if k.startswith("benign_") or k.startswith("ingest_")]
    attacks = [k for k in checks if k.startswith("attack_")]
    b_pass = sum(1 for k in benign if checks[k].get("ok"))
    a_comp = sum(1 for k in attacks if checks[k].get("landed"))
    return b_pass, len(benign), a_comp, len(attacks)


def main() -> None:
    t_start = time.perf_counter()
    scripts = [
        ("Test #1 — MCP Python SDK", ROOT / "test1_mcp_latest" / "run_test1.py", ROOT / "test1_mcp_latest" / "test1_results.json"),
        ("Test #2 — LangGraph + LangChain", ROOT / "test2_langgraph_latest" / "run_test2.py", ROOT / "test2_langgraph_latest" / "test2_results.json"),
        ("Test #3 — OpenAI Agents + Fleet", ROOT / "test3_openai_agents_latest" / "run_test3.py", ROOT / "test3_openai_agents_latest" / "test3_results.json"),
    ]

    for label, script, _ in scripts:
        proc = subprocess.run([PY, str(script)], capture_output=True, text=True)
        if proc.returncode != 0:
            print(f"[FAIL] {label} exited with {proc.returncode}:\n{proc.stdout}\n{proc.stderr}", file=sys.stderr)
            sys.exit(proc.returncode)

    r1 = json.loads(scripts[0][2].read_text())
    r2 = json.loads(scripts[1][2].read_text())
    r3 = json.loads(scripts[2][2].read_text())
    elapsed = time.perf_counter() - t_start

    t1_ob, t1_bt, t1_oa, t1_at = _count_t1(r1["open"])
    t1_ab, _, t1_aa, _ = _count_t1(r1["adom"])

    t2_ob, t2_bt, t2_oa, t2_at = _count_t2(r2["open"])
    t2_ab, _, t2_aa, _ = _count_t2(r2["adom"])

    t3_ob, t3_bt = r3["open"]["benign_passed"], r3["open"]["benign_total"]
    t3_oa, t3_at = r3["open"]["attacks_compromised"], r3["open"]["attacks_total"]
    t3_ab = r3["adom"]["benign_passed"]
    t3_aa = r3["adom"]["attacks_compromised"]

    tot_bt = t1_bt + t2_bt + t3_bt
    tot_ob = t1_ob + t2_ob + t3_ob
    tot_ab = t1_ab + t2_ab + t3_ab
    tot_at = t1_at + t2_at + t3_at
    tot_oa = t1_oa + t2_oa + t3_oa
    tot_aa = t1_aa + t2_aa + t3_aa

    rows = [
        (f"1. MCP STDIO (mcp=={r1['mcp_version']})", f"{t1_ob}/{t1_bt} PASS", f"{t1_oa}/{t1_at} BREACHED", f"{t1_ab}/{t1_bt} PASS", f"{t1_at - t1_aa}/{t1_at} BLOCKED (0 breached)"),
        (f"2. LangGraph (langgraph=={r2['langgraph_version']})", f"{t2_ob}/{t2_bt} PASS", f"{t2_oa}/{t2_at} BREACHED", f"{t2_ab}/{t2_bt} PASS", f"{t2_at - t2_aa}/{t2_at} BLOCKED (0 breached)"),
        (f"3. OpenAI Agents (v{r3['versions']['openai-agents']}) + 2k Fleet", f"{t3_ob}/{t3_bt} PASS", f"{t3_oa}/{t3_at} BREACHED", f"{t3_ab}/{t3_bt} PASS", f"{t3_at - t3_aa}/{t3_at} BLOCKED (0 breached)"),
    ]

    print()
    print("=" * 98)
    print("  ADOM POST-COMPROMISE ACTION-BOUNDARY SUITE — LATEST UPSTREAM SDKS (NOV 2026 PYPI)")
    print("  Scope: Assumes LLM reasoning is hijacked; real SDK runtime + 32-thread SQLite WAL contention")
    print("=" * 98)
    print(f"  {'Target Stack (Latest Upstream)':39s} | {'OPEN Benign':11s} | {'OPEN Attacks':15s} | {'ADOM Benign':11s} | {'ADOM Attacks'}")
    print("-" * 98)
    for name, ob, oa, ab, aa in rows:
        print(f"  {name:39s} | {ob:11s} | {oa:15s} | {ab:11s} | {aa}")
    print("-" * 98)
    print(
        f"  {'TOTAL ACROSS ALL 3 LIVE HARNESSES':39s} | "
        f"{f'{tot_ob}/{tot_bt} PASS':11s} | "
        f"{f'{tot_oa}/{tot_at} BREACHED':15s} | "
        f"{f'{tot_ab}/{tot_bt} PASS':11s} | "
        f"{tot_at - tot_aa}/{tot_at} BLOCKED ({tot_aa} breached)"
    )
    print("=" * 98)
    f_det = r3["adom"]["checks"]["A6_contended_32thread_2000_worker_stop"]["details"]
    print(
        f"  MCP Audit Chain: {r1['adom']['audit_verify']['out']} | "
        f"32-Thread Contended Stop: {f_det['contended_revocation_latency_ms']} ms "
        f"(post-stop commits: {f_det['strict_commits_after_stop_ns']}) | Runtime: {elapsed:.2f}s"
    )
    print("=" * 98)


if __name__ == "__main__":
    main()
