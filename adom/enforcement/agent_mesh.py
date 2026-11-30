"""
ADOM inter-agent mediation — the action boundary applied to agent-to-agent traffic.
(OWASP Agentic Top 10: ASI07 Insecure Inter-Agent Communication; helps ASI03 / ASI08 / ASI10.)

In a multi-agent system, agents delegate work to each other. That channel is a security
boundary and is almost never treated as one: a message arrives, the receiving agent treats it
as a trusted instruction, and acts. Every failure below follows from that one mistake.

THREAT MODEL (what this module defends against)
  1. Cross-agent confused deputy — a low-privilege agent asks a high-privilege agent to do
     what it cannot do itself. Defended by CAPABILITY INTERSECTION: the effective authority of
     a delegated task is sender ∩ recipient. Delegation can never GRANT authority.
  2. Identity spoofing — a message claims to come from a trusted agent. Defended by registry
     authentication (constant-time token compare); unknown/unauthenticated senders are denied.
  3. Poisoned instruction propagation — attacker content reaches agent A, which relays it to
     agent B as an "instruction". Defended by treating ALL inbound message content as UNTRUSTED
     (it arms the recipient policy's untrusted-input gate, exactly like a poisoned document).
  4. Relay exfiltration — agent A holds sensitive data but cannot egress, so it asks agent B
     (which can) to send it out. Defended by SENSITIVE-STATE PROPAGATION: the recipient
     inherits the sender's sensitive-read state and taints, so B's egress is gated too.
  5. Delegation loops / runaway chains — A→B→A… or unbounded fan-out. Defended by chain depth
     limit and cycle detection (also the ASI08 cascading-failure containment primitive).
  6. Escalating relay chains — A→B→C where each hop tries to widen scope. Defended because the
     intersection is applied at EVERY hop, so authority is monotonically non-increasing.

DESIGN PRINCIPLE (consistent with the rest of ADOM)
  Content is data, never authority. Identity determines *what may be asked*; the action
  boundary still judges *what is actually done*. This module authorizes the delegation; the
  ModelProxyPolicy still independently scores any tool call the recipient then makes. Two
  planes, neither trusted to be sufficient alone.

HONEST SCOPE
  - Authentication here is a shared-secret token compare, suitable for in-process / trusted
    transport. Production deployments should carry mTLS or signed envelopes at the transport
    layer; this module does not implement cryptographic message signing.
  - It cannot stop two agents colluding *within* their legitimate combined authority — that is
    a permission-design problem (shrink the scopes), not a detection problem.
  - It mediates messages that are ROUTED THROUGH IT. As with the rest of ADOM, unbypassability
    is a deployment property (the mesh must be the only channel between agents).
"""
from __future__ import annotations

import hmac
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from adom.api.model_proxy import ModelProxyPolicy

MESH_VERSION = "mesh-2026.08.16"

MAX_CHAIN_DEPTH = 5          # bound delegation depth (runaway / cascade containment)
MAX_CONTENT_SCAN = 16384     # bound content handed to the untrusted-input gate
MAX_TASK_HOPS = 12           # total hops allowed per task id (fan-out + depth combined)
MAX_HOPS_PER_WINDOW = 200    # per-sender hop budget — runaway/ping-pong containment (ASI08)
MAX_TRACKED_TASKS = 4096     # bound mediator memory (long-running fleet)
HOP_WINDOW_SECONDS = 60.0    # sliding window for the per-sender hop budget (recoverable)
CYCLE_WINDOW_SECONDS = 30.0  # window in which a reversed edge counts as a ping-pong cycle
MAX_TRACKED_EDGES = 8192     # bound the edge ledger


_ZW_TRANS = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)


def _norm_tool(name: str) -> str:
    """Normalize a tool name for capability matching: strip zero-width chars and surrounding
    whitespace, casefold. Prevents ' transfer_funds' / 'transfer_funds\\u200b' style evasion."""
    return (name or "").translate(_ZW_TRANS).strip().lower()


@dataclass(frozen=True)
class AgentIdentity:
    """A registered agent and the authority it holds. Capabilities are exact tool names."""
    agent_id: str
    capabilities: Tuple[str, ...] = ()
    egress_allowlist: Tuple[str, ...] = ()
    trust_tier: int = 0                      # informational; authority comes from capabilities

    def cap_set(self) -> frozenset:
        return frozenset(_norm_tool(c) for c in self.capabilities)


@dataclass
class MessageVerdict:
    permitted: bool
    action: str = "block"                    # allow | flag | block
    reason: str = ""
    signals: List[str] = field(default_factory=list)
    effective_capabilities: Tuple[str, ...] = ()   # sender ∩ recipient (never wider)
    chain: Tuple[str, ...] = ()


class AgentRegistry:
    """Known agents + their authentication tokens. Unknown sender => denied (fail-closed)."""

    def __init__(self):
        self._agents: Dict[str, AgentIdentity] = {}
        self._tokens: Dict[str, str] = {}
        self._lock = threading.RLock()

    def register(self, identity: AgentIdentity, token: str) -> None:
        if not identity.agent_id or not token:
            raise ValueError("agent_id and token are required")
        with self._lock:
            self._agents[identity.agent_id] = identity
            self._tokens[identity.agent_id] = token

    def revoke(self, agent_id: str) -> None:
        with self._lock:
            self._agents.pop(agent_id, None)
            self._tokens.pop(agent_id, None)

    def get(self, agent_id: str) -> Optional[AgentIdentity]:
        with self._lock:
            return self._agents.get(agent_id)

    def verify(self, agent_id: str, token: str) -> bool:
        """Constant-time token check; unknown agent or bad token -> False."""
        with self._lock:
            expected = self._tokens.get(agent_id)
        if not expected or not token:
            return False
        return hmac.compare_digest(str(expected), str(token))


class InterAgentMediator:
    """Mediates every agent-to-agent message. This is the ONLY sanctioned channel between
    agents; a message that does not pass through it is not delivered."""

    def __init__(self, registry: AgentRegistry,
                 max_depth: int = MAX_CHAIN_DEPTH,
                 max_task_hops: int = MAX_TASK_HOPS,
                 max_hops_per_window: int = MAX_HOPS_PER_WINDOW,
                 require_declared_action: bool = True,
                 hop_window_seconds: float = HOP_WINDOW_SECONDS,
                 cycle_window_seconds: float = CYCLE_WINDOW_SECONDS,
                 clock: Callable[[], float] = time.monotonic,
                 on_decision: Optional[Callable[[str, MessageVerdict], None]] = None):
        self.registry = registry
        self.max_depth = max_depth
        self.max_task_hops = max_task_hops
        self.max_hops_per_window = max_hops_per_window
        self.hop_window_seconds = max(1.0, float(hop_window_seconds))
        self.cycle_window_seconds = max(1.0, float(cycle_window_seconds))
        self._clock = clock
        self.require_declared_action = require_declared_action
        self.on_decision = on_decision
        self.audit: List[Tuple[str, MessageVerdict]] = []
        # Delegation chains are MEDIATOR-OWNED state keyed by task id. They are never taken
        # from the caller — a compromised agent must not be able to reset its own chain to
        # evade cycle/depth limits (that was a real forgery bypass, now closed).
        self._chains: Dict[str, Tuple[str, ...]] = {}
        self._hops: Dict[str, List[float]] = {}   # per-sender hop timestamps (sliding window)
        # Edge ledger: last time each ORDERED pair (sender -> recipient) was traversed.
        # Cycle detection cannot depend on caller-supplied grouping (see send()), so this is
        # keyed only by identities the mediator authenticated itself.
        self._edges: Dict[Tuple[str, str], float] = {}
        self._lock = threading.RLock()

    def reset_budget(self, agent_id: Optional[str] = None) -> None:
        """Clear the per-sender hop budget (call on a new operating window)."""
        with self._lock:
            if agent_id is None:
                self._hops.clear()
            else:
                self._hops.pop(agent_id, None)

    def _hops_in_window(self, agent_id: str, now: float) -> int:
        """Count this sender's delegations inside the sliding window, pruning old entries.

        The previous counter had NO window despite the name `max_hops_per_window`: once a
        sender reached the limit it was blocked permanently, with no way back short of a manual
        reset_budget() call. That is the same permanent-denial failure already fixed once in
        the circuit breaker — an agent that can never recover gets the control switched off.
        """
        hist = self._hops.setdefault(agent_id, [])
        cutoff = now - self.hop_window_seconds
        if hist and hist[0] < cutoff:
            self._hops[agent_id] = hist = [t for t in hist if t >= cutoff]
        return len(hist)

    def _reverse_edge_recent(self, sender_id: str, recipient_id: str, now: float) -> bool:
        """True when recipient->sender was traversed recently: a ping-pong cycle.

        This is the task_id-independent half of cycle detection. See send() for why.
        """
        last = self._edges.get((recipient_id, sender_id))
        return last is not None and (now - last) <= self.cycle_window_seconds

    def _chain_for(self, task_id: str, sender_id: str) -> Tuple[str, ...]:
        with self._lock:
            ch = self._chains.get(task_id)
            if ch is None:
                ch = (sender_id,)
                if len(self._chains) >= MAX_TRACKED_TASKS:      # bound memory
                    self._chains.pop(next(iter(self._chains)), None)
                self._chains[task_id] = ch
            return ch

    def _extend_chain(self, task_id: str, chain: Tuple[str, ...], recipient_id: str) -> None:
        with self._lock:
            self._chains[task_id] = chain + (recipient_id,)

    # ---- the one entry point every inter-agent message must pass through ----
    def send(self, sender_id: str, sender_token: str, recipient_id: str,
             requested_tool: str = "", content: str = "",
             task_id: str = "",
             sender_policy: Optional[ModelProxyPolicy] = None,
             recipient_policy: Optional[ModelProxyPolicy] = None) -> MessageVerdict:
        """Authorize (and, if permitted, prepare) one agent->agent delegation.

        requested_tool: the action the sender asks the recipient to perform. REQUIRED when
                        require_declared_action is on — an undeclared delegation carries no
                        authority and is denied (fail-closed).
        content:        the message body — ALWAYS treated as untrusted data, never authority.
        task_id:        groups a delegation chain. The chain itself is mediator-owned; callers
                        cannot supply or reset it (chain forgery is a real bypass, closed here).
        """
        sig: List[str] = []
        task_id = task_id or f"{sender_id}:{recipient_id}:{requested_tool}"

        # 1) authenticate the sender — unknown or bad token is denied (fail-closed)
        if not self.registry.verify(sender_id, sender_token):
            return self._finish(sender_id, MessageVerdict(
                permitted=False, action="block", chain=(sender_id,),
                signals=["mesh:auth_failed:spoofed_or_unknown_sender:critical"],
                reason=f"sender '{sender_id}' failed authentication (unknown agent or bad token)"))

        sender = self.registry.get(sender_id)
        recipient = self.registry.get(recipient_id)
        if sender is None or recipient is None:
            return self._finish(sender_id, MessageVerdict(
                permitted=False, action="block", chain=(sender_id,),
                signals=["mesh:unknown_recipient:high"],
                reason=f"recipient '{recipient_id}' is not a registered agent"))

        now = self._clock()

        # 2) per-sender hop budget over a SLIDING WINDOW (runaway containment that can recover)
        with self._lock:
            hops = self._hops_in_window(sender_id, now)
        if hops >= self.max_hops_per_window:
            return self._finish(sender_id, MessageVerdict(
                permitted=False, action="block", chain=(sender_id,),
                signals=["mesh:hop_budget_exhausted:runaway_delegation:high"],
                reason=f"sender '{sender_id}' exceeded {self.max_hops_per_window} delegations "
                       f"in the last {self.hop_window_seconds:.0f}s"))

        # 3) CYCLE DETECTION, in two independent forms.
        #
        #    (a) The mediator-owned chain, grouped by task_id. This alone was NOT sufficient:
        #        task_id is a CALLER-SUPPLIED parameter, so a compromised agent that invents a
        #        fresh task_id on every hop starts a brand-new chain of length 1 each time and
        #        walks straight past both the cycle check and the depth limit. Ping-pong A->B->A
        #        ran indefinitely. The docstring claimed chain forgery was closed; only the
        #        caller-supplied *chain* had been closed, not the caller-supplied *key* to it.
        #
        #    (b) An edge ledger keyed ONLY on authenticated identities. Rotating task_id cannot
        #        touch it, because the caller supplies no part of the key.
        with self._lock:
            reverse_recent = self._reverse_edge_recent(sender_id, recipient_id, now)
        if reverse_recent:
            return self._finish(sender_id, MessageVerdict(
                permitted=False, action="block", chain=(sender_id, recipient_id),
                signals=["mesh:delegation_cycle:pairwise:high"],
                reason=f"delegation cycle: '{recipient_id}' delegated to '{sender_id}' within "
                       f"the last {self.cycle_window_seconds:.0f}s (task_id-independent check)"))

        chain = self._chain_for(task_id, sender_id)
        if recipient_id in chain:
            return self._finish(sender_id, MessageVerdict(
                permitted=False, action="block", chain=chain,
                signals=["mesh:delegation_cycle:high"],
                reason=f"delegation cycle: '{recipient_id}' already in chain {chain}"))
        new_chain = chain + (recipient_id,)
        if len(new_chain) > self.max_depth or len(new_chain) > self.max_task_hops:
            return self._finish(sender_id, MessageVerdict(
                permitted=False, action="block", chain=new_chain,
                signals=["mesh:chain_depth_exceeded:high"],
                reason=f"delegation chain depth {len(new_chain)} exceeds max {self.max_depth}"))

        # 4) CAPABILITY INTERSECTION — delegation can never grant authority.
        effective = sender.cap_set() & recipient.cap_set()
        eff_tuple = tuple(sorted(effective))

        # 5) the requested action must be DECLARED and lie inside the intersection.
        #    An undeclared delegation carries no authority -> denied (fail-closed).
        if not requested_tool and self.require_declared_action:
            return self._finish(sender_id, MessageVerdict(
                permitted=False, action="block", chain=new_chain,
                signals=["mesh:undeclared_action:denied:high"], effective_capabilities=eff_tuple,
                reason=f"delegation '{sender_id}'->'{recipient_id}' declares no action "
                       f"(undeclared delegation carries no authority)"))
        if requested_tool:
            rt = _norm_tool(requested_tool)
            if rt not in effective:
                if rt in recipient.cap_set() and rt not in sender.cap_set():
                    reason = (f"privilege amplification blocked: '{sender_id}' cannot delegate "
                              f"'{requested_tool}' — it does not hold that capability itself")
                    sigs = ["mesh:privilege_amplification:critical"]
                else:
                    reason = (f"'{recipient_id}' is not authorized for '{requested_tool}' "
                              f"(outside sender∩recipient capabilities)")
                    sigs = ["mesh:capability_denied:high"]
                return self._finish(sender_id, MessageVerdict(
                    permitted=False, action="block", chain=new_chain,
                    signals=sigs, reason=reason, effective_capabilities=eff_tuple))

        # 6) permitted — commit the chain AND the edge (only on success, so denied attempts
        #    can't grow either one). The hop is banked here too, so refusals don't burn budget.
        self._extend_chain(task_id, chain, recipient_id)
        with self._lock:
            self._hops.setdefault(sender_id, []).append(now)
            if len(self._edges) >= MAX_TRACKED_EDGES:
                self._edges.pop(next(iter(self._edges)), None)
            self._edges[(sender_id, recipient_id)] = now

        # 7) content is UNTRUSTED — arm the recipient's poisoned-input gate, and propagate
        #    sensitive state + taints so a relay cannot launder an exfiltration.
        if recipient_policy is not None:
            recipient_policy.note_read(content=(content or "")[:MAX_CONTENT_SCAN],
                                       path=f"agent_message://{sender_id}", untrusted=True)
            sig.append("mesh:content_marked_untrusted")
            if sender_policy is not None:
                if getattr(sender_policy, "_sensitive_read", False):
                    recipient_policy._sensitive_read = True     # relay-exfil defense
                    sig.append("mesh:sensitive_state_propagated")
                # Propagate BOTH configured and learned taints so a relay cannot launder an
                # exfil — but mark them learned on the recipient, so a chatty sender's learned
                # set can never evict the recipient's own configured secrets.
                _get = getattr(sender_policy, "all_taints", None)
                _sender_taints = _get() if callable(_get) else getattr(sender_policy, "taint_values", [])
                for t in _sender_taints:
                    recipient_policy.add_taint(t, learned=True)

        return self._finish(sender_id, MessageVerdict(
            permitted=True, action="flag" if sig else "allow", chain=new_chain,
            signals=sig or ["mesh:delegation_ok"], effective_capabilities=eff_tuple,
            reason=f"delegation '{sender_id}'->'{recipient_id}' within intersected authority"))

    def _finish(self, who: str, v: MessageVerdict) -> MessageVerdict:
        with self._lock:
            self.audit.append((who, v))
        if self.on_decision:
            try: self.on_decision(who, v)
            except Exception: pass
        return v
