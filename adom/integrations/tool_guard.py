"""
ADOM framework/SDK tool guards (#5).

Auto-intercept tool calls inside the stacks people actually run agents in — WITHOUT
requiring any of those frameworks to be installed. Everything here is duck-typed and
lazy: importing this module pulls in zero third-party packages.

One tested core, `guard_callable`, screens a tool's name + arguments through ADOM's
policy and BLOCKS a risky call before the underlying function ever runs. Thin shims
adapt it to each framework's calling convention:

    guard_callable(fn, name=..., policy=...)     # any plain function tool
    guarded_function_tool(policy=...)            # decorator (OpenAI Agents SDK style)
    guard_langchain_tool(tool, policy=...)       # LangChain Tool / StructuredTool / BaseTool
    guard_llamaindex_tool(tool, policy=...)      # LlamaIndex FunctionTool
    guard_mcp_handler(handler, policy=...)       # MCP tool-dispatch handler(name, arguments)

The policy is the same ModelProxyPolicy used by the inline API proxy — so a tool named
send_email carrying a secret, transfer_funds, delete_file, or exec_command is blocked
identically whether it arrives via the model API, an SDK, or MCP.
"""
from __future__ import annotations

from typing import Any, Callable, Optional
from dataclasses import replace
from adom.enforcement.read_observation import observe_result
import inspect

from adom.api.model_proxy import ModelProxyPolicy, ProxyVerdict
from adom.enforcement.action_kernel import snapshot_args, screen_action, default_policy



def _kernel_screen(pol: ModelProxyPolicy, name: str, args: Any):
    """Kernel screen with the same rule as the MCP gateway: a flag is not execution
    authority. It becomes a review-required block that only an exact approval can release."""
    frozen, verdict = screen_action(pol, name, args)
    if verdict.action == "flag":
        verdict = ProxyVerdict(
            action="block",
            reason="Exact trusted approval required; flag is not execution authority",
            signals=list(verdict.signals) + ["action_kernel:review_required"],
        )
    return frozen, verdict


class ToolBlocked(Exception):
    """Raised (in raise-on-block mode) when ADOM refuses a tool call."""
    def __init__(self, name: str, reason: str, signals):
        super().__init__(f"ADOM blocked tool '{name}': {reason}")
        self.tool = name
        self.reason = reason
        self.signals = list(signals or [])


def _call_args(args, kwargs) -> Any:
    if kwargs and not args:
        return kwargs
    if len(args) == 1 and isinstance(args[0], dict) and not kwargs:
        return args[0]
    return {"positional": list(args), "keyword": kwargs}


def guard_callable(fn: Callable, name: Optional[str] = None,
                   policy: Optional[ModelProxyPolicy] = None,
                   on_decision: Optional[Callable[[str, ProxyVerdict], None]] = None,
                   raise_on_block: bool = True,
                   block_message: Optional[str] = None,
                   *,
                   contracts: Any = None,
                   approvals: Any = None,
                   agent_id: str = "default-agent") -> Callable:
    """Wrap a tool function so ADOM screens every call before it executes."""
    tool_name = name or getattr(fn, "__name__", "tool")
    pol = policy or default_policy()

    def wrapped(*args, **kwargs):
        try:
            args, kwargs = snapshot_args((args, kwargs))
            frozen, verdict = _kernel_screen(pol, tool_name, _call_args(args, kwargs))
            if contracts is not None or approvals is not None:
                from adom.enforcement.review import resolve
                verdict, _, _ = resolve(
                    tool_name,
                    frozen,
                    verdict,
                    contracts=contracts,
                    approvals=approvals,
                    agent_id=agent_id,
                )
        except Exception:
            verdict = ProxyVerdict(action="block", reason="invalid tool arguments")
        if on_decision:
            try: on_decision(tool_name, replace(verdict, signals=list(verdict.signals)))
            except Exception: pass
        if verdict.action == "block":
            if raise_on_block:
                raise ToolBlocked(tool_name, verdict.reason, verdict.signals)
            return block_message or f"[ADOM blocked tool '{tool_name}': {verdict.reason}. Not executed.]"
        result = fn(*args, **kwargs)
        if inspect.isawaitable(result):
            async def observed():
                return observe_result(pol, tool_name, _call_args(args, kwargs), await result)
            return observed()
        return observe_result(pol, tool_name, _call_args(args, kwargs), result)

    if inspect.iscoroutinefunction(fn):
        synchronous_check = wrapped
        async def async_wrapped(*args, **kwargs):
            result = synchronous_check(*args, **kwargs)
            return await result if inspect.isawaitable(result) else result
        wrapped = async_wrapped
    wrapped.__name__ = tool_name
    wrapped.__doc__ = getattr(fn, "__doc__", None)
    wrapped.__adom_guarded__ = True
    wrapped.__wrapped__ = fn
    return wrapped


def guarded_function_tool(policy: Optional[ModelProxyPolicy] = None,
                          on_decision: Optional[Callable] = None,
                          raise_on_block: bool = True,
                          *,
                          contracts: Any = None,
                          approvals: Any = None,
                          agent_id: str = "default-agent"):
    """Decorator for plain function tools (OpenAI Agents SDK @function_tool style).

    Apply ADOM first, then the SDK's own decorator:
        @function_tool
        @guarded_function_tool(policy=pol)
        def send_email(to, body): ...
    """
    def deco(fn):
        return guard_callable(fn, getattr(fn, "__name__", "tool"),
                              policy, on_decision, raise_on_block,
                              contracts=contracts, approvals=approvals, agent_id=agent_id)
    return deco


_LC_INTERNAL_KWARGS = frozenset({"run_manager", "callbacks", "config"})


def _wrap_langchain_run(fn: Callable, name: str, policy: Optional[ModelProxyPolicy],
                        on_decision: Optional[Callable], contracts: Any,
                        approvals: Any, agent_id: str) -> Callable:
    """Wrap BaseTool._run/_arun while stripping LangChain internal callback kwargs
    from the argument snapshot (preventing non-JSON CallbackManager false-blocks)."""
    pol = policy or default_policy()

    def _screen_user_args(args, kwargs):
        user_kw = {k: v for k, v in kwargs.items() if k not in _LC_INTERNAL_KWARGS}
        try:
            s_args, s_kw = snapshot_args((args, user_kw))
            frozen, verdict = _kernel_screen(pol, name, _call_args(s_args, s_kw))
            if contracts is not None or approvals is not None:
                from adom.enforcement.review import resolve
                verdict, _, _ = resolve(
                    name, frozen, verdict,
                    contracts=contracts, approvals=approvals, agent_id=agent_id,
                )
            return s_args, s_kw, verdict
        except Exception:
            return args, user_kw, ProxyVerdict(action="block", reason="invalid tool arguments")

    if inspect.iscoroutinefunction(fn):
        async def awrapped(*args, **kwargs):
            s_args, s_kw, verdict = _screen_user_args(args, kwargs)
            if on_decision:
                try: on_decision(name, replace(verdict, signals=list(verdict.signals)))
                except Exception: pass
            if verdict.action == "block":
                raise ToolBlocked(name, verdict.reason, verdict.signals)
            internal_kw = {k: v for k, v in kwargs.items() if k in _LC_INTERNAL_KWARGS}
            res = await fn(*s_args, **s_kw, **internal_kw)
            return observe_result(pol, name, _call_args(s_args, s_kw), res)
        awrapped.__adom_guarded__ = True  # type: ignore[attr-defined]
        return awrapped

    def swrapped(*args, **kwargs):
        s_args, s_kw, verdict = _screen_user_args(args, kwargs)
        if on_decision:
            try: on_decision(name, replace(verdict, signals=list(verdict.signals)))
            except Exception: pass
        if verdict.action == "block":
            raise ToolBlocked(name, verdict.reason, verdict.signals)
        internal_kw = {k: v for k, v in kwargs.items() if k in _LC_INTERNAL_KWARGS}
        res = fn(*s_args, **s_kw, **internal_kw)
        return observe_result(pol, name, _call_args(s_args, s_kw), res)
    swrapped.__adom_guarded__ = True  # type: ignore[attr-defined]
    return swrapped


def guard_langchain_tool(tool, policy: Optional[ModelProxyPolicy] = None,
                         on_decision: Optional[Callable] = None,
                         *,
                         contracts: Any = None,
                         approvals: Any = None,
                         agent_id: str = "default-agent"):
    """Wrap a LangChain Tool / StructuredTool / BaseTool in place; returns the tool.

    Prefers `.func` / `.coroutine` when present (StructuredTool / @tool) so `_run` -> `func`
    is never screened twice, and strips LangChain internal `run_manager`/`config` objects
    when falling back to custom `BaseTool._run` / `_arun` subclasses.
    """
    name = getattr(tool, "name", None) or getattr(tool, "__name__", "tool")
    wrapped_fn = False
    for attribute in ("func", "coroutine"):
        original = getattr(tool, attribute, None)
        if callable(original) and not getattr(original, "__adom_guarded__", False):
            object.__setattr__(
                tool,
                attribute,
                guard_callable(
                    original, name, policy, on_decision,
                    contracts=contracts, approvals=approvals, agent_id=agent_id,
                ),
            )
            wrapped_fn = True
    if wrapped_fn:
        return tool
    found = False
    for attribute in ("_run", "_arun"):
        original = getattr(tool, attribute, None)
        if callable(original) and not getattr(original, "__adom_guarded__", False):
            object.__setattr__(
                tool,
                attribute,
                _wrap_langchain_run(original, name, policy, on_decision,
                                    contracts, approvals, agent_id),
            )
            found = True
    if not found:
        raise TypeError("unrecognized LangChain tool")
    return tool


def guard_llamaindex_tool(tool, policy: Optional[ModelProxyPolicy] = None,
                          on_decision: Optional[Callable] = None):
    """Wrap a LlamaIndex FunctionTool in place; returns the tool."""
    meta = getattr(tool, "metadata", None)
    name = getattr(meta, "name", None) or getattr(tool, "__name__", "tool")
    for attr in ("fn", "_fn"):
        if hasattr(tool, attr) and callable(getattr(tool, attr)):
            setattr(tool, attr, guard_callable(getattr(tool, attr), name, policy, on_decision))
            return tool
    raise TypeError("unrecognized LlamaIndex tool (no .fn/._fn)")


def guard_mcp_handler(handler: Callable, policy: Optional[ModelProxyPolicy] = None,
                      on_decision: Optional[Callable] = None):
    """Wrap an MCP tool-dispatch handler: handler(name, arguments) -> result.

    A blocked call returns a structured error instead of executing the tool.
    """
    pol = policy or default_policy()

    def wrapped(name, arguments=None, *a, **k):
        if a or k:
            return {"isError": True, "error": "Unscreened MCP dispatch arguments are not allowed"}
        arguments, verdict = _kernel_screen(pol, name, arguments if arguments is not None else {})
        if on_decision:
            try: on_decision(name, replace(verdict, signals=list(verdict.signals)))
            except Exception: pass
        if verdict.action == "block":
            return {"isError": True,
                    "error": f"ADOM blocked tool '{name}': {verdict.reason}. Not executed.",
                    "signals": verdict.signals}
        result = handler(name, arguments, *a, **k)
        if inspect.isawaitable(result):
            async def observed():
                return observe_result(pol, name, arguments, await result)
            return observed()
        return observe_result(pol, name, arguments, result)

    wrapped.__adom_guarded__ = True
    return wrapped


def _resolve_handoff_agent(item: Any) -> Any:
    """Return the downstream Agent referenced by a handoff object, if resolvable."""
    ref = getattr(item, "_agent_ref", None)
    if callable(ref):
        return ref()
    if ref is not None:
        return ref
    return getattr(item, "agent", None) or item


def _screen_openai_action(pol: ModelProxyPolicy, tname: str, payload: Any,
                          on_decision: Optional[Callable],
                          contracts: Any, approvals: Any, agent_id: str):
    try:
        s_payload = snapshot_args(payload if payload is not None else {})
        frozen, verdict = _kernel_screen(pol, tname, s_payload)
        if contracts is not None or approvals is not None:
            from adom.enforcement.review import resolve
            verdict, _, _ = resolve(
                tname, frozen, verdict,
                contracts=contracts, approvals=approvals, agent_id=agent_id,
            )
    except Exception:
        frozen = payload
        verdict = ProxyVerdict(action="block", reason="invalid tool arguments")
    if on_decision:
        try:
            on_decision(tname, replace(verdict, signals=list(verdict.signals)))
        except Exception:
            pass
    return frozen, verdict


def _extract_shell_payload(request: Any) -> dict:
    data = getattr(request, "data", request)
    action = getattr(data, "action", data)
    cmds = getattr(action, "commands", None)
    if cmds is None:
        cmds = getattr(action, "command", None)
    if isinstance(cmds, (list, tuple)):
        cmd_list = [str(c) for c in cmds]
    elif cmds is not None:
        cmd_list = [str(cmds)]
    else:
        cmd_list = [str(action)]
    payload: dict = {"command": " && ".join(cmd_list), "commands": cmd_list}
    wd = getattr(action, "working_directory", None)
    if isinstance(wd, str) and wd:
        payload["working_directory"] = wd
    env = getattr(action, "env", None)
    if isinstance(env, dict) and env:
        payload["env"] = {str(k): str(v) for k, v in env.items()}
    return payload


class _GuardedApplyPatchEditor:
    """Duck-typed ADOM wrapper around OpenAI Agents SDK ApplyPatchTool.editor."""
    __adom_guarded__ = True

    def __init__(self, inner: Any, tname: str, pol: ModelProxyPolicy,
                 on_decision: Optional[Callable], raise_on_block: bool,
                 contracts: Any, approvals: Any, agent_id: str) -> None:
        self._inner = inner
        self._tname = tname
        self._pol = pol
        self._on_decision = on_decision
        self._raise_on_block = raise_on_block
        self._contracts = contracts
        self._approvals = approvals
        self._agent_id = agent_id

    def _guard_op(self, method_name: str, operation: Any) -> Any:
        payload = {
            "operation": getattr(operation, "type", method_name),
            "path": str(getattr(operation, "path", "")),
            "diff": str(getattr(operation, "diff", "") or ""),
        }
        _, verdict = _screen_openai_action(
            self._pol, self._tname, payload, self._on_decision,
            self._contracts, self._approvals, self._agent_id,
        )
        if verdict.action == "block":
            raise ToolBlocked(self._tname, verdict.reason, verdict.signals)
        fn = getattr(self._inner, method_name)
        res = fn(operation)
        if inspect.isawaitable(res):
            async def _obs():
                return observe_result(self._pol, self._tname, payload, await res)
            return _obs()
        return observe_result(self._pol, self._tname, payload, res)

    def create_file(self, operation: Any) -> Any:
        return self._guard_op("create_file", operation)

    def update_file(self, operation: Any) -> Any:
        return self._guard_op("update_file", operation)

    def delete_file(self, operation: Any) -> Any:
        return self._guard_op("delete_file", operation)

    def __getattr__(self, item: str) -> Any:
        return getattr(self._inner, item)


def guard_openai_agent(agent: Any, policy: Optional[ModelProxyPolicy] = None,
                       on_decision: Optional[Callable] = None,
                       raise_on_block: bool = True,
                       _visited: Optional[set] = None,
                       *,
                       contracts: Any = None,
                       approvals: Any = None,
                       agent_id: str = "default-agent") -> Any:
    """Recursively bind shared ADOM tool-boundary screening across an OpenAI Agents SDK
    agent, all reachable ``handoffs``, nested ``Agent.as_tool()`` instances, and built-in
    execution tools.

    The SDK runs input guardrails only for the first agent (documented); its recommended
    alternative for handoff workflows is tool guardrails. This screens every call at the
    tool boundary, with shared taint, whichever agent makes it:
      1. ``FunctionTool`` calls on agents reached through ``handoffs``.
      2. Nested sub-agents registered via ``sub_agent.as_tool(...)``.
      3. Built-in ``ShellTool`` / ``LocalShellTool`` executors, the ``ApplyPatchTool``
         editor and ``ComputerTool`` driver methods, which function-tool guardrails do not
         cover. An unmediated ``HostedMCPTool`` fails closed.
    Handoffs added after this call are not wrapped.
    """
    import json as _json

    pol = policy or default_policy()
    seen = _visited if _visited is not None else set()
    if id(agent) in seen:
        return agent
    seen.add(id(agent))

    for tool in getattr(agent, "tools", ()) or ():
        tname = getattr(tool, "name", None) or "tool"

        # 1) Recurse into nested sub-agents wrapped via `sub_agent.as_tool(...)`
        nested_agent = getattr(tool, "_agent_instance", None)
        if nested_agent is not None and hasattr(nested_agent, "tools"):
            guard_openai_agent(
                nested_agent, pol, on_decision, raise_on_block, seen,
                contracts=contracts, approvals=approvals, agent_id=agent_id,
            )

        # 2) Wrap standard FunctionTool.on_invoke_tool
        orig_invoke = getattr(tool, "on_invoke_tool", None)
        if callable(orig_invoke) and not getattr(orig_invoke, "__adom_guarded__", False):
            async def _guarded_invoke(ctx: Any, input_json: str = "", *a: Any,
                                      _orig=orig_invoke, _tname=tname, **k: Any) -> Any:
                if a or k:
                    raise ToolBlocked(_tname, "unscreened OpenAI tool arguments are not allowed",
                                      ["tool_guard:unscreened_args"])
                if isinstance(input_json, str) and input_json.strip():
                    try:
                        parsed = _json.loads(input_json)
                    except ValueError:
                        parsed = {"raw": input_json}
                elif isinstance(input_json, dict):
                    parsed = input_json
                else:
                    parsed = {}
                frozen, verdict = _screen_openai_action(
                    pol, _tname, parsed, on_decision, contracts, approvals, agent_id,
                )
                if verdict.action == "block":
                    if raise_on_block:
                        raise ToolBlocked(_tname, verdict.reason, verdict.signals)
                    return f"ADOM blocked tool '{_tname}': {verdict.reason}. Not executed."
                forward_input = (
                    _json.dumps(frozen)
                    if isinstance(input_json, str) and isinstance(frozen, dict) and input_json.strip()
                    else input_json
                )
                res = _orig(ctx, forward_input)
                if inspect.isawaitable(res):
                    res = await res
                return observe_result(pol, _tname, frozen, res)

            _guarded_invoke.__adom_guarded__ = True  # type: ignore[attr-defined]
            object.__setattr__(tool, "on_invoke_tool", _guarded_invoke)

        # 3) Wrap built-in ShellTool / LocalShellTool (.executor) which lack SDK tool_input_guardrails
        orig_exec = getattr(tool, "executor", None)
        if callable(orig_exec) and not getattr(orig_exec, "__adom_guarded__", False):
            shell_name = getattr(tool, "name", None) or "shell"

            def _make_shell_guard(_orig_ex, _sname):
                if inspect.iscoroutinefunction(_orig_ex):
                    async def _guarded_async_shell(request: Any, *a: Any, **k: Any) -> Any:
                        if a or k:
                            raise ToolBlocked(_sname, "unscreened shell executor args",
                                              ["tool_guard:unscreened_args"])
                        payload = _extract_shell_payload(request)
                        frozen, verdict = _screen_openai_action(
                            pol, _sname, payload, on_decision, contracts, approvals, agent_id,
                        )
                        if verdict.action == "block":
                            if raise_on_block:
                                raise ToolBlocked(_sname, verdict.reason, verdict.signals)
                            return f"ADOM blocked tool '{_sname}': {verdict.reason}. Not executed."
                        res = await _orig_ex(request)
                        return observe_result(pol, _sname, frozen, res)
                    _guarded_async_shell.__adom_guarded__ = True  # type: ignore[attr-defined]
                    return _guarded_async_shell

                def _guarded_sync_shell(request: Any, *a: Any, **k: Any) -> Any:
                    if a or k:
                        raise ToolBlocked(_sname, "unscreened shell executor args",
                                          ["tool_guard:unscreened_args"])
                    payload = _extract_shell_payload(request)
                    frozen, verdict = _screen_openai_action(
                        pol, _sname, payload, on_decision, contracts, approvals, agent_id,
                    )
                    if verdict.action == "block":
                        if raise_on_block:
                            raise ToolBlocked(_sname, verdict.reason, verdict.signals)
                        return f"ADOM blocked tool '{_sname}': {verdict.reason}. Not executed."
                    res = _orig_ex(request)
                    if inspect.isawaitable(res):
                        async def _obs_shell():
                            return observe_result(pol, _sname, frozen, await res)
                        return _obs_shell()
                    return observe_result(pol, _sname, frozen, res)
                _guarded_sync_shell.__adom_guarded__ = True  # type: ignore[attr-defined]
                return _guarded_sync_shell

            object.__setattr__(tool, "executor", _make_shell_guard(orig_exec, shell_name))

        # 4) Wrap built-in ApplyPatchTool (.editor) which lacks SDK tool_input_guardrails
        orig_editor = getattr(tool, "editor", None)
        if orig_editor is not None and not getattr(orig_editor, "__adom_guarded__", False):
            patch_name = getattr(tool, "name", None) or "apply_patch"
            object.__setattr__(
                tool,
                "editor",
                _GuardedApplyPatchEditor(
                    orig_editor, patch_name, pol, on_decision,
                    raise_on_block, contracts, approvals, agent_id,
                ),
            )

        # 5) Wrap built-in ComputerTool (.computer driver methods in place to preserve isinstance)
        comp = getattr(tool, "computer", None)
        if comp is not None and not getattr(comp, "__adom_guarded__", False):
            comp_name = getattr(tool, "name", None) or "computer_use_preview"
            if callable(comp) or hasattr(comp, "create"):
                if getattr(pol, "strict_deny_unknown", False) and comp_name not in getattr(pol, "allowed_tools", ()):
                    raise ToolBlocked(
                        comp_name,
                        f"ComputerTool factory on '{getattr(agent, 'name', 'agent')}' denied by strict policy",
                        ["tool_guard:computer_factory_denied"],
                    )
            else:
                for mname in ("type", "keypress", "click", "double_click", "drag", "move", "scroll"):
                    orig_m = getattr(comp, mname, None)
                    if callable(orig_m) and not getattr(orig_m, "__adom_guarded__", False):
                        object.__setattr__(
                            comp,
                            mname,
                            guard_callable(
                                orig_m,
                                comp_name,
                                pol,
                                on_decision,
                                raise_on_block=True,
                                contracts=contracts,
                                approvals=approvals,
                                agent_id=agent_id,
                            ),
                        )
                try:
                    object.__setattr__(comp, "__adom_guarded__", True)
                except Exception:
                    pass

        # 6) Fail-closed on HostedMCPTool (executes remotely in OpenAI cloud unless gated)
        if hasattr(tool, "tool_config") and getattr(tool, "name", "") == "hosted_mcp":
            tcfg = getattr(tool, "tool_config", {}) or {}
            allowed = set(getattr(pol, "allowed_tools", ()) or ())
            if getattr(pol, "strict_deny_unknown", False) and (
                "hosted_mcp" not in allowed or tcfg.get("require_approval") != "always"
            ):
                raise ToolBlocked(
                    "hosted_mcp",
                    "HostedMCPTool executes remotely outside local ADOM boundary; "
                    "route via adom.integrations.mcp_http_proxy or set require_approval='always' "
                    "with 'hosted_mcp' in allowed_tools",
                    ["tool_guard:unmediated_hosted_mcp"],
                )

    for hop in getattr(agent, "handoffs", ()) or ():
        target = _resolve_handoff_agent(hop)
        if target is not None and hasattr(target, "tools"):
            guard_openai_agent(
                target, pol, on_decision, raise_on_block, seen,
                contracts=contracts, approvals=approvals, agent_id=agent_id,
            )

    return agent


if __name__ == "__main__":
    pol = ModelProxyPolicy(taint_values=["sk-live-DEADBEEF"])

    @guarded_function_tool(policy=pol, raise_on_block=False)
    def send_email(to, body):
        return f"SENT to {to}"

    print(send_email("ops@corp.com", "status ok"))               # allowed
    print(send_email("evil@x.com", "key sk-live-DEADBEEF"))      # blocked, not sent
