"""Wrap tools so each ``execute`` is checked, run and tainted (twin of src/guard/wrap.ts)."""

import contextlib
import inspect
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from prompt_protection.guard._types import GuardDecision, ToolCall
from prompt_protection.guard.errors import ToolCallBlockedError

__all__ = ["WrapHooks", "wrap_tools"]


@dataclass(frozen=True)
class WrapHooks:
    """The guard operations ``wrap_tools`` needs: decide a call, taint a result, and optionally confirm a call.

    Without ``confirm``, a call that requires confirmation is blocked (CAP-14).
    """

    check: Callable[[ToolCall], GuardDecision]
    taint: Callable[[str, object, str], object]
    confirm: Callable[[GuardDecision, ToolCall], bool] | None = None


def _confirmed(decision: GuardDecision, call: ToolCall, hooks: WrapHooks) -> None:
    """Return when the confirmer approves with the literal ``True``, else raise (CAP-14)."""
    if hooks.confirm is None:
        raise ToolCallBlockedError(decision)
    try:
        verdict: object = hooks.confirm(decision, call)
    except Exception as err:
        raise ToolCallBlockedError(decision) from err
    if inspect.isawaitable(verdict):
        if inspect.iscoroutine(verdict):
            verdict.close()
        raise TypeError(
            f'prompt-protection: on_confirm for tool "{call.tool_name}" returned an awaitable, wrap_tools is sync-only'
        )
    if verdict is not True:
        raise ToolCallBlockedError(decision)


def _call_id_of(options: Mapping[str, object]) -> str | None:
    call_id = options.get("tool_call_id")
    return call_id if isinstance(call_id, str) else None


def _wrap_one(name: str, execute: Callable[..., Any], hooks: WrapHooks) -> Callable[..., Any]:
    def wrapped(input: Any, **options: Any) -> Any:
        call_id = _call_id_of(options)
        call = ToolCall(tool_name=name, args=input, tool_call_id=call_id)
        decision = hooks.check(call)
        if decision.action == "block":
            raise ToolCallBlockedError(decision)
        if decision.requires_confirmation:
            _confirmed(decision, call, hooks)
        source_id = call_id if call_id is not None else f"{name}:{time.time_ns() // 1_000_000}:{secrets.token_hex(3)}"
        try:
            result = execute(input, **options)
        except Exception as err:
            # The framework shows the model this message, and the far side of the tool can write it.
            with contextlib.suppress(Exception):
                hooks.taint(name, str(err), source_id)
            raise
        if inspect.isawaitable(result):
            if inspect.iscoroutine(result):
                result.close()
            raise TypeError(f'prompt-protection: tool "{name}" returned an awaitable, wrap_tools is sync-only')
        hooks.taint(name, result, source_id)
        return result

    return wrapped


def wrap_tools(tools: Mapping[str, Mapping[str, Any]], hooks: WrapHooks) -> dict[str, Mapping[str, Any]]:
    """Return a new dict where every tool with a callable ``execute`` checks, runs, then taints.

    A tool without a callable ``execute`` is returned as it came. ``execute`` is called as
    ``execute(input, **options)`` and the ``tool_call_id`` option names the call.
    """
    out: dict[str, Mapping[str, Any]] = {}
    for name, tool in tools.items():
        execute = tool.get("execute")
        out[name] = {**tool, "execute": _wrap_one(name, execute, hooks)} if callable(execute) else tool
    return out
