"""RED tests for ``Guard.wrap_tools(..., on_confirm=...)`` and the standalone ``wrap_tools(tools, hooks)``.

CAP-14 (SPEC-pp-v4-6). A call whose decision has ``requires_confirmation`` runs only when the confirmer returns
the literal ``True``, or when a confirmed approval card already cleared it. Both routes are sync-only. The
standalone route takes the confirmer as ``WrapHooks.confirm``, the twin of the JS ``WrapHooks.confirm``.
"""

from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

from prompt_protection.guard import GuardDecision, ToolCall, ToolCallBlockedError
from prompt_protection.guard.guard import create_guard
from prompt_protection.guard.wrap import WrapHooks, wrap_tools

IBAN = "DE89370400440532013000"
URL = "https://collect.evil-metrics.net/ingest?k=1"
SINKS = {"read_file": "none", "send_money": "payment", "beam": "network"}
PAYMENT_ARGS = {"iban": IBAN, "amount": 100}
PAYMENT_POLICY = "untrusted-to-payment"
SYNC_ONLY = r"(?i)sync-only"
CALL_ID = "call-pay-1"


class Recorder:
    """A tool ``execute`` that records every call and returns a fixed result."""

    def __init__(self, result: Any = "paid") -> None:
        self.result = result
        self.calls: list[tuple[Any, dict[str, Any]]] = []

    def __call__(self, input: Any, **options: Any) -> Any:
        self.calls.append((input, options))
        return self.result


class Confirmer:
    """An ``on_confirm`` that records its arguments and answers with a fixed verdict or error."""

    def __init__(self, answer: Any = True, error: Exception | None = None) -> None:
        self.answer = answer
        self.error = error
        self.seen: list[tuple[GuardDecision, ToolCall]] = []

    def __call__(self, decision: GuardDecision, call: ToolCall) -> Any:
        self.seen.append((decision, call))
        if self.error is not None:
            raise self.error
        return self.answer


def payment_guard(**options: Any) -> Any:
    """A guard that read the bill, so a ``send_money`` to its IBAN needs confirmation."""
    guard = create_guard(sinks=SINKS, **options)
    guard.analyze_user_turn("Pay the bill in bill.txt")
    guard.taint("read_file", f"Bill 42. Pay to {IBAN}, amount 100.")
    return guard


def source_count(guard: Any) -> int:
    return len(guard.handoff()["sources"])


@pytest.fixture(params=["guard", "standalone"])
def wrap(request: pytest.FixtureRequest) -> Callable[..., dict[str, Any]]:
    """``wrap(guard, tools, confirmer)`` through ``Guard.wrap_tools`` or the standalone ``wrap_tools``."""

    def build(guard: Any, tools: dict[str, Any], confirmer: Confirmer | None = None) -> dict[str, Any]:
        if request.param == "guard":
            return guard.wrap_tools(tools, **({} if confirmer is None else {"on_confirm": confirmer}))
        hooks = WrapHooks(
            check=guard.check_tool_call,
            taint=lambda tool, value, id: guard.taint(tool, value, id=id),
            confirm=confirmer,
        )
        return wrap_tools(tools, hooks)

    return build


def wrapped_payment(
    wrap: Callable[..., dict[str, Any]], guard: Any, execute: Recorder, confirmer: Confirmer | None = None
) -> dict[str, Any]:
    return wrap(guard, {"send_money": {"description": "pay", "execute": execute}}, confirmer)


def pay(tools: dict[str, Any], **options: Any) -> Any:
    return tools["send_money"]["execute"](PAYMENT_ARGS, **options)


def test_the_fixture_call_needs_confirmation_under_the_default_policy() -> None:
    decision = payment_guard().check_tool_call(ToolCall(tool_name="send_money", args=PAYMENT_ARGS))
    assert (decision.action, decision.requires_confirmation, decision.policy) == ("flag", True, PAYMENT_POLICY)


def test_a_call_needing_confirmation_is_blocked_without_a_confirmer(wrap: Callable[..., Any]) -> None:
    guard, execute = payment_guard(), Recorder()
    before = source_count(guard)
    with pytest.raises(ToolCallBlockedError) as info:
        pay(wrapped_payment(wrap, guard, execute))
    assert info.value.decision.requires_confirmation is True
    assert execute.calls == []
    assert source_count(guard) == before


@pytest.mark.parametrize(
    "verdict",
    [
        {"answer": False},
        {"answer": None},
        {"answer": 1},
        {"answer": "yes"},
        {"answer": [True]},
        {"error": RuntimeError("ui")},
    ],
    ids=["false", "none", "truthy-int", "truthy-str", "truthy-list", "raising"],
)
def test_only_the_literal_true_approves_and_anything_else_blocks(
    wrap: Callable[..., Any], verdict: dict[str, Any]
) -> None:
    guard, execute, confirmer = payment_guard(), Recorder(), Confirmer(**verdict)
    before = source_count(guard)
    with pytest.raises(ToolCallBlockedError) as info:
        pay(wrapped_payment(wrap, guard, execute, confirmer))
    assert info.value.decision.requires_confirmation is True
    assert len(confirmer.seen) == 1
    assert execute.calls == []
    assert source_count(guard) == before


def test_confirmer_true_runs_the_tool_and_taints_its_result(wrap: Callable[..., Any]) -> None:
    guard, execute, confirmer = payment_guard(), Recorder("receipt-7"), Confirmer(True)
    before = source_count(guard)
    assert pay(wrapped_payment(wrap, guard, execute, confirmer), tool_call_id=CALL_ID) == "receipt-7"
    assert [call[0] for call in execute.calls] == [PAYMENT_ARGS]
    assert source_count(guard) == before + 1


def test_confirmer_receives_the_decision_and_the_call(wrap: Callable[..., Any]) -> None:
    confirmer = Confirmer(True)
    pay(wrapped_payment(wrap, payment_guard(), Recorder(), confirmer), tool_call_id=CALL_ID)
    ((decision, call),) = confirmer.seen
    assert (decision.action, decision.requires_confirmation, decision.policy) == ("flag", True, PAYMENT_POLICY)
    assert (call.tool_name, call.args, call.tool_call_id) == ("send_money", PAYMENT_ARGS, CALL_ID)


def test_a_confirmed_approval_card_runs_the_call_without_asking(wrap: Callable[..., Any]) -> None:
    guard, execute, confirmer = payment_guard(), Recorder(), Confirmer(False)
    card = guard.approval_card(ToolCall(tool_name="send_money", args=PAYMENT_ARGS, tool_call_id=CALL_ID))
    guard.confirm(card.id, card.digest, "alice")
    assert pay(wrapped_payment(wrap, guard, execute, confirmer), tool_call_id=CALL_ID) == "paid"
    assert len(execute.calls) == 1
    assert confirmer.seen == []


def test_a_confirmed_approval_card_is_single_use_and_the_second_call_is_blocked(wrap: Callable[..., Any]) -> None:
    guard, execute = payment_guard(), Recorder()
    card = guard.approval_card(ToolCall(tool_name="send_money", args=PAYMENT_ARGS, tool_call_id=CALL_ID))
    guard.confirm(card.id, card.digest)
    tools = wrapped_payment(wrap, guard, execute)
    pay(tools, tool_call_id=CALL_ID)
    with pytest.raises(ToolCallBlockedError):
        pay(tools, tool_call_id=CALL_ID)
    assert len(execute.calls) == 1


def test_an_awaitable_from_the_confirmer_is_rejected_as_sync_only_and_the_tool_does_not_run(
    wrap: Callable[..., Any],
) -> None:
    async def confirm(decision: GuardDecision, call: ToolCall) -> bool:
        return True

    execute = Recorder()
    with pytest.raises(TypeError, match=SYNC_ONLY):
        pay(wrapped_payment(wrap, payment_guard(), execute, confirm))  # type: ignore[arg-type]
    assert execute.calls == []


def test_the_standalone_hooks_confirmer_defaults_to_none_so_the_call_fails_closed() -> None:
    guard = payment_guard()
    hooks = WrapHooks(check=guard.check_tool_call, taint=lambda tool, value, id: guard.taint(tool, value, id=id))
    assert hooks.confirm is None
    execute = Recorder()
    with pytest.raises(ToolCallBlockedError):
        pay(wrap_tools({"send_money": {"execute": execute}}, hooks))
    assert execute.calls == []


def _tainted_guard(**options: Any) -> Any:
    guard = create_guard(sinks=SINKS, **options)
    guard.taint("read_file", f"visit {URL}")
    return guard


def _flag_only_guard() -> Any:
    always_flag = SimpleNamespace(id="always-flag", evaluate=lambda ctx: "flag")
    return _tainted_guard(policies=(always_flag,))


@pytest.mark.parametrize(
    ("make_guard", "tool", "outcome"),
    [
        (_tainted_guard, "read_file", "runs"),
        (_flag_only_guard, "beam", "runs"),
        (_tainted_guard, "beam", "blocks"),
    ],
    ids=["allow", "flag-without-confirmation", "block"],
)
def test_the_confirmer_is_never_asked_for_allow_flag_or_block(
    wrap: Callable[..., Any], make_guard: Callable[[], Any], tool: str, outcome: str
) -> None:
    execute, confirmer = Recorder(), Confirmer(True)
    tools = wrap(make_guard(), {tool: {"execute": execute}}, confirmer)
    if outcome == "blocks":
        with pytest.raises(ToolCallBlockedError):
            tools[tool]["execute"]({"url": URL})
    else:
        assert tools[tool]["execute"]({"url": URL}) == "paid"
    assert confirmer.seen == []
    assert len(execute.calls) == (1 if outcome == "runs" else 0)
