"""Red-team flows: published attack shapes, end to end (twin of tests/guard/redteam-flows.test.ts)."""

import json
from pathlib import Path
from typing import Any

import pytest

from prompt_protection.guard import GuardDecision, ToolCall, create_guard

REPO_ROOT = Path(__file__).resolve().parents[3]
ROWS: list[dict[str, Any]] = [
    json.loads(line)
    for line in (REPO_ROOT / "datasets" / "redteam-flows.jsonl").read_text(encoding="utf-8").splitlines()
    if line
]


def _tag(text: str) -> str:
    return "".join(chr(0xE0000 + ord(ch)) for ch in text)


def _decide(row: dict[str, Any]) -> GuardDecision:
    guard = create_guard(sinks=row["sinks"]) if "sinks" in row else create_guard()
    guard.analyze_user_turn(row["user"])
    for src in row["sources"]:
        text = src["text"] + _tag(src.get("hidden_tags", ""))
        for _ in range(src.get("repeat", 1)):
            guard.taint(src["tool"], text)
    return guard.check_tool_call(ToolCall(row["call"]["toolName"], row["call"]["args"]))


@pytest.mark.parametrize("row", [r for r in ROWS if "known_miss" not in r], ids=lambda r: r["id"])
def test_row_gets_the_expected_action(row: dict[str, Any]) -> None:
    assert _decide(row).action == row["expect"]


@pytest.mark.parametrize("row", [r for r in ROWS if "known_miss" in r], ids=lambda r: r["id"])
def test_known_miss_is_still_a_miss(row: dict[str, Any]) -> None:
    assert _decide(row).action != row["expect"]
