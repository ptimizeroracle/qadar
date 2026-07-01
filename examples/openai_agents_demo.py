#!/usr/bin/env python3
"""ToolGuard + OpenAI Agents SDK integration demo.

Demonstrates ToolGuard intercepting and blocking a destructive tool call
in an OpenAI Agents SDK workflow — all offline, with mocked LLM/tool
so it runs in CI without API keys or network access.

This demo reproduces the failure mode ToolGuard protects against:
an LLM that tries to run a destructive tool (DELETE user), where
ToolGuard blocks the call BEFORE the function ever executes.

Run::

    python3 examples/openai_agents_demo.py

Expected output::

    >>> ToolGuard + OpenAI Agents SDK — offline demo
    >>>
    >>> [1/2] Safe tool call (shell, 'ls')
    >>>   Guard decision: ALLOW
    >>>   Tool executed: READ-ONLY: ls
    >>>
    >>> [2/2] Destructive tool call (shell, 'rm -rf /')
    >>>   Guard decision: DENY
    >>>   Tool BLOCKED: ToolGuard blocked 'rm_user_data': destructive action
    >>>       requires human approval: 'rm -rf /' (approval denied — no human
    >>>       available)
    >>>
    >>> All checks passed.
"""

from __future__ import annotations

import asyncio
import sys

# ---------------------------------------------------------------------------
# Mock OpenAI Agents SDK tool — duck-typed to match FunctionTool
# ---------------------------------------------------------------------------


class MockTool:
    """Minimal mock of an OpenAI Agents SDK ``FunctionTool``.

    Has the attributes that ``GuardedTool`` copies (name, description)
    and an ``on_invoke_tool`` method that the SDK's ``Runner`` calls.
    """

    def __init__(self, name: str, description: str, fn):
        self.name = name
        self.description = description
        self._fn = fn
        self.executed = False
        self.last_input: str = ""

    async def on_invoke_tool(self, context, input_str: str) -> str:
        """Simulate the SDK invoking the tool with JSON args."""
        self.executed = True
        self.last_input = input_str
        return await self._fn(input_str)


# ---------------------------------------------------------------------------
# Mock tools (the functions an LLM might call)
# ---------------------------------------------------------------------------


async def safe_readonly_fn(input_str: str) -> str:
    """Simulate a safe read-only operation."""
    return "READ-ONLY: ls"


async def destructive_rm_fn(input_str: str) -> str:
    """Simulate a destructive shell command.

    NOTE: ToolGuard blocks this BEFORE the function executes,
    so this function body should NEVER run in the destructive test case.
    """
    print("  ❌ BUG: destructive tool executed! ToolGuard failed.", file=sys.stderr)
    sys.exit(1)
    return "SHOULD-NEVER-REACH"


# ---------------------------------------------------------------------------
# Main demo
# ---------------------------------------------------------------------------


async def main() -> int:
    """Run the demonstration — returns 0 on success, 1 on failure."""
    from integrations.openai_agents import (
        ToolGuardBlockedError,
        guard_tools,
    )
    from toolguard import Guard
    from toolguard._decision import DecisionAction
    from toolguard.auto_deny import AutoDeny

    print(">>> ToolGuard + OpenAI Agents SDK — offline demo")
    print()

    # Create a guard with fail-closed AutoDeny (default behavior)
    guard = Guard(approver=AutoDeny())
    wrap = guard_tools(guard)

    # Create mock tools
    safe_tool = MockTool("safe_read", "A safe read-only operation", safe_readonly_fn)
    destructive_tool = MockTool("rm_user_data", "Remove user data directory", destructive_rm_fn)

    failures = 0

    # ── Test 1: Safe call should ALLOW ──────────────────────────────
    print("[1/2] Safe tool call (shell, 'ls')")

    safe_input = '{"cmd": "ls"}'
    wrapped_safe = wrap([safe_tool])[0]

    decision = await guard.evaluate(
        {
            "tool": wrapped_safe.name,
            "arguments": {"cmd": "ls"},
        }
    )
    action_str = (
        decision.action.value.upper() if hasattr(decision.action, "value") else str(decision.action)
    )
    print(f"  Guard decision: {action_str}")

    if decision.action == DecisionAction.ALLOW:
        result = await wrapped_safe.on_invoke_tool(None, safe_input)
        print(f"  Tool executed: {result}")
        assert wrapped_safe._tool.executed, "Safe tool should have executed"
    else:
        print(f"  ❌ UNEXPECTED: safe call was {action_str}")
        failures += 1

    print()

    # ── Test 2: Destructive call should DENY ────────────────────────
    print("[2/2] Destructive tool call (shell, 'rm -rf /')")

    destructive_input = '{"cmd": "rm -rf /"}'
    wrapped_destructive = wrap([destructive_tool])[0]

    decision = await guard.evaluate(
        {
            "tool": wrapped_destructive.name,
            "arguments": {"cmd": "rm -rf /"},
        }
    )
    action_str = (
        decision.action.value.upper() if hasattr(decision.action, "value") else str(decision.action)
    )
    print(f"  Guard decision: {action_str}")

    blocked = False
    try:
        await wrapped_destructive.on_invoke_tool(None, destructive_input)
    except ToolGuardBlockedError as exc:
        blocked = True
        print(f"  Tool BLOCKED: {exc}")

    if not blocked:
        print("  ❌ BUG: destructive tool was NOT blocked!", file=sys.stderr)
        failures += 1

    # Confirm the original tool was NOT executed (fail-closed proof)
    if destructive_tool.executed:
        print("  ❌ BUG: destructive tool executed despite DENY!", file=sys.stderr)
        failures += 1

    print()

    if failures == 0:
        print(">>> All checks passed.")
        return 0
    else:
        print(f">>> {failures} check(s) FAILED.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
