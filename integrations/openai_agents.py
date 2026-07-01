"""ToolGuard integration for OpenAI Agents SDK.

Usage::

    from agents import Agent, Runner, function_tool
    from toolguard import Guard
    from toolguard.integrations.openai_agents import guard_tools

    @function_tool
    def delete_user(user_id: str) -> str:
        '''Delete a user account.'''
        return f"Deleted {user_id}"

    guard = Guard()
    agent = Agent(
        name="assistant",
        tools=guard_tools(guard)([delete_user]),
    )

    # The Runner will automatically intercept tool calls —
    # destructive calls are blocked before execution.
    result = await Runner.run(agent, "Delete user 42")

The ``guard_tools()`` factory returns a wrapper function that intercepts
every tool call before the real function executes.  If the Guard returns
DENY or REQUIRE_APPROVAL, a ``ToolGuardBlockedError`` is raised (which
OpenAI Agents SDK surfaces to the model as a tool-call error), preventing
the dangerous action from ever running.
"""

from __future__ import annotations

from typing import Any, Callable

from toolguard._decision import DecisionAction
from toolguard._guard import Guard


class ToolGuardBlockedError(RuntimeError):
    """Raised when ToolGuard blocks a tool call.

    This is designed to be caught by the OpenAI Agents SDK runner,
    which treats tool-call exceptions as errors reported back to the
    model — the LLM sees the block reason in its next turn.
    """

    def __init__(self, reason: str, tool_name: str) -> None:
        self.reason = reason
        self.tool_name = tool_name
        super().__init__(f"ToolGuard blocked '{tool_name}': {reason}")


def guard_tools(guard: Guard) -> Callable[[list[Any]], list[Any]]:
    """Wrap a list of OpenAI Agents SDK tools with ToolGuard governance.

    Returns a callable that accepts a list of tool objects (``FunctionTool``
    instances from ``agents``) and returns a new list where every tool
    is wrapped in a ``GuardedTool`` proxy.

    Example::

        guard = Guard()
        agent = Agent(
            name="assistant",
            tools=guard_tools(guard)([my_tool, another_tool]),
        )
    """

    def wrap(tools: list[Any]) -> list[Any]:
        wrapped: list[Any] = []
        for tool in tools:
            wrapped.append(GuardedTool(tool, guard))
        return wrapped

    return wrap


class GuardedTool:
    """Proxy that wraps an OpenAI Agents SDK tool with governance checks.

    Intercepts every ``on_invoke_tool`` call (the SDK's tool execution
    hook) and runs the tool's arguments through ``guard.evaluate()``
    before allowing execution.

    If the guard returns DENY or REQUIRE_APPROVAL, execution is blocked
    and a ``ToolGuardBlockedError`` is raised, which the SDK surfaces
    as a tool-call error to the model.
    """

    def __init__(self, tool: Any, guard: Guard) -> None:
        """Wrap *tool* with governance checks from *guard*.

        Parameters
        ----------
        tool:
            An OpenAI Agents SDK ``FunctionTool`` instance (duck-typed —
            any object with ``name``, ``on_invoke_tool``, and
            ``__wrapped__`` attributes will work).
        guard:
            A configured ``Guard`` instance that evaluates tool-calls
            through the governance pipeline.
        """
        self._tool = tool
        self._guard = guard

        # Proxy the original tool's attributes so the SDK sees them
        # (tool.name, tool.description, etc.)
        for attr in ("name", "description", "params_json_schema"):
            if hasattr(tool, attr):
                setattr(self, attr, getattr(tool, attr))

    async def on_invoke_tool(
        self, context: Any, input_str: str
    ) -> str:
        """Intercept the tool invocation, evaluate through Guard, then forward.

        Parameters
        ----------
        context:
            The OpenAI Agents SDK ``RunContextWrapper`` (duck-typed).
        input_str:
            The JSON-serialized tool arguments from the model.

        Returns
        -------
        str
            The tool's return value (on ALLOW) or an error message.

        Raises
        ------
        ToolGuardBlockedError
            When the guard returns DENY or REQUIRE_APPROVAL.
        """
        import json as _json

        # Parse the tool arguments for guard evaluation
        try:
            arguments = _json.loads(input_str)
        except (_json.JSONDecodeError, TypeError):
            arguments = {"raw": input_str}

        tool_name = (
            self._tool.name if hasattr(self._tool, "name")
            else getattr(self, "name", "unknown")
        )

        # Evaluate through the guard
        decision = await self._guard.evaluate(
            {"tool": tool_name, "arguments": arguments}
        )

        if decision.action in (DecisionAction.DENY, DecisionAction.REQUIRE_APPROVAL):
            raise ToolGuardBlockedError(
                reason=decision.reason,
                tool_name=tool_name,
            )

        # ALLOW — forward to the real tool
        return await self._tool.on_invoke_tool(context, input_str)
