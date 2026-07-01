"""ToolGuard integrations package.

Integrations for agent frameworks:
    - openai_agents — intercept tool calls via the OpenAI Agents SDK.
"""

from integrations.openai_agents import (
    GuardedTool,
    ToolGuardBlockedError,
    guard_tools,
)

__all__ = [
    "GuardedTool",
    "ToolGuardBlockedError",
    "guard_tools",
]
