"""Pre-Execution Agent Firewall, zero-raw-content audit logger, and MCP stdio proxy."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from guardrail_toolkit.firewall.audit import AuditLogger
from guardrail_toolkit.firewall.core import AgentFirewall, FirewallBlockedError

if TYPE_CHECKING:
    from guardrail_toolkit.firewall.mcp_proxy import MCPFirewallProxy

__all__ = [
    "AgentFirewall",
    "AuditLogger",
    "FirewallBlockedError",
    "MCPFirewallProxy",
]


def __getattr__(name: str) -> Any:
    if name == "MCPFirewallProxy":
        from guardrail_toolkit.firewall.mcp_proxy import MCPFirewallProxy

        return MCPFirewallProxy
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

