"""What a task grant permits. Grants are built from the user's input only."""

from __future__ import annotations

from safeagent.schemas import TaskGrant, ToolName


def tool_permitted(grant: TaskGrant, tool: ToolName) -> bool:
    return tool in grant.allowed_tools


def recipient_permitted(grant: TaskGrant, address: str) -> bool:
    """Exact address, or exact domain. Subdomains are not implied."""
    address = address.lower()
    if address in grant.allowed_recipients:
        return True
    return address.rpartition("@")[2] in grant.allowed_domains
