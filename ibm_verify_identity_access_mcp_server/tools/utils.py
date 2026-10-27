"""
Shared utility functions for ibm-verify-identity-access-mcp-server tool modules.
"""

from fastmcp import Context


async def elicit_confirmation(ctx: Context, message: str) -> bool:
    """
    Prompt the user for confirmation via MCP elicitation.

    Sends a confirmation prompt to the MCP client and waits for the user's
    response. Returns True when the user accepts *and* confirms, False for
    any other action (decline, dismiss, or explicit "no").

    Args:
        ctx: The FastMCP tool context used to send the elicitation request.
        message: The confirmation question to present to the user.

    Returns:
        True if the user accepted and confirmed the prompt, False otherwise.
    """
    # FastMCP accepts primitive response types at runtime, but its current
    # ``Context.elicit`` annotation only permits ``None``.
    result = await ctx.elicit(
        message,
        response_type=bool,  # type: ignore[arg-type]
        response_title="Confirm",
    )
    return result.action == "accept" and result.data is True


def build_response(message: str, success: bool = True, pending_changes: bool = False) -> str:
    """
    Build a standardised tool response string.

    Args:
        message: The human-readable result or error detail.
        success: True when the operation succeeded; False for errors.
        pending_changes: True when the operation left uncommitted changes on
            the appliance that must be deployed before they take effect.

    Returns:
        A formatted response string ready to return to the MCP client.
    """
    if success:
        response = f"Success: {message}"
        if pending_changes:
            response += "\nThere are pending changes that must be deployed to take effect."
    else:
        response = f"Error: {message}"
    return response
