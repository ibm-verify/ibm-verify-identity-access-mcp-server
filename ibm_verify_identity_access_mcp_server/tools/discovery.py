"""
Discovery tools for the IVIA MCP server.

Provides three MCP tools that allow an LLM to find and inspect IVIA
operations without receiving the full registry in its context window:

    ivia_discover               — keyword/category search, ≤ 25 results
    ivia_list_categories        — grouped category listing, no credentials needed
    ivia_get_operation_details  — full parameter schema for a single operation
"""

from __future__ import annotations

import re
from collections import Counter

from fastmcp import FastMCP

from ibm_verify_identity_access_mcp_server.tools import config as _config
from ibm_verify_identity_access_mcp_server.tools.registry import (
    OPERATIONS,
    Operation,
    get_operation,
    list_categories,
)

mcp: FastMCP = FastMCP("discovery")

# Parameters hidden from the LLM when the server is in bound mode.
_BOUND_MODE_HIDDEN: frozenset[str] = frozenset({"host", "username", "password"})


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def _visible_params(op: Operation) -> list:
    """Return op.parameters, hiding auth params when the server is in bound mode.

    The registry Operation objects are never mutated; filtering is presentation-only.
    """
    if _config.is_bound_mode():
        return [p for p in op.parameters if p.name not in _BOUND_MODE_HIDDEN]
    return list(op.parameters)


def _param_schema_lines(op: Operation) -> list[str]:
    """Return formatted parameter lines for an operation."""
    lines: list[str] = []
    for p in _visible_params(op):
        if p.required:
            lines.append(f"  {p.name} ({p.type}, required) — {p.description}")
        else:
            lines.append(f"  {p.name} ({p.type}, default {p.default!r}) — {p.description}")
    return lines


def _format_operation_brief(op: Operation, inline_params: bool) -> str:
    """Format a single operation for the discovery result list."""
    tag = "[read-only]" if op.read_only else "[modifies state]"
    header = f"{op.name}  {tag}  {op.category}"
    lines = [header, f"   {op.description}"]
    if inline_params:
        param_lines = _param_schema_lines(op)
        if param_lines:
            lines.append("   Parameters:")
            lines.extend([f"   {line}" for line in param_lines])
        else:
            lines.append("   Parameters: (none — no appliance credentials required)")
    else:
        lines.append(f'   Use ivia_get_operation_details("{op.name}") for full parameter schema.')
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Scoring / search
# ---------------------------------------------------------------------------


def _score_operation(op: Operation, keywords: list[str]) -> int:
    """Return a relevance score for *op* against the given keyword list.

    Scoring weights (higher is better):
      +4 per keyword that appears as a whole word in op.name
      +3 per keyword that appears as a whole word in op.description
      +2 per keyword that matches a tag exactly
      +1 per keyword that appears as a substring in name/description/tags
    """
    score = 0
    name_lower = op.name.lower()
    desc_lower = op.description.lower()
    tags_lower = [t.lower() for t in op.tags]

    patterns = {kw.lower(): re.compile(r"\b" + re.escape(kw.lower()) + r"\b") for kw in keywords}
    for kw_lower in patterns:
        pattern = patterns[kw_lower]
        # Whole-word match in name
        if pattern.search(name_lower):
            score += 4
        # Whole-word match in description
        if pattern.search(desc_lower):
            score += 3
        # Exact tag match
        if kw_lower in tags_lower:
            score += 2
        # Substring match anywhere
        if (
            kw_lower in name_lower
            or kw_lower in desc_lower
            or any(kw_lower in t for t in tags_lower)
        ):
            score += 1
    return score


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------


@mcp.tool()
def ivia_discover(query: str, category: str | None = None) -> str:
    """Search available IVIA operations by keyword or category.

    Returns up to 25 relevance-ranked results. When 3 or fewer results are
    found, full parameter schemas are inlined so ivia_execute can be called
    immediately. In read-only mode, state-modifying operations are excluded.

    Args:
        query: Keywords to search for, e.g. "mapping rule", "deploy pending",
            "runtime status".
        category: Optional category name to restrict results, e.g.
            "System / Status", "AAC / Mapping Rules". Use ivia_list_categories()
            to see all available categories.

    Returns:
        Formatted list of matching operations with relevance ranking.
    """
    candidates = list(OPERATIONS)
    modifications_enabled = _config.is_modifications_enabled()

    # In read-only mode suppress state-modifying operations
    if not modifications_enabled:
        candidates = [op for op in candidates if op.read_only]

    # Optional category filter
    if category:
        cat_lower = category.lower()
        candidates = [op for op in candidates if op.category.lower() == cat_lower]

    # Score and rank
    keywords = [w for w in re.split(r"\W+", query) if w]
    scored = [(op, _score_operation(op, keywords)) for op in candidates]
    scored = [(op, s) for op, s in scored if s > 0]
    scored.sort(key=lambda x: x[1], reverse=True)

    top: list[Operation] = [op for op, _ in scored[:25]]

    if not top:
        mode_note = (
            ""
            if modifications_enabled
            else " (read-only mode — state-modifying operations are hidden)"
        )
        return (
            f'No operations found matching "{query}"{mode_note}.\n'
            "Try ivia_list_categories() to browse all available categories."
        )

    inline_params = len(top) <= 3
    mode_note = "" if modifications_enabled else " [read-only mode]"
    header = (
        f'Found {len(top)} operation{"s" if len(top) != 1 else ""} matching "{query}"{mode_note}:\n'
    )

    sections = [header]
    for i, op in enumerate(top, 1):
        sections.append(f"{i}. {_format_operation_brief(op, inline_params)}")

    return "\n".join(sections)


@mcp.tool()
def ivia_list_categories() -> str:
    """List all IVIA operation categories grouped by domain.

    No appliance credentials are required. In read-only mode, operation counts
    reflect only read-only operations.

    Returns:
        A formatted listing of all operation categories and their counts.
    """
    modifications_enabled = _config.is_modifications_enabled()
    read_only_only = not modifications_enabled

    # Total counts
    all_ops = OPERATIONS if not read_only_only else [op for op in OPERATIONS if op.read_only]
    total = len(all_ops)

    cats = list_categories(read_only_only=read_only_only)

    # Count operations per category
    cat_counts: Counter[str] = Counter(op.category for op in all_ops)

    # Group by domain prefix (part before " / ")
    domains: dict[str, list[tuple[str, int]]] = {}
    for cat in cats:  # cats is now list[str]
        domain = cat.split(" / ")[0] if " / " in cat else cat
        if domain not in domains:
            domains[domain] = []
        domains[domain].append((cat, cat_counts.get(cat, 0)))

    domain_count = len(domains)
    mode_note = " [read-only mode — state-modifying operations excluded]" if read_only_only else ""
    lines = [
        f"IVIA Operation Categories ({domain_count} domains, {total} operations){mode_note}:\n"
    ]

    for domain, cat_list in domains.items():
        domain_total = sum(c for _, c in cat_list)
        lines.append(f"{domain} ({domain_total} operations)")
        for cat, count in cat_list:
            sub = cat.split(" / ", 1)[1] if " / " in cat else cat
            lines.append(f"  • {sub} ({count})")
        lines.append("")

    return "\n".join(lines).rstrip()


@mcp.tool()
def ivia_get_operation_details(operation_name: str) -> str:
    """Get the full parameter schema, description, and read/write classification for a named IVIA operation.

    Use this after ivia_discover returns more than 3 results and you need the
    full schema for a specific operation before calling ivia_execute.

    Args:
        operation_name: The stable snake_case operation name, e.g.
            "lmi_status", "deploy_pending_changes", "list_mapping_rules".

    Returns:
        Full operation details including all parameters with types, defaults,
        and descriptions.
    """
    op = get_operation(operation_name)
    if op is None:
        return (
            f'Error: Operation "{operation_name}" not found in registry.\n'
            "Use ivia_discover() to search for operations by keyword."
        )

    tag = "[read-only]" if op.read_only else "[modifies state]"
    lines = [
        f"Operation: {op.name}",
        f"Category:  {op.category}  {tag}",
        "",
        "Description:",
        f"  {op.description}",
        "",
        "Parameters:",
    ]
    visible = _visible_params(op)
    if visible:
        for p in visible:
            if p.required:
                lines.append(f"  {p.name} ({p.type}, required) — {p.description}")
            else:
                lines.append(f"  {p.name} ({p.type}, default {p.default!r}) — {p.description}")
    else:
        lines.append("  (none — no appliance credentials required)")

    if op.confirmation_message:
        lines.extend(
            ["", "Confirmation prompt (shown before execution):", f"  {op.confirmation_message}"]
        )

    return "\n".join(lines)
