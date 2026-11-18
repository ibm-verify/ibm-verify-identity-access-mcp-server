"""
Operation registry for the IVIA MCP server.

This package defines the ``Operation`` and ``OperationParam`` dataclasses that
describe available IVIA LMI operations, and assembles the global
``OPERATIONS`` list that the discovery and execute tools work against.

The registry is loaded once at server startup and held in memory.
Each domain module exports an ``OPERATIONS`` list of ``Operation`` instances.
This package merges them into a single flat list and provides lookup helpers.

Import layout (avoids circular imports):
  ``_models.py``  — dataclasses (no imports from this package)
  ``__init__.py`` — imports domain modules, assembles OPERATIONS
  domain files    — import Operation/OperationParam from ``_models``
"""

from __future__ import annotations

from ibm_verify_identity_access_mcp_server.tools.registry import (
    aac,
    system,
    web,
)
from ibm_verify_identity_access_mcp_server.tools.registry import (
    logging as logging_registry,
)

# Re-export the dataclasses so callers can do:
#   from ibm_verify_identity_access_mcp_server.tools.registry import Operation
from ibm_verify_identity_access_mcp_server.tools.registry._models import (
    _COUNT_PARAM,
    _FILTER_PARAM,
    _RULE_ID_PARAM,
    _SORT_AND_FILTER_PARAMS,
    _SORT_BY_PARAM,
    _START_PARAM,
    FactoryProtocol,
    Operation,
    OperationParam,
)

__all__ = [
    "FactoryProtocol",
    "Operation",
    "OperationParam",
    "_COUNT_PARAM",
    "_FILTER_PARAM",
    "_RULE_ID_PARAM",
    "_SORT_AND_FILTER_PARAMS",
    "_SORT_BY_PARAM",
    "_START_PARAM",
    "OPERATIONS",
    "get_operation",
    "list_categories",
]

# ---------------------------------------------------------------------------
# Global registry — populated at import time from domain sub-modules
# ---------------------------------------------------------------------------

OPERATIONS: list[Operation] = (
    system.OPERATIONS
    + web.OPERATIONS
    + aac.OPERATIONS
    + logging_registry.OPERATIONS
)


# ---------------------------------------------------------------------------
# Lookup helpers
# ---------------------------------------------------------------------------

# O(1) name → Operation index built once at import time.
_OPERATIONS_BY_NAME: dict[str, Operation] = {op.name: op for op in OPERATIONS}


def get_operation(name: str) -> Operation | None:
    """Return the ``Operation`` with the given name, or ``None`` if not found.

    Args:
        name: The stable snake_case operation name, e.g. ``"lmi_status"``.

    Returns:
        The matching ``Operation`` instance, or ``None``.
    """
    return _OPERATIONS_BY_NAME.get(name)


def list_categories(read_only_only: bool = False) -> list[str]:
    """Return a deduplicated, ordered list of category name strings.

    Args:
        read_only_only: When ``True``, only include operations where
            ``Operation.read_only is True``.

    Returns:
        Deduplicated list of category strings in the order they first appear
        across the registry.
    """
    ops = [op for op in OPERATIONS if not read_only_only or op.read_only]
    seen: set[str] = set()
    categories: list[str] = []
    for op in ops:
        if op.category not in seen:
            seen.add(op.category)
            categories.append(op.category)
    return categories
