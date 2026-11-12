"""
Dataclass models for the IVIA operation registry.

Separated from ``__init__.py`` to avoid circular imports: domain sub-modules
(``system``, ``web``, ``aac``, ``logging``) import ``Operation`` and 
``OperationParam`` from here, while ``__init__.py`` imports those 
domain modules. Both files can import from ``_models`` safely.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Protocol, runtime_checkable


@runtime_checkable
class FactoryProtocol(Protocol):
    """Structural interface for the ``pyivia.Factory`` object.

    Wrapper functions in each domain registry module accept a ``factory``
    argument typed as ``FactoryProtocol``. This gives IDEs enough information
    to auto-complete the top-level accessor calls and lets type-checkers catch
    typos in method names without requiring ``pyivia`` to be importable at
    type-check time.

    Only the factory *accessor* methods are listed here — the managers they
    return are still typed as ``Any`` because their deep attribute trees are
    not modelled at this level.
    """

    def get_system_settings(self) -> Any:
        """Return the system-settings manager."""
        ...

    def get_web_settings(self) -> Any:
        """Return the web (WebSEAL / reverse-proxy) settings manager."""
        ...

    def get_access_control(self) -> Any:
        """Return the access-control (AAC) manager."""
        ...

    def get_analysis_diagnostics(self) -> Any:
        """Return the analysis / diagnostics manager."""
        ...

    def get_version(self) -> Any:
        """Return the appliance firmware version string."""
        ...

    def is_docker(self) -> bool:
        """Return ``True`` when the appliance is running inside a container."""
        ...


@dataclass
class OperationParam:
    """Describes a single parameter accepted by an IVIA operation."""

    name: str
    type: str  # e.g. "str", "int", "bool", "str | None"
    required: bool
    default: Any  # None when not applicable
    description: str


@dataclass
class Operation:
    """Describes a single IVIA LMI operation available through the registry.

    ``pyivia_call`` calling convention
    ------------------------------------
    Each wrapper assigned to ``pyivia_call`` must have the signature::

        def _my_op(factory: FactoryProtocol, **kwargs: Any) -> Any: ...

    *  ``factory`` is a live ``pyivia.Factory`` instance for normal (non-static)
       operations. Static operations (``static=True``) may accept ``None``.
    *  All operation-specific parameters arrive via ``**kwargs`` — the execute
       engine unpacks the caller-supplied dict and passes every key as a keyword
       argument. Wrappers should declare the parameters they care about
       explicitly and absorb the rest with ``**_kwargs``::

           def _get_mapping_rule(
               factory: FactoryProtocol, rule_id: str = "", **_kwargs: Any
           ) -> Any:
               return factory.get_access_control().mapping_rules.get_rule(rule_id=rule_id)

    *  The return value must be a pyivia response object (with ``.success``,
       ``.data``, ``.json``, and ``.status_code`` attributes) or a
       ``_StaticResult`` for static operations.
    *  Wrappers must **not** perform parameter validation or build the
       ``pyivia.Factory`` — those responsibilities belong to ``ivia_execute``.
    *  Wrappers for state-modifying operations must **not** implement
       confirmation logic — that is handled by the execute engine using
       ``confirmation_message``.
    """

    name: str  # Stable snake_case identifier, e.g. "lmi_status"
    description: str  # One-sentence summary used for search ranking
    category: str  # Domain grouping, e.g. "WebSEAL / Reverse Proxy"
    tags: list[str]  # Search keywords, e.g. ["webseal", "instance", "reverse-proxy"]
    read_only: bool  # True → safe without --enable-environment-modifications
    parameters: list[OperationParam] = field(default_factory=list)
    pyivia_call: Callable[..., Any] | None = field(default=None, repr=False)
    # Optional structured confirmation message template; if None the execute
    # tool constructs a generic one.
    confirmation_message: str | None = None
    # True for operations that do not require a live appliance connection
    # (e.g. list_runtime_tracing_specs which returns static built-in data).
    # When True, ivia_execute passes factory=None instead of constructing one.
    static: bool = False
    # True when the operation stages a change that requires a subsequent
    # deploy_pending_changes call before it takes effect on the appliance.
    pending_changes: bool = False
    # True when the operation reads from or writes to the local filesystem.
    # Requires the server to be started with --enable-local-file-operations.
    # File access is always restricted to the server's working directory.
    requires_local_file_ops: bool = False


# ---------------------------------------------------------------------------
# Shared result wrapper
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _StaticResult:
    """Minimal response-like object for operations that return static data.

    Used by wrappers that do not make a live pyivia call (e.g. factory=None)
    or that wrap non-response return values (e.g. factory.get_version()).
    """

    data: Any
    success: bool = field(default=True, init=False)
    json: Any = field(init=False)
    status_code: int = field(default=200, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "json", self.data)


# ---------------------------------------------------------------------------
# Standard authentication parameters (shared by all credentialed operations)
# ---------------------------------------------------------------------------

_HOST_PARAM = OperationParam(
    name="host",
    type="str",
    required=True,
    default=None,
    description="Hostname or IP address of the IVIA appliance",
)
_USERNAME_PARAM = OperationParam(
    name="username",
    type="str",
    required=False,
    default="admin",
    description='Admin username for authentication (default: "admin")',
)
_PASSWORD_PARAM = OperationParam(
    name="password",
    type="str",
    required=True,
    default=None,
    description="Admin password for authentication",
)

_AUTH_PARAMS: tuple[OperationParam, ...] = (_HOST_PARAM, _USERNAME_PARAM, _PASSWORD_PARAM)

_FILTER_PARAM = OperationParam(
    name="filter_expr",
    type="str | None",
    required=False,
    default=None,
    description="Optional attribute filter expression (e.g. \"name startswith 'test'\")",
)
_SORT_BY_PARAM = OperationParam(
    name="sort_by",
    type="str | None",
    required=False,
    default=None,
    description='Optional attribute name to sort results by (e.g. "name")',
)
_COUNT_PARAM = OperationParam(
    name="count",
    type="str | None",
    required=False,
    default=None,
    description="Optional maximum number of results to return",
)
_START_PARAM = OperationParam(
    name="start",
    type="str | None",
    required=False,
    default=None,
    description="Optional pagination offset (0-based index of first result)",
)
_RULE_ID_PARAM = OperationParam(
    name="rule_id",
    type="str",
    required=True,
    default=None,
    description="ID of the mapping rule",
)
_SORT_AND_FILTER_PARAMS: list[OperationParam] = [_SORT_BY_PARAM, _FILTER_PARAM]
