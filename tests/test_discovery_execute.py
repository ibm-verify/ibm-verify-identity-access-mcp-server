"""Unit tests for the discovery and execute MCP tools."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastmcp import Context

from ibm_verify_identity_access_mcp_server.tools import config as _config
from ibm_verify_identity_access_mcp_server.tools.discovery import (
    ivia_discover,
    ivia_get_operation_details,
    ivia_list_categories,
)
from ibm_verify_identity_access_mcp_server.tools.execute import ivia_execute


@pytest.fixture(autouse=True)
def reset_config() -> None:
    """Reset configuration before each test."""
    _config.set_modifications_enabled(False)
    _config.set_skip_confirmation(False)
    _config.set_local_file_dir(None)
    _config.set_bound_appliance("", "", "")


def test_discover_basic() -> None:
    """Test searching operations by keyword."""
    result = ivia_discover("mapping rule")
    assert "list_mapping_rules" in result
    assert "get_mapping_rule" in result


def test_discover_category_filter() -> None:
    """Test filtering operations by category."""
    result = ivia_discover("status", category="System / Status")
    assert "lmi_status" in result
    assert "runtime_status" in result


def test_discover_read_only_hiding() -> None:
    """Test that state-modifying operations are hidden when modifications are disabled."""
    _config.set_modifications_enabled(False)
    result = ivia_discover("deploy")
    assert "deploy_pending_changes" not in result

    _config.set_modifications_enabled(True)
    result = ivia_discover("deploy")
    assert "deploy_pending_changes" in result


def test_list_categories_tool() -> None:
    """Test category listing output."""
    cats = ivia_list_categories()
    assert "System" in cats
    assert "AAC" in cats
    assert "Status" in cats
    assert "Mapping Rules" in cats


def test_get_operation_details_success() -> None:
    """Test fetching details for a registered operation."""
    details = ivia_get_operation_details("get_mapping_rule")
    assert "Operation: get_mapping_rule" in details
    assert "Category:  AAC / Mapping Rules" in details
    assert "[read-only]" in details
    assert "rule_id" in details


def test_get_operation_details_not_found() -> None:
    """Test fetching details for an unknown operation."""
    details = ivia_get_operation_details("unknown_op")
    assert "Error:" in details
    assert "not found" in details


@pytest.mark.asyncio
async def test_execute_unknown_operation() -> None:
    """Test executing an operation not present in the registry."""
    ctx = MagicMock(spec=Context)
    res = await ivia_execute(ctx, "non_existent_op", host="10.0.0.1", password="secret")
    assert res.startswith('Error: Operation "non_existent_op" not found in registry.')


@pytest.mark.asyncio
async def test_execute_read_only_guard() -> None:
    """Test that state-modifying operations are rejected in read-only mode."""
    _config.set_modifications_enabled(False)
    ctx = MagicMock(spec=Context)
    res = await ivia_execute(
        ctx,
        "delete_mapping_rule",
        host="10.0.0.1",
        password="secret",
        params={"rule_id": "1"},
    )
    assert "modifies appliance state and the server is running in read-only mode" in res


@pytest.mark.asyncio
async def test_execute_missing_required_params() -> None:
    """Test missing required parameter error."""
    _config.set_modifications_enabled(True)
    ctx = MagicMock(spec=Context)
    res = await ivia_execute(ctx, "get_mapping_rule", host="10.0.0.1", password="secret")
    assert "Missing required parameter(s)" in res
    assert "rule_id" in res


@pytest.mark.asyncio
async def test_execute_success_flow() -> None:
    """Test successful operation execution with mocked pyivia."""
    _config.set_modifications_enabled(False)
    ctx = MagicMock(spec=Context)

    mock_resp = MagicMock()
    mock_resp.success = True
    mock_resp.status_code = 200
    mock_resp.json = {"id": "1", "name": "test_rule", "content": "..."}
    mock_resp.data = "{}"

    mock_factory = MagicMock()
    mock_factory.get_access_control().mapping_rules.get_rule.return_value = mock_resp

    with patch("pyivia.Factory", return_value=mock_factory):
        res = await ivia_execute(
            ctx,
            "get_mapping_rule",
            host="10.0.0.1",
            password="secret",
            params={"rule_id": "1"},
        )
        assert res.startswith("Success: ")
        assert "test_rule" in res


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("raw", "expect_enable"),
    [("false", False), ("False", False), ("true", True), (False, False), (True, True)],
)
async def test_execute_coerces_bool_strings(raw: object, expect_enable: bool) -> None:
    """Boolean parameters sent as strings must be coerced, not treated by truthiness."""
    _config.set_modifications_enabled(True)
    _config.set_skip_confirmation(True)
    ctx = MagicMock(spec=Context)

    mock_resp = MagicMock()
    mock_resp.success = True
    mock_resp.json = {}
    mock_resp.data = "{}"
    mock_factory = MagicMock()
    auth = mock_factory.get_access_control().authentication
    auth.enable_all_policies.return_value = mock_resp
    auth.disable_all_policies.return_value = mock_resp

    with patch("pyivia.Factory", return_value=mock_factory):
        res = await ivia_execute(
            ctx,
            "enable_disable_all_authn_policies",
            host="10.0.0.1",
            password="secret",
            params={"enabled": raw},
        )
    assert res.startswith("Success: ")
    assert auth.enable_all_policies.called is expect_enable
    assert auth.disable_all_policies.called is (not expect_enable)


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["maybe", 2, [], {}])
async def test_execute_rejects_invalid_bool_before_wrapper_runs(bad: object) -> None:
    """A value that cannot be coerced to bool is rejected before any pyivia call."""
    _config.set_modifications_enabled(True)
    _config.set_skip_confirmation(True)
    ctx = MagicMock(spec=Context)

    with patch("pyivia.Factory") as factory_cls:
        res = await ivia_execute(
            ctx,
            "enable_disable_all_authn_policies",
            host="10.0.0.1",
            password="secret",
            params={"enabled": bad},
        )
    assert res.startswith("Error: ")
    assert 'parameter "enabled"' in res
    factory_cls.assert_not_called()


def test_coerce_params_types() -> None:
    """Coercion handles int, str, list and dict declarations and drops None values."""
    from ibm_verify_identity_access_mcp_server.tools.execute import _coerce_params
    from ibm_verify_identity_access_mcp_server.tools.registry._models import (
        Operation,
        OperationParam,
    )

    def _p(name: str, type_: str) -> OperationParam:
        return OperationParam(name=name, type=type_, required=False, default=None, description="")

    op = Operation(
        name="x",
        description="x",
        category="x",
        tags=[],
        read_only=True,
        parameters=[
            _p("i", "int | None"),
            _p("s", "str | None"),
            _p("l", "list | None"),
            _p("d", "dict | None"),
            _p("b", "bool | None"),
        ],
    )
    out = _coerce_params(
        op,
        {"i": "5", "s": 7, "l": "[1, 2]", "d": '{"a": 1}', "b": None, "extra": object},
    )
    assert out == {"i": 5, "s": "7", "l": [1, 2], "d": {"a": 1}, "extra": object}

    for bad in ({"i": "x"}, {"i": True}, {"s": ["a"]}, {"l": "{}"}, {"d": "[]"}):
        with pytest.raises(ValueError):
            _coerce_params(op, bad)


@pytest.mark.asyncio
async def test_list_mapping_rules_omits_content() -> None:
    """list_mapping_rules strips the JavaScript content from each rule."""
    ctx = MagicMock(spec=Context)

    mock_resp = MagicMock()
    mock_resp.success = True
    mock_resp.status_code = 200
    mock_resp.json = [
        {"id": "1", "name": "rule_one", "category": "InfoMap", "content": "SECRET_JS_ONE"},
        {"id": "2", "name": "rule_two", "category": "InfoMap", "content": "SECRET_JS_TWO"},
    ]

    mock_factory = MagicMock()
    mock_factory.get_access_control().mapping_rules.list_rules.return_value = mock_resp

    with patch("pyivia.Factory", return_value=mock_factory):
        res = await ivia_execute(ctx, "list_mapping_rules", host="10.0.0.1", password="secret")
        assert res.startswith("Success: ")
        rules = json.loads(res.removeprefix("Success: "))
        assert [r["name"] for r in rules] == ["rule_one", "rule_two"]
        for rule in rules:
            assert "content" not in rule
        assert "SECRET_JS" not in res


@pytest.mark.asyncio
async def test_execute_confirmation_cancelled() -> None:
    """Test state-modifying operation cancellation when user declines prompt."""
    _config.set_modifications_enabled(True)
    _config.set_skip_confirmation(False)

    ctx = MagicMock(spec=Context)
    with patch(
        "ibm_verify_identity_access_mcp_server.tools.execute.elicit_confirmation",
        new=AsyncMock(return_value=False),
    ):
        res = await ivia_execute(
            ctx,
            "delete_mapping_rule",
            host="10.0.0.1",
            password="secret",
            params={"rule_id": "1"},
        )
        assert res == "Operation cancelled by user."


@pytest.mark.asyncio
async def test_execute_bound_mode() -> None:
    """Test execution in bound-appliance mode."""
    _config.set_bound_appliance("ivia.local", "admin", "adminpass")

    ctx = MagicMock(spec=Context)
    # Passing host when bound should return an error directing to omit credentials
    res = await ivia_execute(
        ctx,
        "get_mapping_rule",
        host="manual-host.local",
        params={"rule_id": "1"},
    )
    assert "was ignored: this MCP server is pre-configured" in res


@pytest.mark.asyncio
async def test_execute_value_error_is_returned_and_logged_without_traceback(
    caplog: pytest.LogCaptureFixture, tmp_path: Path
) -> None:
    """A ValueError from a wrapper (rejected input) is an expected error, not a crash."""
    _config.set_local_file_dir(str(tmp_path))
    ctx = MagicMock(spec=Context)

    with patch("pyivia.Factory", return_value=MagicMock()):
        with caplog.at_level("WARNING"):
            res = await ivia_execute(
                ctx,
                "download_file",
                host="10.0.0.1",
                password="secret",
                params={"file_path": "ssl/a.crt", "local_path": "../escape.txt"},
            )

    assert res.startswith("Error: Operation failed: ")
    assert "escape" in res
    assert any("rejected" in r.getMessage() for r in caplog.records)
    # Expected rejections must not log a traceback at WARNING level or above.
    assert not [r for r in caplog.records if r.exc_info]


@pytest.mark.asyncio
async def test_execute_unexpected_exception_still_logs_traceback(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Non-ValueError failures are still logged with a traceback and returned as errors."""
    ctx = MagicMock(spec=Context)
    mock_factory = MagicMock()
    mock_factory.get_access_control().mapping_rules.get_rule.side_effect = RuntimeError("boom")

    with patch("pyivia.Factory", return_value=mock_factory):
        with caplog.at_level("ERROR"):
            res = await ivia_execute(
                ctx,
                "get_mapping_rule",
                host="10.0.0.1",
                password="secret",
                params={"rule_id": "1"},
            )

    assert res == "Error: Operation failed: boom"
    assert any(r.exc_info for r in caplog.records)
