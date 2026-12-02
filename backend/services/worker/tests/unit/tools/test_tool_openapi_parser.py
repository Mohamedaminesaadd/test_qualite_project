"""OpenAPIParserTool."""

from __future__ import annotations

import json

import pytest
import yaml

from aisec_worker.agents.tools.openapi_parser import OpenAPIParserTool
from support.builders import SPEC_PATH, make_tool_context


@pytest.fixture
def tool(tool_context) -> OpenAPIParserTool:
    return OpenAPIParserTool(owner_key="recon").bind(tool_context)


def test_overview(tool) -> None:
    out = tool.invoke({"spec_id": "shop", "view": "overview"})
    assert out.ok
    overview = out.data.overview
    assert overview.title == "Lab Shop API"
    assert overview.operation_count == 5
    assert overview.security_scheme_names == ["bearerAuth"]
    assert overview.servers_ignored == 1
    assert any("prompt-injection" in w for w in overview.warnings)


def test_operations_are_paged(tool) -> None:
    first = tool.invoke({"spec_id": "shop", "view": "operations", "limit": 2}).data
    assert [o.ref for o in first.operations] == ["E01", "E02"]
    assert first.total == 5 and first.next_offset == 2
    last = tool.invoke({"spec_id": "shop", "view": "operations", "offset": 4, "limit": 2}).data
    assert [o.ref for o in last.operations] == ["E05"] and last.next_offset is None


def test_operation_detail_includes_parameters_request_schema_and_auth(tool) -> None:
    login = tool.invoke(
        {"spec_id": "shop", "view": "operation", "operation_ref": "E01"}
    ).data.operation
    assert (login.method, login.path, login.security) == ("POST", "/rest/user/login", [])
    assert login.request_content_types == ["application/json"]
    assert {f.name for f in login.request_fields} == {"email", "password"}
    user = tool.invoke(
        {"spec_id": "shop", "view": "operation", "operation_ref": "E02"}
    ).data.operation
    assert [(p.name, p.location, p.required) for p in user.parameters] == [("id", "path", True)]
    assert user.security == ["bearerAuth"]


def test_security_view(tool) -> None:
    data = tool.invoke({"spec_id": "shop", "view": "security"}).data
    assert data.security_schemes[0].scheme == "bearer"
    auth = {o.ref: o.auth_required for o in data.operation_security}
    assert auth == {"E01": False, "E02": True, "E03": True, "E04": False, "E05": True}


def test_json_specifications_are_parsed_too() -> None:
    as_json = json.dumps(yaml.safe_load(SPEC_PATH.read_text())).encode()
    tool = OpenAPIParserTool(owner_key="recon").bind(
        make_tool_context(specs={"shop-json": as_json})
    )
    assert (
        tool.invoke({"spec_id": "shop-json", "view": "overview"}).data.overview.operation_count == 5
    )


def test_output_never_contains_server_hosts(tool) -> None:
    for view in ("overview", "operations", "security"):
        assert "juice-shop" not in tool._run(spec_id="shop", view=view)


@pytest.mark.parametrize(
    ("args", "code"),
    [
        ({"spec_id": "other", "view": "overview"}, "out_of_scope"),
        ({"spec_id": "../../etc/passwd", "view": "overview"}, "invalid_input"),
        ({"spec_id": "http://evil.example/spec.yaml", "view": "overview"}, "invalid_input"),
        ({"spec_id": "shop", "view": "operation"}, "invalid_input"),
        ({"spec_id": "shop", "view": "operation", "operation_ref": "E99"}, "not_found"),
        ({"spec_id": "shop", "view": "overview", "path": "/etc/passwd"}, "invalid_input"),
        ({"spec_id": "shop", "view": "operations", "limit": 1000}, "invalid_input"),
    ],
)
def test_invalid_or_out_of_scope_requests(tool, args, code) -> None:
    out = tool.invoke(args)
    assert not out.ok and out.error.code == code


def test_hostile_registered_spec_is_rejected_by_the_safe_parser() -> None:
    ctx = make_tool_context(specs={"bad": b'{"swagger": "2.0", "paths": {}}'})
    out = (
        OpenAPIParserTool(owner_key="recon")
        .bind(ctx)
        .invoke({"spec_id": "bad", "view": "overview"})
    )
    assert not out.ok and out.error.code == "untrusted_input_rejected"
