"""SafeTestCatalogTool."""

from __future__ import annotations

from pathlib import Path

import pytest

from aisec_worker.agents.tools.safe_test_catalog import SafeTestCatalogTool
from aisec_worker.catalogue import load_catalogue
from support.builders import make_tool_context


@pytest.fixture
def tool(tool_context) -> SafeTestCatalogTool:
    return SafeTestCatalogTool(owner_key="test_designer").bind(tool_context)


def test_lists_predefined_templates_with_ids_and_descriptions(tool, tool_context) -> None:
    out = tool.invoke({"action": "list", "limit": 25})
    assert out.ok
    data = out.data
    assert data.total == len(tool_context.catalogue.views())
    assert data.catalogue_version == tool_context.catalogue.version
    assert all(t.technique_id and t.description for t in data.templates)


def test_filters_by_category_method_and_endpoint(tool) -> None:
    api1 = tool.invoke({"action": "list", "category": "API1"}).data.templates
    assert api1 and all(t.technique_id.startswith("api1.") for t in api1)
    posts = tool.invoke({"action": "list", "method": "POST", "limit": 25}).data.templates
    assert all("POST" in t.methods for t in posts)
    login_applicable = tool.invoke(
        {"action": "list", "endpoint_ref": "E01", "limit": 25}
    ).data.templates
    assert "api1.cross_user_object_access" not in {
        t.technique_id for t in login_applicable
    }  # GET-only


def test_template_detail_withholds_payload_values(tool) -> None:
    out = tool.invoke({"action": "get", "technique_id": "api8.sqli_boolean_based"})
    detail = out.data.template
    assert {p.payload_ref for p in detail.payloads} == {"bool_true", "bool_false", "login_comment"}
    assert all(p.description for p in detail.payloads)
    raw = tool._run(action="get", technique_id="api8.sqli_boolean_based")
    assert "OR '1'='1" not in raw and "1=1" not in raw  # no attack strings handed to the model


def test_disabled_or_unknown_templates_are_not_returned(tmp_path: Path) -> None:
    source = Path(load_catalogue().source).read_text(encoding="utf-8")
    patched = source.replace(
        "  - id: api4.bounded_burst\n", "  - id: api4.bounded_burst\n    enabled: false\n"
    )
    path = tmp_path / "catalogue.yaml"
    path.write_text(patched, encoding="utf-8")
    tool = SafeTestCatalogTool(owner_key="test_designer").bind(
        make_tool_context(catalogue=load_catalogue(path))
    )
    out = tool.invoke({"action": "get", "technique_id": "api4.bounded_burst"})
    assert not out.ok and out.error.code == "not_found"
    listed = tool.invoke({"action": "list", "category": "API4"}).data.templates
    assert "api4.bounded_burst" not in {t.technique_id for t in listed}


@pytest.mark.parametrize(
    ("args", "code"),
    [
        ({"action": "get"}, "invalid_input"),
        ({"action": "list", "category": "API42"}, "invalid_input"),
        ({"action": "get", "technique_id": "api1.does_not_exist"}, "not_found"),
        ({"action": "generate", "category": "API1"}, "invalid_input"),
        ({"action": "list", "endpoint_ref": "E99"}, "out_of_scope"),
        ({"action": "get", "technique_id": "rm -rf /"}, "invalid_input"),
    ],
)
def test_invalid_requests(tool, args, code) -> None:
    out = tool.invoke(args)
    assert not out.ok and out.error.code == code


def test_without_catalogue_nothing_is_returned() -> None:
    tool = SafeTestCatalogTool(owner_key="test_designer").bind(make_tool_context(catalogue=None))
    out = tool.invoke({"action": "list"})
    assert not out.ok and out.error.code == "catalogue_unavailable"
