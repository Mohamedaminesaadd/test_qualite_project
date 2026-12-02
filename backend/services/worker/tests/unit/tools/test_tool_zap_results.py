"""ZAPResultsTool, ZAP normalisation and the read-only result sources."""

from __future__ import annotations

import inspect
import json

import httpx
import pytest
from pydantic import SecretStr

from aisec_worker.agents.tools.zap_results import ZAPResultsTool
from aisec_worker.errors import ExecutionServiceUnavailableError
from aisec_worker.execution.gateway_client import GatewayExecutionClient
from aisec_worker.zap import (
    GatewayZapResultsSource,
    StaticZapResultsSource,
    ZapResultsSource,
    normalize_alerts,
)
from support.builders import ZAP_ALERTS_PATH, make_tool_context, shop_endpoints

RAW = json.loads(ZAP_ALERTS_PATH.read_text())


@pytest.fixture
def tool(tool_context) -> ZAPResultsTool:
    return ZAPResultsTool(owner_key="result_analyzer").bind(tool_context)


def test_normalisation_scopes_maps_and_deduplicates() -> None:
    result = normalize_alerts(RAW, allowed_hosts=["juice-shop"], inventory=shop_endpoints())
    assert result.dropped_out_of_scope == 1  # google-analytics.com
    assert result.dropped_invalid == 1  # no plugin id
    by_plugin = {a.plugin_id: a for a in result.alerts}
    assert by_plugin[10021].occurrences == 2 and by_plugin[10021].endpoint_ref == "E02"
    assert (
        by_plugin[90022].endpoint_ref == "E04" and by_plugin[90022].path == "/rest/products/search"
    )
    assert by_plugin[10098].endpoint_ref == "E03"
    assert by_plugin[10027].endpoint_ref is None  # /main.js is not an API endpoint
    assert result.alerts[0].risk == "high"  # sorted by risk
    assert by_plugin[40018].attack_used is True


def test_output_contains_no_hosts_query_values_attack_strings_or_secrets(tool) -> None:
    raw = tool._run(min_risk="informational", limit=50)
    assert "juice-shop" not in raw and "google-analytics" not in raw
    assert "q=" not in raw and "OR '1'='1" not in raw
    assert "eyJhbGciOiJIUzI1NiJ9" not in raw  # JWT in a ZAP evidence string was redacted


def test_filters(tool) -> None:
    medium = tool.invoke({"min_risk": "medium"}).data
    assert {a.risk for a in medium.alerts} <= {"medium", "high"}
    assert medium.total_in_scope == 5
    search = tool.invoke({"min_risk": "informational", "endpoint_ref": "E04"}).data
    assert {a.plugin_id for a in search.alerts} == {40018, 90022}


def test_results_are_fetched_once_per_run() -> None:
    calls = []

    class CountingSource(ZapResultsSource):
        def fetch_alerts(self, scan_id: str):  # type: ignore[no-untyped-def]
            calls.append(scan_id)
            return RAW

    tool = ZAPResultsTool(owner_key="result_analyzer").bind(
        make_tool_context(zap_source=CountingSource())
    )
    tool.invoke({})
    tool.invoke({"min_risk": "high"})
    assert calls == ["scan-001"]


def test_unavailable_or_missing_source() -> None:
    class Down(ZapResultsSource):
        def fetch_alerts(self, scan_id: str):  # type: ignore[no-untyped-def]
            raise ExecutionServiceUnavailableError("gateway down")

    for source in (Down(), None):
        tool = ZAPResultsTool(owner_key="result_analyzer").bind(
            make_tool_context(zap_source=source)
        )
        out = tool.invoke({})
        assert not out.ok and out.error.code == "source_unavailable"


@pytest.mark.parametrize(
    ("args", "code"),
    [
        ({"endpoint_ref": "E99"}, "out_of_scope"),
        ({"min_risk": "critical"}, "invalid_input"),
        ({"scan": "active"}, "invalid_input"),
        ({"limit": 500}, "invalid_input"),
    ],
)
def test_invalid_requests(tool, args, code) -> None:
    out = tool.invoke(args)
    assert not out.ok and out.error.code == code


def test_sources_cannot_initiate_scans() -> None:
    """No scan, spider, attack or configuration capability exists anywhere in the ZAP path."""
    forbidden = ("scan", "spider", "attack", "ascan", "start", "policy", "context", "configure")
    for cls in (ZapResultsSource, StaticZapResultsSource, GatewayZapResultsSource, ZAPResultsTool):
        public = [
            n for n, _ in inspect.getmembers(cls, inspect.isfunction) if not n.startswith("_")
        ]
        assert not [n for n in public if any(w in n.lower() for w in forbidden)], cls.__name__


def test_gateway_source_only_issues_signed_read_only_gets() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"alerts": RAW[:2]})

    client = GatewayExecutionClient(
        "http://gateway:8081",
        key=SecretStr("k"),
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    alerts = GatewayZapResultsSource(client).fetch_alerts("scan-001")
    assert len(alerts) == 2
    assert [(r.method, r.url.path) for r in seen] == [
        ("GET", "/internal/v1/scans/scan-001/zap-alerts")
    ]
    assert seen[0].headers["X-AISec-Signature"]
