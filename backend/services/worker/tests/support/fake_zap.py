"""A stateful in-memory stand-in for the OWASP ZAP API and proxy (httpx.MockTransport handlers)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx
from pydantic import SecretStr

from aisec_worker.enforcement import (
    AuditLogger,
    RateLimiter,
    RegistryResolver,
    ScopeValidator,
    TargetRegistry,
    load_targets,
)
from aisec_worker.zap.client import ZapClient, ZapProxyChannel
from aisec_worker.zap.lab import ZapLabController

REPO = Path(__file__).resolve().parents[5]
API_KEY = "test-zap-key-0123456789"


@dataclass
class FakeZap:
    key: str = API_KEY
    mode: str = "standard"
    contexts: dict[str, dict[str, Any]] = field(
        default_factory=lambda: {"Default Context": {"id": "1", "in": [], "ex": [], "scope": True}}
    )
    only_in_scope: bool = False
    pscan_enabled: bool = True
    records: int = 0
    alerts_store: list[dict[str, Any]] = field(default_factory=list)
    ascans: list[dict[str, Any]] = field(default_factory=list)
    api_calls: list[httpx.Request] = field(default_factory=list)
    proxied: list[httpx.Request] = field(default_factory=list)
    filter_by_baseurl: bool = True
    down: bool = False
    sessions: int = 0
    _next_id: int = 2

    # -- API ---------------------------------------------------------------------------------

    def api(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("connection refused")
        self.api_calls.append(request)
        if request.headers.get("x-zap-api-key") != self.key:
            return httpx.Response(400, json={"code": "bad_api_key", "message": "Missing key"})
        _, _json, component, kind, name, _ = request.url.path.split("/")
        p = dict(request.url.params)
        handler = getattr(self, f"_{component}_{kind}_{name}", None)
        if handler is None:
            return httpx.Response(400, json={"code": "no_implementor", "message": name})
        result = handler(p)
        if isinstance(result, httpx.Response):
            return result
        return httpx.Response(200, json=result)

    def _core_view_version(self, p: dict) -> dict:  # type: ignore[type-arg]
        return {"version": "2.16.1"}

    def _core_view_mode(self, p: dict) -> dict:  # type: ignore[type-arg]
        return {"mode": self.mode}

    def _core_action_setMode(self, p: dict) -> dict:  # type: ignore[type-arg]
        self.mode = p["mode"]
        return {"Result": "OK"}

    def _core_action_newSession(self, p: dict) -> dict:  # type: ignore[type-arg]
        self.contexts = {"Default Context": {"id": "1", "in": [], "ex": [], "scope": True}}
        self.alerts_store, self.sessions = [], self.sessions + 1
        return {"Result": "OK"}

    def _context_view_contextList(self, p: dict) -> dict:  # type: ignore[type-arg]
        return {"contextList": list(self.contexts)}

    def _context_view_context(self, p: dict) -> dict:  # type: ignore[type-arg]
        c = self.contexts[p["contextName"]]
        return {
            "context": {"name": p["contextName"], "id": c["id"], "inScope": str(c["scope"]).lower()}
        }

    def _context_view_includeRegexs(self, p: dict) -> dict:  # type: ignore[type-arg]
        return {"includeRegexs": list(self.contexts[p["contextName"]]["in"])}

    def _context_view_excludeRegexs(self, p: dict) -> dict:  # type: ignore[type-arg]
        return {"excludeRegexs": list(self.contexts[p["contextName"]]["ex"])}

    def _context_action_newContext(self, p: dict) -> dict:  # type: ignore[type-arg]
        self.contexts[p["contextName"]] = {
            "id": str(self._next_id),
            "in": [],
            "ex": [],
            "scope": False,
        }
        self._next_id += 1
        return {"contextId": self.contexts[p["contextName"]]["id"]}

    def _context_action_removeContext(self, p: dict) -> dict:  # type: ignore[type-arg]
        self.contexts.pop(p["contextName"])
        return {"Result": "OK"}

    def _context_action_includeInContext(self, p: dict) -> dict:  # type: ignore[type-arg]
        self.contexts[p["contextName"]]["in"].append(p["regex"])
        return {"Result": "OK"}

    def _context_action_excludeFromContext(self, p: dict) -> dict:  # type: ignore[type-arg]
        self.contexts[p["contextName"]]["ex"].append(p["regex"])
        return {"Result": "OK"}

    def _context_action_setContextInScope(self, p: dict) -> dict:  # type: ignore[type-arg]
        self.contexts[p["contextName"]]["scope"] = p["booleanInScope"] == "true"
        return {"Result": "OK"}

    def _pscan_view_recordsToScan(self, p: dict) -> dict:  # type: ignore[type-arg]
        current, self.records = self.records, 0  # the queue drains between polls
        return {"recordsToScan": str(current)}

    def _pscan_view_scanOnlyInScope(self, p: dict) -> dict:  # type: ignore[type-arg]
        return {"scanOnlyInScope": str(self.only_in_scope).lower()}

    def _pscan_action_setScanOnlyInScope(self, p: dict) -> dict:  # type: ignore[type-arg]
        self.only_in_scope = p["onlyInScope"] == "true"
        return {"Result": "OK"}

    def _pscan_action_setEnabled(self, p: dict) -> dict:  # type: ignore[type-arg]
        self.pscan_enabled = p["enabled"] == "true"
        return {"Result": "OK"}

    def _alert_view_alerts(self, p: dict) -> dict:  # type: ignore[type-arg]
        base = p.get("baseurl", "")
        items = [
            a for a in self.alerts_store if not self.filter_by_baseurl or a["url"].startswith(base)
        ]
        start, count = int(p.get("start", 0)), int(p.get("count", 100))
        return {"alerts": items[start : start + count]}

    def _alert_view_numberOfAlerts(self, p: dict) -> dict:  # type: ignore[type-arg]
        base = p.get("baseurl", "")
        return {"numberOfAlerts": str(sum(a["url"].startswith(base) for a in self.alerts_store))}

    def _ascan_view_scans(self, p: dict) -> dict:  # type: ignore[type-arg]
        return {"scans": self.ascans}

    def _spider_view_scans(self, p: dict) -> dict:  # type: ignore[type-arg]
        return {"scans": []}

    def _ascan_action_scan(self, p: dict) -> dict | httpx.Response:  # type: ignore[type-arg]
        if self.mode == "safe":
            return httpx.Response(400, json={"code": "mode_violation", "message": "safe mode"})
        self.ascans.append({"id": str(len(self.ascans)), "progress": "0", "state": "RUNNING", **p})
        return {"scan": str(len(self.ascans) - 1)}

    def _ascan_action_stopAllScans(self, p: dict) -> dict:  # type: ignore[type-arg]
        for scan in self.ascans:
            scan["state"] = "FINISHED"
        return {"Result": "OK"}

    def __getattr__(self, name: str):  # type: ignore[no-untyped-def]
        if name.startswith("_ascan_action_"):  # policy/option setters: accept and record
            return lambda p: {"Result": "OK"}
        raise AttributeError(name)

    # -- proxy -------------------------------------------------------------------------------

    def proxy(self, request: httpx.Request) -> httpx.Response:
        self.proxied.append(request)
        self.records += 1
        url = str(request.url)
        self.alerts_store.append(
            {
                "pluginId": "10021",
                "alert": "X-Content-Type-Options Header Missing",
                "risk": "Low",
                "confidence": "Medium",
                "url": url,
                "method": request.method,
                "cweid": "693",
                "wascid": "15",
                "evidence": "",
                "description": "The Anti-MIME-Sniffing header was not set.",
                "solution": "Set X-Content-Type-Options: nosniff.",
            }
        )
        return httpx.Response(200, text="<html>lab</html>")


def lab_registry() -> TargetRegistry:
    return load_targets(REPO / "policies" / "lab-targets.yaml")


def make_controller(zap: FakeZap, *, audit: AuditLogger | None = None) -> ZapLabController:
    registry = lab_registry()
    return ZapLabController(
        ZapClient(
            "http://127.0.0.1:8090", SecretStr(zap.key), transport=httpx.MockTransport(zap.api)
        ),
        ZapProxyChannel("http://127.0.0.1:8090", transport=httpx.MockTransport(zap.proxy)),
        registry=registry,
        scope=ScopeValidator(registry, RegistryResolver(registry)),
        rate_limiter=RateLimiter(registry, sleep=lambda _s: None),
        audit=audit or AuditLogger(),
        clock=lambda: datetime(2026, 12, 2, 12, 0, tzinfo=UTC),
        sleep=lambda _s: None,
        passive_wait_s=5,
    )


TODAY = date(2026, 12, 2)
