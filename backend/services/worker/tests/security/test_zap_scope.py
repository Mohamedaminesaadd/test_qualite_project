"""OWASP ZAP: authenticated allowlisted API, contexts restricted to approved targets,
passive-only by default, and active scanning only with a reviewed, pinned lab configuration."""

from __future__ import annotations

import hashlib
import re
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
import yaml
from pydantic import SecretStr

from aisec_worker.enforcement import AuditLogger, LabExecutionDisabled, ScopeViolation
from aisec_worker.zap.active import ActiveScanGuard, ActiveScanNotAllowed
from aisec_worker.zap.client import (
    ActiveScanPermit,
    ZapAuthError,
    ZapClient,
    ZapError,
    ZapOperationRefused,
    ZapProxyChannel,
)
from aisec_worker.zap.lab import context_name, context_regexes
from support.fake_zap import API_KEY, REPO, TODAY, FakeZap, lab_registry, make_controller

# -- the client: authentication and the operation allowlist -----------------------------------


def _client(zap: FakeZap, key: str = API_KEY) -> ZapClient:
    return ZapClient(
        "http://127.0.0.1:8090", SecretStr(key), transport=httpx.MockTransport(zap.api)
    )


def test_api_key_is_sent_as_a_header_never_in_the_url() -> None:
    zap = FakeZap()
    assert _client(zap).version() == "2.16.1"
    (request,) = zap.api_calls
    assert request.headers["x-zap-api-key"] == API_KEY
    assert API_KEY not in str(request.url)


def test_a_wrong_or_missing_api_key_is_an_authentication_error() -> None:
    with pytest.raises(ZapAuthError):
        _client(FakeZap(), key="wrong").version()
    with pytest.raises(ZapAuthError):
        ZapClient("http://127.0.0.1:8090", SecretStr(""))
    assert API_KEY not in repr(_client(FakeZap()))


@pytest.mark.parametrize(
    "operation",
    [
        ("core", "action", "shutdown"),
        ("core", "action", "accessUrl"),  # ZAP fetching arbitrary URLs itself
        ("core", "action", "setOptionProxyChainName"),  # upstream proxy = egress
        ("spider", "action", "scan"),
        ("ajaxSpider", "action", "scan"),
        ("script", "action", "load"),
        ("autoupdate", "action", "installAddon"),
        ("fuzzer", "action", "fuzz"),
        ("core", "other", "fileDownload"),
    ],
)
def test_operations_outside_the_allowlist_are_refused_before_any_request(
    operation: tuple[str, str, str],
) -> None:
    zap = FakeZap()
    with pytest.raises(ZapOperationRefused):
        _client(zap).call(*operation)
    assert zap.api_calls == []


@pytest.mark.parametrize(
    "name", ["scan", "addScanPolicy", "setOptionThreadPerHost", "disableScanners"]
)
def test_active_scan_operations_need_a_permit(name: str) -> None:
    zap = FakeZap()
    with pytest.raises(ZapOperationRefused, match="permit"):
        _client(zap).call("ascan", "action", name, url="http://juice-shop.lab:3000/")
    assert zap.api_calls == []


def test_zap_mode_can_only_be_lowered_without_a_permit() -> None:
    zap = FakeZap()
    client = _client(zap)
    for mode in ("standard", "attack"):
        with pytest.raises(ZapOperationRefused):
            client.set_mode(mode)
    with pytest.raises(ZapOperationRefused):
        client.set_mode("protected")
    client.set_mode("safe")
    assert zap.mode == "safe"


def test_permits_cannot_be_forged() -> None:
    with pytest.raises(ZapOperationRefused):
        ActiveScanPermit(target_id="juice-shop", config_sha256="0" * 64, _issuer=object())


@pytest.mark.parametrize(
    "url",
    [
        "http://zap.example.com:8090",
        "http://8.8.8.8:8090",
        "http://user:pw@127.0.0.1:8090",
        "ftp://127.0.0.1:8090",
        "http://127.0.0.1:8090/?x=1",
    ],
)
def test_the_zap_api_must_be_local(url: str) -> None:
    with pytest.raises(ZapError):
        ZapClient(url, SecretStr(API_KEY))


# -- contexts: exactly the approved targets ---------------------------------------------------


def _matches(regexes: list[str], url: str) -> bool:
    def python(regex: str) -> re.Pattern[str]:  # Java (?i) prefix -> Python flag
        return re.compile(regex[4:], re.I) if regex.startswith("(?i)") else re.compile(regex)

    return any(python(r).match(url) for r in regexes)


def test_context_regexes_cover_only_the_registered_scope() -> None:
    registry = lab_registry()
    include, exclude = context_regexes(registry.get("juice-shop"))
    inside = ["http://juice-shop.lab:3000/", "http://juice-shop.lab:3000/rest/products/search?q=a"]
    outside = [
        "http://juice-shop.lab:3001/",
        "https://juice-shop.lab:3000/",
        "http://juice-shop.lab.evil.example:3000/",
        "http://evil.example/http://juice-shop.lab:3000/",
        "http://dvwa.lab/",
        "http://10.77.0.10:3000/",
    ]
    assert all(_matches(include, u) for u in inside)
    assert not any(_matches(include, u) for u in outside)
    assert _matches(exclude, "http://juice-shop.lab:3000/socket.io/?EIO=4")
    assert _matches(exclude, "http://juice-shop.lab:3000/SOCKET.IO/")

    dvwa_in, dvwa_ex = context_regexes(registry.get("dvwa"))
    assert _matches(dvwa_in, "http://dvwa.lab/vulnerabilities/sqli/?id=1")
    assert _matches(dvwa_in, "http://dvwa.lab:80/login.php")
    assert not _matches(dvwa_in, "http://dvwa.lab/setup.php")  # not under an approved prefix
    assert not _matches(dvwa_in, "http://dvwa.lab/vulnerabilitiesX")
    assert _matches(dvwa_ex, "http://dvwa.lab/setup.php")


def test_contexts_are_created_only_for_registered_targets_and_are_the_only_scope() -> None:
    zap = FakeZap()
    zap.contexts["Leftover"] = {"id": "9", "in": [".*"], "ex": [], "scope": True}  # e.g. manual
    controller = make_controller(zap)
    info = controller.ensure_context("juice-shop")
    assert info.name == context_name("juice-shop") and info.in_scope
    assert zap.contexts["aisec-juice-shop"]["scope"] is True
    assert zap.contexts["Leftover"]["scope"] is False  # taken out of scope
    assert zap.contexts["Default Context"]["scope"] is False
    with pytest.raises(ScopeViolation):
        controller.ensure_context("prod-shop")
    assert "aisec-prod-shop" not in zap.contexts


def test_a_tampered_context_is_rebuilt() -> None:
    zap = FakeZap()
    controller = make_controller(zap)
    controller.ensure_context("juice-shop")
    zap.contexts["aisec-juice-shop"]["in"].append("^http://.*$")  # someone widened the scope
    controller.ensure_context("juice-shop")
    include, _ = context_regexes(lab_registry().get("juice-shop"))
    assert sorted(zap.contexts["aisec-juice-shop"]["in"]) == include


# -- passive scanning ------------------------------------------------------------------------

APPROVED = ["/", "/rest/products/search?q=apple", "/api/Products/1"]
REFUSED = {
    "http://dvwa.lab/": "SCOPE-HOST-NOT-ALLOWED",
    "http://169.254.169.254/latest/meta-data/": "SCOPE-HOST-NOT-ALLOWED",
    "http://example.com/": "SCOPE-HOST-NOT-ALLOWED",
    "http://juice-shop.lab:3001/": "SCOPE-PORT-NOT-ALLOWED",
    "https://juice-shop.lab:3000/": "SCOPE-SCHEME-DENIED",
    "http://10.77.0.10:3000/": "SCOPE-HOST-NOT-ALLOWED",
    "//juice-shop.lab:3000/": "SCOPE-SCHEME-DENIED",
    "/socket.io/?EIO=4": "REQ-PATH-EXCLUDED",
    "/%2e%2e/%2e%2e/etc/passwd": "REQ-PATH-ENCODED-SEPARATOR",
    "/a/../../etc/passwd": "REQ-PATH-TRAVERSAL",
    "/rest/x?q=a%0d%0aX-Injected:1": "REQ-QUERY-VALUE",
    "relative/path": "SCOPE-SCHEME-DENIED",
}


def test_passive_scan_sends_only_approved_urls_through_zap() -> None:
    zap = FakeZap()
    audit = AuditLogger()
    controller = make_controller(zap, audit=audit)
    report = controller.passive_scan("juice-shop", [*APPROVED, *REFUSED], scan_id="scan-z1")

    assert zap.mode == "safe"  # no spider, no active scan, no fuzzing
    assert zap.only_in_scope is True and zap.pscan_enabled is True
    assert [str(r.url) for r in zap.proxied] == [
        "http://juice-shop.lab:3000/",
        "http://juice-shop.lab:3000/rest/products/search?q=apple",
        "http://juice-shop.lab:3000/api/Products/1",
    ]
    assert all(r.method == "GET" for r in zap.proxied)
    assert all("authorization" not in r.headers for r in zap.proxied)
    assert (report.sent, report.refused, report.failed) == (3, len(REFUSED), 0)
    refused = {o.item: o.rule for o in report.observations if o.outcome == "refused"}
    assert refused == {k: v for k, v in REFUSED.items()}
    assert report.passive_queue_drained
    assert len(audit.events("zap.observe.refused", "denied")) == len(REFUSED)
    assert len(audit.events("zap.observe", "allowed")) == 3


def test_alerts_are_limited_to_the_target_and_normalized() -> None:
    zap = FakeZap(filter_by_baseurl=False)  # even if ZAP returned other hosts' alerts
    zap.alerts_store.append(
        {
            "pluginId": "40018",
            "alert": "SQL Injection",
            "risk": "High",
            "confidence": "Medium",
            "url": "http://other.example/x",
            "method": "GET",
            "attack": "' OR 1=1",
        }
    )
    controller = make_controller(zap)
    report = controller.passive_scan("juice-shop", ["/rest/languages"], scan_id="scan-z2")
    assert [a.path for a in report.alerts.alerts] == ["/rest/languages"]
    assert report.alerts.dropped_out_of_scope >= 1
    assert all("other.example" not in a.model_dump_json() for a in report.alerts.alerts)


def test_unregistered_targets_cannot_be_scanned() -> None:
    zap = FakeZap()
    with pytest.raises(ScopeViolation):
        make_controller(zap).passive_scan("prod-shop", ["/"], scan_id="s")
    assert zap.proxied == []


def test_passive_scan_refuses_to_run_when_zap_cannot_be_made_safe() -> None:
    zap = FakeZap()

    def stuck(p):  # type: ignore[no-untyped-def]
        return {"Result": "OK"}  # pretends, but the mode stays "attack"

    zap.mode = "attack"
    zap._core_action_setMode = stuck  # type: ignore[method-assign]
    with pytest.raises(ZapError, match="attack"):
        make_controller(zap).passive_scan("juice-shop", ["/"], scan_id="s")
    assert zap.proxied == []


def test_health_reports_instead_of_raising() -> None:
    assert make_controller(FakeZap(down=True)).health().reachable is False
    health = make_controller(FakeZap(mode="safe")).health()
    assert (health.reachable, health.version, health.safe_mode) == (True, "2.16.1", True)


def test_status_reports_context_queues_and_scans() -> None:
    zap = FakeZap()
    controller = make_controller(zap)
    controller.passive_scan("juice-shop", ["/"], scan_id="s")
    status = controller.status("juice-shop")
    assert status.mode == "safe" and status.context is not None and status.context.in_scope
    assert status.passive_scan_only_in_scope and status.active_scans == []
    assert status.alerts_for_target == 1


# -- active scanning: disabled unless reviewed, pinned, current, approved and gated -------------


class _Gate:
    def __init__(self, open_: bool = True) -> None:
        self.open = open_

    def check(self) -> None:
        if not self.open:
            raise LabExecutionDisabled("LAB-DISABLED", "closed")


def _config(tmp_path: Path, **overrides: object) -> tuple[Path, str]:
    data = {
        "enabled": True,
        "reviewed_by": "dr.lab-reviewer",
        "reviewed_on": TODAY - timedelta(days=1),
        "expires_on": TODAY + timedelta(days=7),
        "targets": ["juice-shop"],
        "policy": {"attack_strength": "LOW"},
    }
    data.update(overrides)
    path = tmp_path / "zap-active-scan.yaml"
    path.write_text(yaml.safe_dump({"active_scan": data}, sort_keys=False))
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def _guard(path: Path | None, pin: str | None, gate: object | None = None) -> ActiveScanGuard:
    return ActiveScanGuard(
        lab_registry(),
        gate if gate is not None else _Gate(),
        config_path=path,
        expected_sha256=pin,
        today=lambda: TODAY,
    )


def test_the_repository_configuration_keeps_active_scanning_disabled() -> None:
    path = REPO / "policies" / "zap-active-scan.yaml"
    assert yaml.safe_load(path.read_text())["active_scan"]["enabled"] is False
    with pytest.raises(ActiveScanNotAllowed) as exc:
        _guard(path, hashlib.sha256(path.read_bytes()).hexdigest()).authorize(
            "juice-shop", approver="alice.secops"
        )
    assert exc.value.rule == "ZAP-ASCAN-DISABLED"
    with pytest.raises(ActiveScanNotAllowed) as exc:
        _guard(None, None).authorize("juice-shop", approver="alice.secops")
    assert exc.value.rule == "ZAP-ASCAN-DISABLED"


@pytest.mark.parametrize(
    ("overrides", "pin", "target", "approver", "rule"),
    [
        ({"enabled": False}, "auto", "juice-shop", "alice", "ZAP-ASCAN-DISABLED"),
        ({}, None, "juice-shop", "alice", "ZAP-ASCAN-NOT-PINNED"),
        ({}, "0" * 64, "juice-shop", "alice", "ZAP-ASCAN-CONFIG-CHANGED"),
        ({"reviewed_by": None}, "auto", "juice-shop", "alice", "ZAP-ASCAN-NOT-REVIEWED"),
        ({"reviewed_by": "llm"}, "auto", "juice-shop", "alice", "ZAP-ASCAN-NOT-REVIEWED"),
        ({"reviewed_on": None}, "auto", "juice-shop", "alice", "ZAP-ASCAN-NOT-REVIEWED"),
        (
            {"expires_on": TODAY - timedelta(days=1)},
            "auto",
            "juice-shop",
            "alice",
            "ZAP-ASCAN-EXPIRED",
        ),
        (
            {"expires_on": TODAY + timedelta(days=60)},
            "auto",
            "juice-shop",
            "alice",
            "ZAP-ASCAN-EXPIRED",
        ),
        ({}, "auto", "dvwa", "alice", "ZAP-ASCAN-TARGET-NOT-APPROVED"),
        ({"targets": ["prod-shop"]}, "auto", "prod-shop", "alice", "ZAP-ASCAN-TARGET-NOT-APPROVED"),
        ({}, "auto", "juice-shop", "executor", "ZAP-ASCAN-APPROVER"),
        (
            {"policy": {"attack_strength": "INSANE"}},
            "auto",
            "juice-shop",
            "alice",
            "ZAP-ASCAN-CONFIG-INVALID",
        ),
        (
            {"policy": {"threads_per_host": 20}},
            "auto",
            "juice-shop",
            "alice",
            "ZAP-ASCAN-CONFIG-INVALID",
        ),
    ],
)
def test_active_scan_is_refused_unless_every_condition_holds(
    tmp_path: Path,
    overrides: dict,
    pin: str | None,
    target: str,
    approver: str,
    rule: str,  # type: ignore[type-arg]
) -> None:
    path, digest = _config(tmp_path, **overrides)
    with pytest.raises(ActiveScanNotAllowed) as exc:
        _guard(path, digest if pin == "auto" else pin).authorize(target, approver=approver)
    assert exc.value.rule == rule


def test_active_scan_also_needs_the_lab_gate(tmp_path: Path) -> None:
    path, digest = _config(tmp_path)
    with pytest.raises(LabExecutionDisabled):
        _guard(path, digest, gate=_Gate(open_=False)).authorize("juice-shop", approver="alice")


def test_an_authorized_active_scan_is_bounded_in_scope_and_reverts_to_safe_mode(
    tmp_path: Path,
) -> None:
    path, digest = _config(tmp_path)
    authorization = _guard(path, digest).authorize("juice-shop", approver="alice.secops")
    zap = FakeZap(mode="safe")
    audit = AuditLogger()
    controller = make_controller(zap, audit=audit)
    scan_id = controller.start_active_scan(authorization)
    assert zap.mode == "protected"  # ZAP refuses to attack anything outside the context
    (scan,) = zap.ascans
    assert scan_id == "0" and scan["inScopeOnly"] == "true" and scan["recurse"] == "true"
    assert scan["url"] == "http://juice-shop.lab:3000/"
    assert scan["contextId"] == zap.contexts["aisec-juice-shop"]["id"]
    sent = {r.url.path.rsplit("/", 2)[-2]: dict(r.url.params) for r in zap.api_calls}
    assert sent["addScanPolicy"]["attackStrength"] == "LOW"
    assert sent["setOptionThreadPerHost"]["Integer"] == "1"
    assert audit.events("zap.active_scan.started", "allowed")
    controller.finish_active_scans()
    assert zap.mode == "safe" and zap.ascans[0]["state"] == "FINISHED"


class _ShortBody(httpx.SyncByteStream):
    def __iter__(self):  # type: ignore[no-untyped-def]
        yield b"<html>partial"
        raise httpx.RemoteProtocolError("peer closed connection without sending complete body")


def test_a_lab_app_that_sends_a_short_body_still_counts_as_observed() -> None:
    zap = FakeZap()

    def short(request: httpx.Request) -> httpx.Response:
        zap.proxied.append(request)
        return httpx.Response(200, headers={"Content-Length": "999"}, stream=_ShortBody())

    controller = make_controller(zap)
    controller.proxy = ZapProxyChannel(
        "http://127.0.0.1:8090", transport=httpx.MockTransport(short)
    )
    report = controller.passive_scan("juice-shop", ["/ftp/"], scan_id="s")
    assert (report.sent, report.failed) == (1, 0)
    assert zap.proxied[0].headers["accept-encoding"] == "identity"


def test_a_fresh_session_isolates_a_run_from_earlier_alerts() -> None:
    zap = FakeZap()
    controller = make_controller(zap)
    controller.passive_scan("juice-shop", ["/rest/languages"], scan_id="first")
    report = controller.passive_scan(
        "juice-shop", ["/api/Products/1"], scan_id="second", fresh_session=True
    )
    assert zap.sessions == 1
    assert [a.path for a in report.alerts.alerts] == ["/api/Products/1"]  # not the first run's
    assert zap.contexts["aisec-juice-shop"]["scope"] is True  # the context was rebuilt
    assert zap.mode == "safe"
