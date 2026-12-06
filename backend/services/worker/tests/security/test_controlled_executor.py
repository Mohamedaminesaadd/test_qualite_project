"""ControlledHttpExecutor: per-request approval, timeouts, size limits, evidence, the lab gate."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from aisec_worker.catalogue import load_catalogue
from aisec_worker.enforcement import AGENT_IDENTITIES, LabExecutionDisabled, LabExecutionGate
from aisec_worker.enforcement.attestation import (
    REQUIRED_MODULES,
    SelfTestAttestation,
    enforcement_sha256,
    write_attestation,
)
from aisec_worker.enforcement.attestation import (
    tests_sha256 as suite_sha256,
)
from aisec_worker.enforcement.builder import USER_AGENT
from support.builders import endpoint, make_test_case
from support.security_lab import LAB_IP, NOW, SECRET_A, Lab, make_target


def test_an_approved_test_is_sent_exactly_as_built_by_code(lab: Lab) -> None:
    test = make_test_case("TC01")
    record = lab.executor().run_test(lab.authorize(test), test, endpoint("E02"))
    assert (record.outcome, record.status_code, record.rule) == ("sent", 200, None)
    (sent,) = lab.server.requests
    assert sent.method == "GET"
    assert str(sent.url) == f"http://{LAB_IP}:8080/api/Users/2"  # OBJECT_ID_OF:user_b -> 2
    assert sent.headers["host"] == "shop.lab:8080"
    assert sent.headers["user-agent"] == USER_AGENT
    assert sent.headers["accept-encoding"] == "identity"
    assert sent.headers["x-aisec-scan"] == "scan-sec-001"
    assert sent.headers["authorization"] == f"Bearer {SECRET_A}"
    events = [e["event"] for e in lab.audit.records]
    assert events == ["request.sent", "response.received"]


def test_baselines_use_synthetic_data(lab: Lab) -> None:
    test = make_test_case("TC01")
    record = lab.executor().run_baseline(
        lab.authorize(test), endpoint("E02"), auth_profile="user_a"
    )
    assert record.kind == "baseline" and record.outcome == "sent"
    assert lab.server.requests[0].url.path == "/api/Users/1"  # the profile's own synthetic object


# -- human approval, checked for every request -----------------------------------------------


def test_a_test_that_was_not_approved_is_refused(lab: Lab) -> None:
    approved, other = make_test_case("TC01"), make_test_case("TC02", auth_profile="user_b")
    record = lab.executor().run_test(lab.authorize(approved), other, endpoint("E02"))
    assert (record.outcome, record.rule) == ("blocked", "APPROVAL-TEST-NOT-APPROVED")
    assert lab.server.requests == []


def test_a_test_edited_after_approval_is_refused(lab: Lab) -> None:
    approved = make_test_case("TC01")
    tampered = approved.model_copy(update={"auth_profile": "user_b"})
    record = lab.executor().run_test(lab.authorize(approved), tampered, endpoint("E02"))
    assert record.rule == "APPROVAL-TEST-NOT-APPROVED"
    assert lab.server.requests == []


@pytest.mark.parametrize(
    ("overrides", "rule"),
    [
        ({"expires_at": NOW - timedelta(seconds=1)}, "APPROVAL-EXPIRED"),
        ({"expires_at": NOW}, "APPROVAL-EXPIRED"),
    ],
)
def test_an_expired_approval_is_refused(lab: Lab, overrides: dict, rule: str) -> None:  # type: ignore[type-arg]
    test = make_test_case("TC01")
    record = lab.executor().run_test(lab.authorize(test, **overrides), test, endpoint("E02"))
    assert (record.outcome, record.rule) == ("blocked", rule)


def test_a_test_cannot_be_sent_to_another_endpoint(lab: Lab) -> None:
    test = make_test_case("TC01")
    record = lab.executor().run_test(lab.authorize(test), test, endpoint("E03"))
    assert record.rule == "APPROVAL-ENDPOINT-MISMATCH"
    assert lab.server.requests == []


@pytest.mark.parametrize("approver", [*sorted(AGENT_IDENTITIES)[:6], "LLM", " system ", "", "x"])
def test_approvals_must_name_a_human(lab: Lab, approver: str) -> None:
    with pytest.raises(ValidationError):
        lab.authorize(make_test_case("TC01"), approver=approver)


def test_agent_identity_list_covers_every_agent() -> None:
    from aisec_worker.agents.permissions import PROFILES

    assert set(PROFILES) <= AGENT_IDENTITIES


# -- execution limits ------------------------------------------------------------------------


class _Endless(httpx.SyncByteStream):
    def __init__(self) -> None:
        self.chunks_served = 0

    def __iter__(self) -> Iterator[bytes]:
        while True:
            self.chunks_served += 1
            yield b"x" * 4096


def test_response_size_is_capped_while_streaming(lab: Lab) -> None:
    stream = _Endless()
    lab.server.routes["/api/Users/2"] = lambda _r: httpx.Response(200, stream=stream)
    from aisec_worker.enforcement import ScopeValidator, TargetRegistry

    lab.registry = TargetRegistry(make_target(max_response_bytes=10_000))
    lab.scope = ScopeValidator(lab.registry, lab.resolver)
    from aisec_worker.enforcement import RateLimiter

    lab.limiter = RateLimiter(lab.registry, clock=lab.clock, sleep=lab.clock.sleep)
    test = make_test_case("TC01")
    record = lab.executor().run_test(lab.authorize(test), test, endpoint("E02"))
    assert record.truncated and record.bytes_received == 10_000
    assert stream.chunks_served <= 4  # stopped reading; did not drain an endless body
    assert len(record.response_excerpt) <= 4000


def test_declared_oversized_responses_are_not_read(lab: Lab) -> None:
    lab.server.routes["/api/Users/2"] = lambda _r: httpx.Response(
        200, headers={"Content-Length": "999999999"}, stream=_Endless()
    )
    test = make_test_case("TC01")
    record = lab.executor().run_test(lab.authorize(test), test, endpoint("E02"))
    assert record.truncated and record.bytes_received == 0


@pytest.mark.parametrize(
    ("exception", "error_class"),
    [
        (httpx.ReadTimeout("slow"), "timeout"),
        (httpx.ConnectTimeout("slow"), "timeout"),
        (httpx.ConnectError("refused"), "connection"),
        (httpx.RemoteProtocolError("bad"), "connection"),
    ],
)
def test_transport_failures_are_recorded_not_retried_blindly(
    lab: Lab, exception: Exception, error_class: str
) -> None:
    def fail(_request: httpx.Request) -> httpx.Response:
        raise exception

    lab.server.routes["/api/Users/2"] = fail
    test = make_test_case("TC01")
    record = lab.executor().run_test(lab.authorize(test), test, endpoint("E02"))
    assert (record.outcome, record.error_class) == ("failed", error_class)
    assert len(lab.server.requests) == 1


def test_timeouts_are_always_set_from_the_target_registration(lab: Lab) -> None:
    seen: dict[str, object] = {}

    def capture(request: httpx.Request) -> httpx.Response:
        seen.update(request.extensions["timeout"])
        return httpx.Response(200)

    lab.server.routes["/api/Users/2"] = capture
    test = make_test_case("TC01")
    lab.executor().run_test(lab.authorize(test), test, endpoint("E02"))
    assert seen == {"connect": 3.0, "read": 10.0, "write": 10.0, "pool": 3.0}


def test_server_errors_are_kept_as_evidence(lab: Lab) -> None:
    lab.server.routes["/rest/products/search"] = lambda _r: httpx.Response(
        500, text='SQLITE_ERROR: near "\'": syntax error\n at Database.all (/app/x.js:1:1)'
    )
    test = make_test_case(
        "TC03",
        endpoint_ref="E04",
        category="API8:2023 Security Misconfiguration",
        technique_id="api8.sqli_error_based",
        auth_profile="anonymous",
        mutations=[
            {"location": "query", "name": "q", "value": None, "payload_ref": "single_quote"}
        ],
        detectors=["error_signature"],
    )
    record = lab.executor().run_test(lab.authorize(test), test, endpoint("E04"))
    assert (record.outcome, record.status_code, record.error_class) == ("sent", 500, "server_error")
    assert "SQLITE_ERROR" in record.response_excerpt
    assert lab.server.requests[0].url.params["q"] == "'"
    assert "authorization" not in lab.server.requests[0].headers  # anonymous profile


# -- the lab execution gate ------------------------------------------------------------------


def _attest(path: Path, **overrides: object) -> None:
    data: dict[str, object] = {
        "enforcement_sha256": enforcement_sha256(),
        "tests_sha256": suite_sha256(),
        "catalogue_sha256": load_catalogue().sha256,
        "passed": 300,
        "failed": 0,
        "errors": 0,
        "skipped": 0,
        "exit_code": 0,
        "modules_passed": list(REQUIRED_MODULES),
        "created_at": NOW,
    }
    data.update(overrides)
    write_attestation(path, SelfTestAttestation.model_validate(data))


def _gate(tmp_path: Path, enabled: bool = True) -> LabExecutionGate:
    return LabExecutionGate(
        enabled=enabled,
        attestation_path=tmp_path / "attestation.json",
        catalogue_sha256=load_catalogue().sha256,
    )


@pytest.mark.parametrize(
    ("enabled", "attestation", "rule"),
    [
        (False, {}, "LAB-DISABLED"),
        (True, None, "LAB-NO-ATTESTATION"),
        (True, {"failed": 1, "exit_code": 1}, "LAB-SELFTEST-FAILED"),
        (True, {"errors": 2}, "LAB-SELFTEST-FAILED"),
        (True, {"modules_passed": ["test_ssrf.py"]}, "LAB-SELFTEST-FAILED"),
        (True, {"enforcement_sha256": "0" * 64}, "LAB-ATTESTATION-STALE"),
        (True, {"tests_sha256": "1" * 64}, "LAB-ATTESTATION-STALE"),
        (True, {"catalogue_sha256": "1" * 64}, "LAB-CATALOGUE-CHANGED"),
    ],
)
def test_lab_execution_stays_disabled_until_the_security_suite_passes(
    tmp_path: Path,
    enabled: bool,
    attestation: dict | None,
    rule: str,  # type: ignore[type-arg]
) -> None:
    if attestation is not None:
        _attest(tmp_path / "attestation.json", **attestation)
    with pytest.raises(LabExecutionDisabled) as exc:
        _gate(tmp_path, enabled).check()
    assert exc.value.rule == rule


def test_a_corrupt_attestation_counts_as_missing(tmp_path: Path) -> None:
    (tmp_path / "attestation.json").write_text("{not json")
    with pytest.raises(LabExecutionDisabled) as exc:
        _gate(tmp_path).check()
    assert exc.value.rule == "LAB-NO-ATTESTATION"


def test_a_passing_attestation_opens_the_gate(tmp_path: Path) -> None:
    _attest(tmp_path / "attestation.json")
    assert _gate(tmp_path).check().passed == 300


def test_real_network_execution_requires_the_gate(lab: Lab, tmp_path: Path) -> None:
    with pytest.raises(LabExecutionDisabled) as exc:
        lab.executor(transport=None)
    assert exc.value.rule == "LAB-NO-GATE"
    with pytest.raises(LabExecutionDisabled) as exc:  # any real transport, not just the default
        lab.executor(transport=httpx.HTTPTransport())
    assert exc.value.rule == "LAB-NO-GATE"
    with pytest.raises(LabExecutionDisabled) as exc:
        lab.executor(transport=None, gate=_gate(tmp_path, enabled=False))
    assert exc.value.rule == "LAB-DISABLED"
    _attest(tmp_path / "attestation.json")
    lab.executor(transport=None, gate=_gate(tmp_path)).close()  # allowed once attested


def test_gate_is_rechecked_for_every_request(lab: Lab, tmp_path: Path) -> None:
    _attest(tmp_path / "attestation.json")
    gate = _gate(tmp_path)
    executor = lab.executor(gate=gate)
    test = make_test_case("TC01")
    auth = lab.authorize(test)
    assert executor.run_test(auth, test, endpoint("E02")).outcome == "sent"
    gate.enabled = False  # operator switches lab execution off mid-campaign
    record = executor.run_test(auth, test, endpoint("E02"))
    assert (record.outcome, record.rule) == ("blocked", "LAB-DISABLED")
    assert len(lab.server.requests) == 1


def test_lab_execution_is_off_by_default() -> None:
    from aisec_worker.config import Settings

    assert Settings.model_fields["lab_execution_enabled"].default is False


# -- upstream proxy (the lab's confined ZAP) ------------------------------------------------


def test_proxy_mode_names_the_registered_host_and_keeps_every_check(lab: Lab) -> None:
    executor = lab.executor(upstream_proxy="http://127.0.0.1:8090")
    test = make_test_case("TC01")
    record = executor.run_test(lab.authorize(test), test, endpoint("E02"))
    assert record.outcome == "sent"
    (sent,) = lab.server.requests
    assert str(sent.url) == "http://shop.lab:8080/api/Users/2"  # the proxy resolves inside the lab
    assert sent.headers["host"] == "shop.lab:8080"
    other = make_test_case("TC02", auth_profile="user_b")
    assert executor.run_test(lab.authorize(test), other, endpoint("E02")).rule == (
        "APPROVAL-TEST-NOT-APPROVED"
    )  # approvals, payload, request and scope policies still run before the proxy hop
    assert len(lab.server.requests) == 1
    sent_event = lab.audit.events("request.sent")[0]
    assert sent_event["details"]["address"] == "proxy:http://127.0.0.1:8090"


@pytest.mark.parametrize(
    "proxy",
    [
        "https://127.0.0.1:8090",
        "http://zap.example.com:8090",
        "http://user:pw@127.0.0.1:8090",
        "http://8.8.8.8:3128",
        "socks5://127.0.0.1:1080",
    ],
)
def test_proxy_must_be_a_local_http_proxy(lab: Lab, proxy: str) -> None:
    with pytest.raises(LabExecutionDisabled) as exc:
        lab.executor(upstream_proxy=proxy)
    assert exc.value.rule == "LAB-PROXY-INVALID"


def test_a_real_proxy_still_requires_the_lab_gate(lab: Lab) -> None:
    with pytest.raises(LabExecutionDisabled) as exc:
        lab.executor(transport=None, upstream_proxy="http://127.0.0.1:8090")
    assert exc.value.rule == "LAB-NO-GATE"


def test_in_an_image_without_the_suite_the_running_code_must_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aisec_worker.enforcement import attestation as att

    _attest(tmp_path / "attestation.json", tests_sha256="2" * 64)  # host suite differs/absent
    monkeypatch.setattr(att, "SECURITY_TESTS_DIR", tmp_path / "not-installed")
    assert _gate(tmp_path).check().passed == 300  # the enforcement code is what was attested
    _attest(tmp_path / "attestation.json", enforcement_sha256="3" * 64)
    with pytest.raises(LabExecutionDisabled) as exc:
        _gate(tmp_path).check()
    assert exc.value.rule == "LAB-ATTESTATION-STALE"
