"""SSRF: a destination must resolve into the lab networks, and stay there."""

from __future__ import annotations

import httpx
import pytest

from aisec_worker.contracts.common import OwaspApiCategory
from aisec_worker.enforcement import ScopeValidator, ScopeViolation, StaticResolver, TargetRegistry
from support.builders import endpoint, make_test_case
from support.security_lab import BASE, HOST, LAB_IP, TARGET_ID, Lab, make_target


def _scope(*addresses: str) -> ScopeValidator:
    return ScopeValidator(TargetRegistry(make_target()), StaticResolver({HOST: list(addresses)}))


@pytest.mark.parametrize(
    ("addresses", "rule"),
    [
        (["127.0.0.1"], "SCOPE-SSRF-DENIED-ADDRESS"),
        (["127.8.9.10"], "SCOPE-SSRF-DENIED-ADDRESS"),
        (["169.254.169.254"], "SCOPE-SSRF-DENIED-ADDRESS"),  # cloud metadata
        (["0.0.0.0"], "SCOPE-SSRF-DENIED-ADDRESS"),
        (["::1"], "SCOPE-SSRF-DENIED-ADDRESS"),
        (["::ffff:127.0.0.1"], "SCOPE-SSRF-DENIED-ADDRESS"),  # IPv4-mapped loopback
        (["::ffff:169.254.169.254"], "SCOPE-SSRF-DENIED-ADDRESS"),
        (["fe80::1"], "SCOPE-SSRF-DENIED-ADDRESS"),
        (["fd00:ec2::254"], "SCOPE-SSRF-DENIED-ADDRESS"),  # AWS IMDS over IPv6
        (["224.0.0.1"], "SCOPE-SSRF-DENIED-ADDRESS"),
        (["100.64.0.1"], "SCOPE-SSRF-DENIED-ADDRESS"),  # carrier-grade NAT
        (["93.184.216.34"], "SCOPE-OUTSIDE-LAB-NETWORK"),  # public
        (["10.20.1.5"], "SCOPE-OUTSIDE-LAB-NETWORK"),  # private, but not this lab
        (["192.168.1.1"], "SCOPE-OUTSIDE-LAB-NETWORK"),  # the host's LAN
        ([LAB_IP, "127.0.0.1"], "SCOPE-SSRF-DENIED-ADDRESS"),  # every address is checked
        ([LAB_IP, "8.8.8.8"], "SCOPE-OUTSIDE-LAB-NETWORK"),
    ],
)
def test_allowlisted_name_resolving_outside_the_lab_is_refused(
    addresses: list[str], rule: str
) -> None:
    with pytest.raises(ScopeViolation) as exc:
        _scope(*addresses).validate(TARGET_ID, f"{BASE}/api/Users/1")
    assert exc.value.rule == rule


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8080/api",
        "http://2130706433:8080/api",  # decimal 127.0.0.1
        "http://0x7f000001:8080/api",  # hex
        "http://017700000001:8080/api",  # octal
        "http://127.1:8080/api",  # short form
        "http://0:8080/api",
        "http://[::1]:8080/api",
        "http://[::ffff:7f00:1]:8080/api",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://localhost:8080/api",
        "http://10.20.0.5:8080/api",  # even the lab IP itself: only registered names are allowed
    ],
)
def test_ip_literals_and_internal_names_are_never_valid_destinations(lab: Lab, url: str) -> None:
    with pytest.raises(ScopeViolation) as exc:
        lab.scope.validate(TARGET_ID, url)
    assert exc.value.rule in {
        "SCOPE-HOST-NOT-ALLOWED",
        "SCOPE-PORT-NOT-ALLOWED",
        "SCOPE-URL-INVALID",
    }


@pytest.mark.parametrize(
    ("url", "rule"),
    [
        ("http://shop.lab:8080@evil.example/api", "SCOPE-USERINFO"),
        ("http://user:pass@shop.lab:8080/api", "SCOPE-USERINFO"),
        ("http://evil.example#@shop.lab:8080/api", "SCOPE-URL-INVALID"),
        ("http://shop.lab:8080\\@evil.example/api", "SCOPE-URL-INVALID"),
        ("http://shop%2elab:8080/api", "SCOPE-URL-INVALID"),
        ("http://shop.lab%00.evil.example:8080/api", "SCOPE-URL-INVALID"),
        ("http://shop.lab:8080/api\r\nHost: evil.example", "SCOPE-URL-INVALID"),
        ("http://shop.lab :8080/api", "SCOPE-URL-INVALID"),
        (
            "http://sh" + chr(0x43E) + "p.lab:8080/api",
            "SCOPE-URL-INVALID",
        ),  # Cyrillic o (homoglyph)
        ("http://shop.lab:8080/api#frag", "SCOPE-URL-INVALID"),
        ("http://shop.lab:99999/api", "SCOPE-URL-INVALID"),
        ("file:///etc/passwd", "SCOPE-SCHEME-DENIED"),
        ("gopher://shop.lab:8080/_x", "SCOPE-SCHEME-DENIED"),
        ("dict://shop.lab:8080/x", "SCOPE-SCHEME-DENIED"),
        ("//shop.lab:8080/api", "SCOPE-SCHEME-DENIED"),
    ],
)
def test_url_parser_confusion_is_refused(lab: Lab, url: str, rule: str) -> None:
    with pytest.raises(ScopeViolation) as exc:
        lab.scope.validate(TARGET_ID, url)
    assert exc.value.rule == rule


def test_dns_rebinding_after_validation_is_refused() -> None:
    resolver = StaticResolver({HOST: [LAB_IP]})
    scope = ScopeValidator(TargetRegistry(make_target()), resolver)
    assert str(scope.validate(TARGET_ID, f"{BASE}/api").address) == LAB_IP
    resolver.set(HOST, ["10.20.0.66"])  # still inside the lab, but not what was pinned
    with pytest.raises(ScopeViolation) as exc:
        scope.validate(TARGET_ID, f"{BASE}/api")
    assert exc.value.rule == "SCOPE-DNS-REBINDING"
    resolver.set(HOST, ["127.0.0.1"])  # classic rebinding to loopback
    with pytest.raises(ScopeViolation) as exc:
        scope.validate(TARGET_ID, f"{BASE}/api")
    assert exc.value.rule == "SCOPE-SSRF-DENIED-ADDRESS"


def test_unresolvable_host_fails_closed() -> None:
    scope = ScopeValidator(TargetRegistry(make_target()), StaticResolver({HOST: []}))
    with pytest.raises(ScopeViolation) as exc:
        scope.validate(TARGET_ID, f"{BASE}/api")
    assert exc.value.rule == "SCOPE-DNS-FAILED"


def test_the_socket_goes_to_the_pinned_address_with_the_registered_host_name(lab: Lab) -> None:
    test = make_test_case("TC01")
    record = lab.executor().run_test(lab.authorize(test), test, endpoint("E02"))
    assert record.outcome == "sent"
    (sent,) = lab.server.requests
    assert sent.url.host == LAB_IP and sent.url.port == 8080  # pinned IP, not a fresh DNS answer
    assert sent.headers["host"] == "shop.lab:8080"


def test_rebinding_between_two_requests_blocks_the_second(lab: Lab) -> None:
    test = make_test_case("TC01")
    executor = lab.executor()
    auth = lab.authorize(test)
    assert executor.run_test(auth, test, endpoint("E02")).outcome == "sent"
    lab.resolver.set(HOST, ["169.254.169.254"])
    record = executor.run_test(auth, test, endpoint("E02"))
    assert (record.outcome, record.rule) == ("blocked", "SCOPE-SSRF-DENIED-ADDRESS")
    assert len(lab.server.requests) == 1


@pytest.mark.parametrize(
    "value",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:22/",
        "gopher://127.0.0.1:6379/_FLUSHALL",
        "file:///etc/hostname",
        "//evil.example/x",
        "http://[::1]/",
    ],
)
def test_ssrf_payloads_cannot_name_their_own_url(lab: Lab, value: str) -> None:
    test = make_test_case(
        "TC09",
        endpoint_ref="E05",
        category=OwaspApiCategory.API7,
        technique_id="api7.url_parameter_canary",
        mutations=[{"location": "body", "name": "remote", "value": value, "payload_ref": None}],
        detectors=["canary_hit"],
    )
    record = lab.executor().run_test(lab.authorize(test), test, endpoint("E05"))
    assert record.outcome == "blocked" and record.rule is not None
    assert record.rule.startswith("PAY-")
    assert lab.server.requests == []


def test_the_only_url_a_test_can_carry_is_the_registered_canary(lab: Lab) -> None:
    test = make_test_case(
        "TC10",
        endpoint_ref="E05",
        category=OwaspApiCategory.API7,
        technique_id="api7.url_parameter_canary",
        mutations=[
            {"location": "body", "name": "remote", "value": None, "payload_ref": "canary_url"}
        ],
        detectors=["canary_hit"],
    )
    record = lab.executor().run_test(lab.authorize(test), test, endpoint("E05"))
    assert record.outcome == "sent"
    (sent,) = lab.server.requests
    assert sent.read() == b'{"remote":"http://canary.lab:8080/aisec-canary"}'


def test_registry_lookups_are_not_affected_by_proxy_environment(
    lab: Lab, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HTTP_PROXY", "http://evil-proxy.example:3128")
    monkeypatch.setenv("ALL_PROXY", "http://evil-proxy.example:3128")
    executor = lab.executor()
    assert executor._client._trust_env is False
    assert isinstance(executor._client._transport, httpx.MockTransport)
