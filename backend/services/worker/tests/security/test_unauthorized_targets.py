"""Unauthorized targets: only explicitly registered lab hosts can ever be reached."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from aisec_worker.enforcement import ScopeViolation, TargetRegistry, load_targets
from support.builders import endpoint, make_test_case
from support.security_lab import BASE, LAB_IP, TARGET_ID, Lab, make_target

REPO = Path(__file__).resolve().parents[5]


def _rule(exc: pytest.ExceptionInfo[ScopeViolation]) -> str:
    return exc.value.rule


def test_registered_lab_host_is_accepted_and_pinned(lab: Lab) -> None:
    destination = lab.scope.validate(TARGET_ID, f"{BASE}/api/Users/1")
    assert (destination.host, destination.port, str(destination.address)) == (
        "shop.lab",
        8080,
        LAB_IP,
    )
    assert destination.connect_url() == f"http://{LAB_IP}:8080/api/Users/1"


@pytest.mark.parametrize(
    ("target_id", "url", "rule"),
    [
        ("unknown-target", f"{BASE}/api/Users/1", "SCOPE-TARGET-NOT-REGISTERED"),
        (TARGET_ID, "http://evil.example:8080/api/Users/1", "SCOPE-HOST-NOT-ALLOWED"),
        (TARGET_ID, "http://shop.lab.evil.example:8080/api", "SCOPE-HOST-NOT-ALLOWED"),
        (TARGET_ID, "http://juice-shop.lab:3000/api", "SCOPE-HOST-NOT-ALLOWED"),
        (TARGET_ID, "http://shop.lab:9090/api/Users/1", "SCOPE-PORT-NOT-ALLOWED"),
        (TARGET_ID, "http://shop.lab/api/Users/1", "SCOPE-PORT-NOT-ALLOWED"),
        (TARGET_ID, "https://shop.lab:8080/api/Users/1", "SCOPE-SCHEME-DENIED"),
        (TARGET_ID, "ftp://shop.lab:8080/x", "SCOPE-SCHEME-DENIED"),
        (TARGET_ID, "shop.lab:8080/api", "SCOPE-SCHEME-DENIED"),
        (TARGET_ID, "/api/Users/1", "SCOPE-SCHEME-DENIED"),
        (TARGET_ID, "", "SCOPE-URL-INVALID"),
    ],
)
def test_unregistered_destinations_are_refused(
    lab: Lab, target_id: str, url: str, rule: str
) -> None:
    with pytest.raises(ScopeViolation) as exc:
        lab.scope.validate(target_id, url)
    assert _rule(exc) == rule


def test_host_normalisation_cannot_smuggle_a_different_host(lab: Lab) -> None:
    # Case and a trailing dot are normalised to the same registered host (same pinned IP) ...
    assert str(lab.scope.validate(TARGET_ID, "http://SHOP.LAB.:8080/api").address) == LAB_IP
    # ... but nothing else is: no suffix, prefix or look-alike matches.
    for host in ("xshop.lab", "shop.labx", "shop-lab", "shop.lab.local", "shop..lab"):
        with pytest.raises(ScopeViolation):
            lab.scope.validate(TARGET_ID, f"http://{host}:8080/api")


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"lab_networks": ["8.8.8.0/24"]}, "not a private network"),
        ({"lab_networks": ["0.0.0.0/0"]}, "not a private network"),
        ({"lab_networks": ["10.0.0.0/8"]}, "too broad"),
        ({"lab_networks": ["127.0.0.0/24"]}, "not a private network"),
        ({"lab_networks": ["169.254.169.0/24"]}, "not a private network"),
        ({"environment": "production"}, "lab"),
        ({"base_url": "http://other.lab:8080/"}, "base_url host"),
        ({"base_url": "http://shop.lab:8443/"}, "base_url port"),
        ({"base_url": "http://user:pw@shop.lab:8080/"}, "credentials"),
        ({"allowed_hosts": ["shop.lab", "10.99.0.1"]}, "outside the lab networks"),
        ({"allowed_hosts": ["shop.lab/evil"]}, "invalid host"),
        ({"path_prefixes": ["/api/../admin"]}, "invalid path prefix"),
        ({"allowed_methods": ["GET", "TRACE"]}, "allowed_methods"),
    ],
)
def test_unsafe_target_registrations_are_rejected(overrides: dict, message: str) -> None:  # type: ignore[type-arg]
    with pytest.raises(ValidationError, match=message):
        make_target(**overrides)


def test_registry_refuses_platform_networks_and_duplicates() -> None:
    registry = TargetRegistry(make_target(), denied_networks=["10.30.0.0/24"])
    with pytest.raises(ScopeViolation) as exc:
        registry.register(make_target(target_id="lab-core", lab_networks=["10.30.0.0/25"]))
    assert exc.value.rule == "SCOPE-NETWORK-DENIED"
    with pytest.raises(ScopeViolation) as exc:
        registry.register(make_target())
    assert exc.value.rule == "SCOPE-TARGET-EXISTS"


def test_registered_lab_targets_file_is_valid_and_lab_only() -> None:
    registry = load_targets(REPO / "policies" / "lab-targets.yaml")
    for target_id in ("juice-shop", "dvwa"):
        target = registry.get(target_id)
        assert target.environment == "lab"
        assert all(net.is_private for net in target.networks)
        assert "DELETE" not in target.allowed_methods
    assert "/setup.php" in registry.get("dvwa").excluded_paths  # resets the DVWA database


def test_executor_refuses_a_campaign_for_an_unregistered_target(lab: Lab) -> None:
    test = make_test_case("TC01")
    executor = lab.executor()
    record = executor.run_test(lab.authorize(test, target_id="prod-shop"), test, endpoint("E02"))
    assert (record.outcome, record.rule) == ("blocked", "SCOPE-TARGET-NOT-REGISTERED")
    assert lab.server.requests == []  # nothing left the executor
    denied = lab.audit.events("request.blocked", "denied")
    assert denied and denied[-1]["rule"] == "SCOPE-TARGET-NOT-REGISTERED"
