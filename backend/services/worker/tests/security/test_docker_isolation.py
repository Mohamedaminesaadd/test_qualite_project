"""Docker-level isolation of the laboratory (infra/compose.yml), checked statically.

The running lab is verified by infra/scripts/verify-lab-isolation.sh (docs/LAB.md); this
module guarantees the configuration that script relies on cannot drift unnoticed.
"""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from aisec_worker.enforcement import load_targets

REPO = Path(__file__).resolve().parents[5]
COMPOSE = REPO / "infra" / "compose.yml"
PORTAL = REPO / "infra" / "portal" / "nginx.conf"
LAB_TARGETS = REPO / "policies" / "lab-targets.yaml"
VULNERABLE = {"juice-shop", "dvwa", "library-lab", "canary"}
ISOLATED = "com.docker.network.bridge.gateway_mode_ipv4"


@pytest.fixture(scope="module")
def compose() -> dict[str, Any]:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))


def _nets(service: dict[str, Any]) -> set[str]:
    return set(service.get("networks", []))  # a list or a mapping of network names


def _subnet(compose: dict[str, Any], name: str) -> ipaddress.IPv4Network:
    return ipaddress.ip_network(compose["networks"][name]["ipam"]["config"][0]["subnet"])


def _ip(compose: dict[str, Any], service: str, network: str) -> str:
    return compose["services"][service]["networks"][network]["ipv4_address"]


def test_the_lab_has_exactly_the_expected_services(compose: dict[str, Any]) -> None:
    assert set(compose["services"]) == {
        "juice-shop", "dvwa", "library-lab", "canary", "zap", "postgres", "api", "worker", "portal"
    }  # fmt: skip
    assert "ollama" not in compose["services"]  # Ollama is an external local service


def test_networks_are_internal_and_isolated_from_the_host(compose: dict[str, Any]) -> None:
    networks = compose["networks"]
    assert set(networks) == {"lab", "core", "zapnet", "llm", "edge"}
    for name in ("lab", "core", "zapnet"):
        assert networks[name]["internal"] is True, f"{name} could route out"
        assert networks[name]["driver_opts"][ISOLATED] == "isolated", f"{name} can reach the host"
    assert networks["llm"]["internal"] is True  # host gateway only (Ollama), no internet
    edge = networks["edge"]
    assert not edge.get("internal")  # needed to publish ports on 127.0.0.1
    assert edge["driver_opts"]["com.docker.network.bridge.enable_ip_masquerade"] == "false"
    assert edge["driver_opts"]["com.docker.network.bridge.host_binding_ipv4"] == "127.0.0.1"


def test_network_membership(compose: dict[str, Any]) -> None:
    services = compose["services"]
    members = {
        n: {s for s, svc in services.items() if n in _nets(svc)} for n in compose["networks"]
    }
    assert members["lab"] == VULNERABLE | {"zap", "portal"}
    assert members["edge"] == {"portal"}  # the only container with a host-facing interface
    assert members["llm"] == {"api", "worker"}  # the only containers that reach host Ollama
    assert members["zapnet"] == {"zap", "api", "portal"}
    assert members["core"] == {"postgres", "api", "worker", "portal"}
    for name in VULNERABLE:
        assert _nets(services[name]) == {"lab"}, f"{name} must sit on the lab network only"
    assert _nets(services["zap"]) == {"lab", "zapnet"}
    assert "lab" not in _nets(services["api"])  # the backend reaches the lab only through ZAP
    assert _nets(services["worker"]) == {"core", "llm"}  # CrewAI agents: never lab or ZAP


def test_only_the_portal_publishes_ports_and_only_on_localhost(compose: dict[str, Any]) -> None:
    for name, service in compose["services"].items():
        if name != "portal":
            assert "ports" not in service and "expose" not in service, f"{name} publishes ports"
    ports = compose["services"]["portal"]["ports"]
    assert ports and all(str(p).startswith("127.0.0.1:") for p in ports)
    assert {str(p).split(":")[1] for p in ports} == {"3100", "4280", "3200", "8090", "8088"}


def test_portal_listens_only_on_its_edge_address(compose: dict[str, Any]) -> None:
    conf = PORTAL.read_text(encoding="utf-8")
    edge_ip = _ip(compose, "portal", "edge")
    listens = re.findall(r"listen\s+([0-9.]+):(\d+)", conf)
    assert {ip for ip, _ in listens} == {edge_ip, "127.0.0.1"}
    assert ("127.0.0.1", "8099") in listens  # health check only
    upstreams = dict(re.findall(r"listen\s+[0-9.]+:(\d+);\s*proxy_pass\s+([0-9.:]+);", conf))
    assert upstreams == {
        "3100": f"{_ip(compose, 'juice-shop', 'lab')}:3000",
        "4280": f"{_ip(compose, 'dvwa', 'lab')}:80",
        "3200": f"{_ip(compose, 'library-lab', 'lab')}:8080",
        "8090": f"{_ip(compose, 'zap', 'zapnet')}:8080",
        "8088": f"{_ip(compose, 'api', 'core')}:8000",
    }


def test_zap_is_confined_and_authenticated(compose: dict[str, Any]) -> None:
    zap = compose["services"]["zap"]
    command = " ".join(zap["command"])
    assert f"-host {_ip(compose, 'zap', 'zapnet')}" in command  # not reachable from the lab side
    assert "-silent" in command  # no update checks or other unsolicited requests
    assert "-config view.mode=safe" in command  # safe mode from the first second
    assert "api.disablekey=false" in command
    assert 'api.key="$$(cat /run/secrets/zap_api_key)"' in command  # key from a secret file
    assert r"api.addrs.addr(0).name=10\.77\.2\..*" in command  # control-network clients
    assert "api.addrs.addr(1).name=zap" in command  # the only Host header accepted
    assert "zap_api_key" in zap["secrets"]


def test_backend_is_bound_to_core_and_cannot_execute_lab_traffic(compose: dict[str, Any]) -> None:
    api = compose["services"]["api"]
    assert f"--host {_ip(compose, 'api', 'core')}" in " ".join(api["command"])
    assert api["environment"]["LAB_EXECUTION_ENABLED"] == "false"
    host_gateway = _subnet(compose, "llm").network_address + 1
    assert api["environment"]["OLLAMA_BASE_URL"].startswith(f"http://{host_gateway}:")
    assert api["read_only"] is True


def test_the_crewai_worker_cannot_execute_lab_traffic(compose: dict[str, Any]) -> None:
    worker = compose["services"]["worker"]
    assert worker["environment"]["LAB_EXECUTION_ENABLED"] == "false"
    assert worker["read_only"] is True and "ports" not in worker
    assert compose["services"]["api"]["environment"]["SCAN_WORKER"] == "external"


def test_hardening_healthchecks_and_no_escape_hatches(compose: dict[str, Any]) -> None:
    for name, service in compose["services"].items():
        assert "no-new-privileges:true" in service["security_opt"], name
        assert service["cap_drop"] == ["ALL"], name
        assert "healthcheck" in service, f"{name} has no health check"
        assert service.get("restart") == "no", f"{name} must not start by itself"
        assert service.get("network_mode") is None and not service.get("privileged"), name
        assert service.get("pid") != "host" and service.get("ipc") != "host", name
        for volume in service.get("volumes", []):
            assert "docker.sock" not in str(volume), f"{name} mounts the Docker socket"
        assert "mem_limit" in service, f"{name} has no memory limit"


def test_every_pulled_image_is_pinned_by_digest(compose: dict[str, Any]) -> None:
    for name, service in compose["services"].items():
        if "build" in service:
            continue  # built locally from this repository
        assert re.search(r"@sha256:[0-9a-f]{64}$", service["image"]), f"{name} is not digest-pinned"


def test_persistent_storage_only_where_required(compose: dict[str, Any]) -> None:
    services = compose["services"]
    assert set(compose["volumes"]) == {"pgdata", "api-data"}
    assert "pgdata:/var/lib/postgresql/data" in services["postgres"]["volumes"]
    assert "api-data:/app/out" in services["api"]["volumes"]
    for name in VULNERABLE | {"zap"}:  # resettable by design: recreating = a clean lab
        writable = [v for v in services[name].get("volumes", []) if not str(v).endswith(":ro")]
        assert not writable, f"{name} must stay ephemeral (read-only mounts only)"


def test_secrets_come_from_untracked_files(compose: dict[str, Any]) -> None:
    for secret in compose["secrets"].values():
        assert secret["file"].startswith("./secrets/")
    assert "secrets/" in (REPO / "infra" / ".gitignore").read_text()
    text = COMPOSE.read_text()
    assert not re.search(r"(?i)(password|api[_.]?key|token)\s*[:=]\s*[A-Za-z0-9]{12,}", text)


def test_lab_registry_matches_the_isolated_lab_network(compose: dict[str, Any]) -> None:
    lab = _subnet(compose, "lab")
    platform = {_subnet(compose, n) for n in ("core", "zapnet", "llm", "edge")}
    document = yaml.safe_load(LAB_TARGETS.read_text(encoding="utf-8"))
    assert {ipaddress.ip_network(n) for n in document["denied_networks"]} == platform
    registry = load_targets(LAB_TARGETS)
    for target_id in registry.ids():
        target = registry.get(target_id)
        assert all(net.subnet_of(lab) for net in target.networks)
        for host, addresses in target.host_addresses.items():
            (service,) = [
                n
                for n, svc in compose["services"].items()
                if host in (svc.get("networks", {}).get("lab") or {}).get("aliases", [])
            ]  # the compose service answering to this lab name
            assert list(addresses) == [_ip(compose, service, "lab")], host


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker is not installed")
def test_compose_file_is_valid() -> None:
    result = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE), "config", "--quiet"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr


# -- the separately reviewed lab execution override (infra/compose.lab-execution.yml) --------

LAB_EXECUTION = REPO / "infra" / "compose.lab-execution.yml"


def test_lab_execution_override_changes_only_the_worker(compose: dict[str, Any]) -> None:
    override = yaml.safe_load(LAB_EXECUTION.read_text(encoding="utf-8"))
    assert set(override["services"]) == {"worker"}
    worker = override["services"]["worker"]
    assert set(worker) == {"environment", "secrets", "volumes", "networks"}
    # the last hop is ZAP on zapnet; never the lab network, never published, never privileged
    assert set(worker["networks"]) == {"zapnet"}
    assert ipaddress.ip_address(worker["networks"]["zapnet"]["ipv4_address"]) in _subnet(
        compose, "zapnet"
    )
    env = worker["environment"]
    assert env["ZAP_PROXY_URL"] == f"http://{_ip(compose, 'zap', 'zapnet')}:8080"
    assert env["LAB_EXECUTION_ENABLED"] == "${LAB_EXECUTION_ENABLED:-false}"  # off unless asked
    assert "ZAP_API_KEY" not in env and "ZAP_API_KEY_FILE" not in env  # proxy only, no API
    assert "zap_api_key" not in worker["secrets"]
    assert env["CREDENTIAL_VAULT_KEY_FILE"].startswith("/run/secrets/")
    attestation = next(v for v in worker["volumes"] if isinstance(v, dict))
    assert attestation["read_only"] is True and attestation["bind"]["create_host_path"] is False
    assert attestation["target"] == env["SECURITY_ATTESTATION_PATH"]
    assert set(override["volumes"]) == {"worker-data"}
    assert all(s["file"].startswith("./secrets/") for s in override["secrets"].values())
    zap = compose["services"]["zap"]  # ZAP itself stays confined to the internal networks
    assert _nets(zap) == {"lab", "zapnet"}


@pytest.mark.skipif(shutil.which("docker") is None, reason="docker is not installed")
def test_lab_execution_override_is_valid() -> None:
    result = subprocess.run(
        ["docker", "compose", "-f", str(COMPOSE), "-f", str(LAB_EXECUTION), "config", "--quiet"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_the_backend_serves_the_ui_and_ground_truth_read_only(compose: dict[str, Any]) -> None:
    api = compose["services"]["api"]
    assert "../evaluation:/app/evaluation:ro" in api["volumes"]
    ui = next(v for v in api["volumes"] if isinstance(v, dict) and v["target"] == "/app/frontend")
    assert ui["read_only"] is True and ui["bind"]["create_host_path"] is False
    assert api["environment"]["FRONTEND_DIR"] == "/app/frontend"
    assert api["environment"]["EVALUATION_DIR"] == "/app/evaluation"
