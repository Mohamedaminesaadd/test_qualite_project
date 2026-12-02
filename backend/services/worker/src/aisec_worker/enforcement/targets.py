"""Explicitly registered laboratory targets: the only destinations that can ever be tested.

A ``RegisteredTarget`` is created by an administrator (code or control plane),
never by an agent. Registration itself is validated:

* the environment is ``lab`` (nothing else is representable);
* the lab networks are private (RFC 1918 or IPv6 ULA), no broader than a /16
  (no "allow everything"), and do not overlap networks that must never be
  reached (loopback, link-local/cloud metadata, platform networks);
* the base URL's host is one of the allowed hosts, its port is allowed, and an
  IP-literal host must lie inside the lab networks;
* methods exclude TRACE/CONNECT; DELETE must be enabled explicitly.
"""

from __future__ import annotations

import ipaddress
import re
import threading
from collections.abc import Iterable
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from aisec_worker.enforcement.errors import ScopeViolation

HostNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Never reachable, whatever a target registration says.
ALWAYS_DENIED_NETWORKS: tuple[str, ...] = (
    "0.0.0.0/8",  # "this" network
    "127.0.0.0/8",  # loopback
    "169.254.0.0/16",  # link-local, incl. 169.254.169.254 cloud metadata
    "224.0.0.0/4",  # multicast
    "240.0.0.0/4",  # reserved
    "255.255.255.255/32",
    "100.64.0.0/10",  # carrier-grade NAT
    "::/128",
    "::1/128",
    "fe80::/10",  # IPv6 link-local
    "ff00::/8",  # IPv6 multicast
    "fd00:ec2::254/128",  # AWS IMDS over IPv6
)
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)*$"
)
_PATH_PREFIX_RE = re.compile(r"^/[A-Za-z0-9_\-./~]*$")
HttpMethod = Literal["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]


def parse_networks(values: Iterable[str]) -> tuple[HostNetwork, ...]:
    return tuple(ipaddress.ip_network(v, strict=False) for v in values)


class RegisteredTarget(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    target_id: str = Field(pattern=r"^[a-z0-9][a-z0-9_\-]{1,63}$")
    name: str = Field(max_length=100)
    environment: Literal["lab"] = "lab"
    base_url: str
    allowed_hosts: tuple[str, ...] = Field(min_length=1, max_length=10)
    allowed_ports: tuple[int, ...] = Field(min_length=1, max_length=10)
    lab_networks: tuple[str, ...] = Field(min_length=1, max_length=10)
    host_addresses: dict[str, tuple[str, ...]] = Field(
        default_factory=dict,
        description="Fixed lab addresses per host (Docker static IPs). Used instead of DNS.",
    )
    path_prefixes: tuple[str, ...] = ("/",)
    excluded_paths: tuple[str, ...] = ()
    allowed_methods: tuple[HttpMethod, ...] = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH")
    requests_per_second: float = Field(default=5.0, gt=0, le=50)
    burst: int = Field(default=5, ge=1, le=50)
    max_requests_per_campaign: int = Field(default=500, ge=1, le=10_000)
    max_concurrency: int = Field(default=2, ge=1, le=10)
    connect_timeout_s: float = Field(default=3.0, gt=0, le=30)
    read_timeout_s: float = Field(default=10.0, gt=0, le=60)
    max_response_bytes: int = Field(default=1_000_000, ge=1_024, le=10_000_000)
    max_request_body_bytes: int = Field(default=65_536, ge=0, le=1_000_000)
    canary_url: str | None = Field(
        default=None, description="Lab canary that receives SSRF callbacks."
    )

    @field_validator("allowed_hosts")
    @classmethod
    def _hosts(cls, hosts: tuple[str, ...]) -> tuple[str, ...]:
        out = []
        for host in hosts:
            h = host.strip().lower().rstrip(".")
            if not (_HOST_RE.fullmatch(h) or _is_ip(h)):
                raise ValueError(f"invalid host {host!r}")
            out.append(h)
        return tuple(out)

    @field_validator("host_addresses", mode="before")
    @classmethod
    def _addresses(cls, value: object) -> object:
        if isinstance(value, dict):
            return {str(k).strip().lower().rstrip("."): tuple(v) for k, v in value.items()}
        return value

    @field_validator("path_prefixes", "excluded_paths")
    @classmethod
    def _paths(cls, paths: tuple[str, ...]) -> tuple[str, ...]:
        for p in paths:
            if not _PATH_PREFIX_RE.fullmatch(p) or ".." in p or "//" in p:
                raise ValueError(f"invalid path prefix {p!r}")
        return paths

    @field_validator("allowed_methods")
    @classmethod
    def _methods(cls, methods: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(m.upper() for m in methods))

    @model_validator(mode="after")
    def _consistent(self) -> RegisteredTarget:
        networks = parse_networks(self.lab_networks)
        denied = parse_networks(ALWAYS_DENIED_NETWORKS)
        for net in networks:
            if not net.is_private or net.is_loopback or net.is_link_local:
                raise ValueError(f"lab network {net} is not a private network")
            if net.prefixlen < (16 if net.version == 4 else 48):
                raise ValueError(f"lab network {net} is too broad")
            if any(net.overlaps(d) for d in denied):
                raise ValueError(f"lab network {net} overlaps a denied network")
        parts = urlsplit(self.base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("base_url must be an http(s) URL")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("base_url must not contain credentials, query or fragment")
        if parts.hostname.lower() not in self.allowed_hosts:
            raise ValueError("base_url host must be one of allowed_hosts")
        if self.default_port not in self.allowed_ports:
            raise ValueError("base_url port must be one of allowed_ports")
        for host in self.allowed_hosts:
            if _is_ip(host) and not any(ipaddress.ip_address(host) in n for n in networks):
                raise ValueError(f"IP host {host} is outside the lab networks")
        for host, addresses in self.host_addresses.items():
            if host not in self.allowed_hosts:
                raise ValueError(f"host_addresses names {host!r}, which is not an allowed host")
            if not addresses:
                raise ValueError(f"host_addresses for {host!r} is empty")
            for address in addresses:
                ip = ipaddress.ip_address(address)  # raises on anything that is not an IP
                if not any(ip in n for n in networks):
                    raise ValueError(f"address {address} of {host} is outside the lab networks")
        return self

    @property
    def scheme(self) -> str:
        return urlsplit(self.base_url).scheme

    @property
    def default_port(self) -> int:
        parts = urlsplit(self.base_url)
        return parts.port or (443 if parts.scheme == "https" else 80)

    @property
    def networks(self) -> tuple[HostNetwork, ...]:
        return parse_networks(self.lab_networks)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


class TargetRegistry:
    """Registered lab targets. Agents have no access to this object."""

    def __init__(self, *targets: RegisteredTarget, denied_networks: Iterable[str] = ()) -> None:
        self._lock = threading.Lock()
        self._targets: dict[str, RegisteredTarget] = {}
        self.denied_networks = parse_networks((*ALWAYS_DENIED_NETWORKS, *denied_networks))
        for target in targets:
            self.register(target)

    def register(self, target: RegisteredTarget) -> None:
        for net in target.networks:
            if any(net.overlaps(d) for d in self.denied_networks):
                raise ScopeViolation(
                    "SCOPE-NETWORK-DENIED", f"lab network {net} overlaps a protected network"
                )
        with self._lock:
            if target.target_id in self._targets:
                raise ScopeViolation(
                    "SCOPE-TARGET-EXISTS", f"target {target.target_id} is already registered"
                )
            self._targets[target.target_id] = target

    def get(self, target_id: str) -> RegisteredTarget:
        with self._lock:
            target = self._targets.get(target_id)
        if target is None:
            raise ScopeViolation(
                "SCOPE-TARGET-NOT-REGISTERED", f"target {target_id!r} is not registered"
            )
        return target

    def addresses_of(self, host: str) -> tuple[str, ...] | None:
        """Declared fixed addresses of a registered host, if any."""
        with self._lock:
            for target in self._targets.values():
                if host in target.host_addresses:
                    return target.host_addresses[host]
        return None

    def ids(self) -> list[str]:
        with self._lock:
            return sorted(self._targets)

    def __contains__(self, target_id: str) -> bool:
        with self._lock:
            return target_id in self._targets


def load_targets(path: Path) -> TargetRegistry:
    """Registry from the reviewed lab-targets file (policies/lab-targets.yaml). Fails closed."""
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        targets = [RegisteredTarget.model_validate(t) for t in document.get("targets", [])]
    except (OSError, yaml.YAMLError, ValueError) as exc:
        raise ScopeViolation(
            "SCOPE-REGISTRY-INVALID", f"lab target registry {path} is invalid: {exc}"
        ) from exc
    return TargetRegistry(*targets, denied_networks=document.get("denied_networks", []))
