"""ScopeValidator: is this exact destination an approved laboratory host, right now?

Called before **every** request (and for every redirect location). Checks, in order:

1. the target is registered and is a lab target;
2. the URL is well formed: http/https only, ASCII, no user-info, no fragment, no
   whitespace or control characters, no percent-encoded or backslash tricks in
   the authority;
3. scheme, host (exact allowlist match after normalisation) and port are those
   registered for the target. Integer, octal and hex IP spellings never equal an
   allowlisted name, so they are refused;
4. the host resolves, and **every** address lies inside the target's lab
   networks and outside the denied networks (loopback, link-local and cloud
   metadata, platform networks). This is the SSRF guard: a name that resolves
   to 127.0.0.1 or 169.254.169.254 is refused even if it is on the allowlist;
5. DNS pinning: the first validated address set for a host is remembered, and a
   later resolution to different addresses (DNS rebinding, hostname
   re-pointing) is refused. The executor connects to the pinned address, so the
   socket goes exactly where validation said it would.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from aisec_worker.enforcement.errors import ScopeViolation
from aisec_worker.enforcement.targets import RegisteredTarget, TargetRegistry

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
_BAD_URL_CHARS = re.compile(r"[\s\x00-\x1f\x7f\\]")


class Resolver(ABC):
    @abstractmethod
    def resolve(self, host: str, port: int) -> list[IPAddress]: ...


class SystemResolver(Resolver):
    def resolve(self, host: str, port: int) -> list[IPAddress]:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError) as exc:
            raise ScopeViolation("SCOPE-DNS-FAILED", f"cannot resolve {host}") from exc
        return sorted({ipaddress.ip_address(info[4][0]) for info in infos}, key=str)


class StaticResolver(Resolver):
    """Deterministic resolver for tests and for fixed lab hosts files."""

    def __init__(self, mapping: Mapping[str, Sequence[str]]) -> None:
        self.mapping = {k.lower(): list(v) for k, v in mapping.items()}

    def set(self, host: str, addresses: Sequence[str]) -> None:
        self.mapping[host.lower()] = list(addresses)

    def resolve(self, host: str, port: int) -> list[IPAddress]:
        if host in self.mapping:
            return [ipaddress.ip_address(a) for a in self.mapping[host]]
        try:
            return [ipaddress.ip_address(host)]
        except ValueError as exc:
            raise ScopeViolation("SCOPE-DNS-FAILED", f"cannot resolve {host}") from exc


class RegistryResolver(Resolver):
    """Answers from the addresses declared in the target registry (static lab IPs).

    No DNS query is made for a registered host with declared addresses, so neither the
    host's resolver nor a rebinding attack can change where a lab name points. Hosts
    without declared addresses go to ``fallback`` (or fail closed).
    """

    def __init__(self, registry: TargetRegistry, fallback: Resolver | None = None) -> None:
        self.registry = registry
        self.fallback = fallback

    def resolve(self, host: str, port: int) -> list[IPAddress]:
        declared = self.registry.addresses_of(host)
        if declared is not None:
            return [ipaddress.ip_address(a) for a in declared]
        if self.fallback is not None:
            return self.fallback.resolve(host, port)
        raise ScopeViolation("SCOPE-DNS-FAILED", f"{host} has no declared lab address")


@dataclass(frozen=True)
class ValidatedDestination:
    target_id: str
    scheme: str
    host: str
    port: int
    path: str
    query: str
    address: IPAddress  # pinned address the connection must use

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, self.host, self.port)

    def proxy_url(self) -> str:
        """URL naming the registered host (for an upstream proxy confined to the lab)."""
        query = f"?{self.query}" if self.query else ""
        return f"{self.scheme}://{self.host}:{self.port}{self.path}{query}"

    def connect_url(self) -> str:
        """URL addressed to the pinned IP (Host header carries the name)."""
        ip = f"[{self.address}]" if self.address.version == 6 else str(self.address)
        query = f"?{self.query}" if self.query else ""
        return f"{self.scheme}://{ip}:{self.port}{self.path}{query}"


class ScopeValidator:
    def __init__(self, registry: TargetRegistry, resolver: Resolver | None = None) -> None:
        self.registry = registry
        self.resolver = resolver or SystemResolver()
        self._pins: dict[tuple[str, str], frozenset[IPAddress]] = {}
        self._lock = threading.Lock()

    def validate(self, target_id: str, url: str) -> ValidatedDestination:
        target = self.registry.get(target_id)  # raises if not registered
        if target.environment != "lab":
            raise ScopeViolation("SCOPE-NOT-LAB", "only laboratory targets may be tested")
        scheme, host, port, path, query = self._parse(url)
        self._check_origin(target, scheme, host, port)
        address = self._resolve_and_pin(target, host, port)
        return ValidatedDestination(target.target_id, scheme, host, port, path, query, address)

    # -- steps ---------------------------------------------------------------------------------

    @staticmethod
    def _parse(url: str) -> tuple[str, str, int, str, str]:
        if not isinstance(url, str) or not url or len(url) > 4096:
            raise ScopeViolation("SCOPE-URL-INVALID", "URL missing or too long")
        if _BAD_URL_CHARS.search(url):
            raise ScopeViolation(
                "SCOPE-URL-INVALID", "whitespace, control characters or backslashes in URL"
            )
        if not url.isascii():
            raise ScopeViolation(
                "SCOPE-URL-INVALID", "non-ASCII URL (IDN/homoglyph hosts are not allowed)"
            )
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError as exc:
            raise ScopeViolation("SCOPE-URL-INVALID", f"unparseable URL: {exc}") from exc
        if parts.scheme not in ("http", "https"):
            raise ScopeViolation(
                "SCOPE-SCHEME-DENIED", f"scheme {parts.scheme or '(none)'!r} is not allowed"
            )
        if "@" in parts.netloc or parts.username or parts.password:
            raise ScopeViolation("SCOPE-USERINFO", "credentials/user-info in URL are not allowed")
        if parts.fragment:
            raise ScopeViolation("SCOPE-URL-INVALID", "URL fragments are not allowed")
        if "%" in parts.netloc:
            raise ScopeViolation("SCOPE-URL-INVALID", "percent-encoding in the host is not allowed")
        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            raise ScopeViolation("SCOPE-URL-INVALID", "URL has no host")
        port = port or (443 if parts.scheme == "https" else 80)
        return parts.scheme, host, port, parts.path or "/", parts.query

    @staticmethod
    def _check_origin(target: RegisteredTarget, scheme: str, host: str, port: int) -> None:
        if scheme != target.scheme:
            raise ScopeViolation(
                "SCOPE-SCHEME-DENIED",
                f"scheme {scheme} differs from the registered {target.scheme}",
            )
        if host not in target.allowed_hosts:
            raise ScopeViolation(
                "SCOPE-HOST-NOT-ALLOWED",
                f"host {host!r} is not an approved lab host of {target.target_id}",
            )
        if port not in target.allowed_ports:
            raise ScopeViolation(
                "SCOPE-PORT-NOT-ALLOWED", f"port {port} is not allowed for {target.target_id}"
            )

    def _resolve_and_pin(self, target: RegisteredTarget, host: str, port: int) -> IPAddress:
        addresses = self.resolver.resolve(host, port)
        if not addresses:
            raise ScopeViolation("SCOPE-DNS-FAILED", f"{host} did not resolve")
        networks = target.networks
        for address in addresses:
            # IPv4-mapped IPv6 (::ffff:127.0.0.1) is checked as the IPv4 address it maps to
            mapped = getattr(address, "ipv4_mapped", None) or address
            protected = any(mapped in denied for denied in self.registry.denied_networks)
            special = mapped.is_loopback or mapped.is_link_local or mapped.is_multicast
            if protected or special or mapped.is_unspecified or mapped.is_reserved:
                raise ScopeViolation(
                    "SCOPE-SSRF-DENIED-ADDRESS", f"{host} resolves to protected address {mapped}"
                )
            if not any(mapped in net for net in networks):
                raise ScopeViolation(
                    "SCOPE-OUTSIDE-LAB-NETWORK",
                    f"{host} resolves to {mapped}, outside the lab networks",
                )
        key, current = (target.target_id, host), frozenset(addresses)
        with self._lock:
            pinned = self._pins.setdefault(key, current)
        if not current <= pinned:
            raise ScopeViolation(
                "SCOPE-DNS-REBINDING",
                f"{host} now resolves to {sorted(map(str, current - pinned))}, "
                f"not the pinned {sorted(map(str, pinned))}",
            )
        return sorted(current, key=str)[0]  # current is a non-empty subset of the pinned set
