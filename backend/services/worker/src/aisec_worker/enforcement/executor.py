"""ControlledHttpExecutor: the only component that sends a request to a lab target.

For every single request, in this order (any refusal stops it, is audited, and
nothing is sent):

1. ``LabExecutionGate``  lab execution enabled and the security self-test passed
2. ``CampaignAuthorization``  human approval: scan, target, expiry, test content hash
3. ``PayloadPolicy``  catalogue templates only, no destructive/extraction/... content
4. request built by code from the approved test and synthetic data
5. ``RequestPolicy``  registered operation, method, path, headers, body
6. ``ScopeValidator``  registered lab host, port, scheme; every resolved address
   inside the lab networks (SSRF guard); DNS pinned
7. ``RateLimiter``  frequency, concurrency, campaign budget
8. credentials of the synthetic profile attached (decrypted only now)
9. sent with ``follow_redirects=False``, ``trust_env=False`` (no proxies from the
   environment), connect/read timeouts, an overall deadline, ``identity``
   encoding (no decompression bombs) and a streamed response-size cap; the
   socket goes to the pinned address with the registered host name in ``Host``
   (and as the TLS SNI)
10. redirects are never followed; the ``Location`` is validated and an
    out-of-scope or host-changing redirect is recorded as rejected
11. evidence sanitised (header allowlist, redaction, credential scrubbing,
    truncation) and the outcome audited (no bodies, no credentials)
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import urlencode, urljoin, urlsplit

import httpx

from aisec_worker.contracts.recon import InventoryEndpoint
from aisec_worker.contracts.test_plan import TestCaseSpec
from aisec_worker.enforcement.approval import CampaignAuthorization
from aisec_worker.enforcement.attestation import LabExecutionGate
from aisec_worker.enforcement.audit import AuditLogger
from aisec_worker.enforcement.builder import build_request
from aisec_worker.enforcement.credentials import CredentialVault
from aisec_worker.enforcement.errors import (
    CampaignNotApproved,
    EnforcementViolation,
    LabExecutionDisabled,
    RateLimitExceeded,
    ScopeViolation,
)
from aisec_worker.enforcement.payload_policy import PayloadPolicy, PlaceholderValues
from aisec_worker.enforcement.rate_limit import RateLimiter
from aisec_worker.enforcement.request_policy import PlannedRequest, RequestPolicy
from aisec_worker.enforcement.sanitize import sanitize_body, sanitize_headers
from aisec_worker.enforcement.scope import ScopeValidator, ValidatedDestination
from aisec_worker.enforcement.targets import RegisteredTarget, TargetRegistry

Outcome = Literal["sent", "blocked", "failed"]
ErrorClass = Literal["timeout", "rate_limited", "connection", "server_error", "blocked_by_policy"]


@dataclass(frozen=True)
class ExecutionRecord:
    scan_id: str
    endpoint_ref: str
    test_ref: str | None
    kind: Literal["baseline", "test"]
    outcome: Outcome
    rule: str | None = None
    error_class: ErrorClass | None = None
    status_code: int | None = None
    latency_ms: int | None = None
    bytes_received: int = 0
    truncated: bool = False
    redirect_blocked: bool = False
    response_excerpt: str = ""
    response_headers: dict[str, str] = field(default_factory=dict)


class ControlledHttpExecutor:
    def __init__(
        self,
        *,
        registry: TargetRegistry,
        scope: ScopeValidator,
        request_policy: RequestPolicy,
        payload_policy: PayloadPolicy,
        rate_limiter: RateLimiter,
        audit: AuditLogger,
        vault: CredentialVault,
        gate: LabExecutionGate | None,
        transport: httpx.BaseTransport | None = None,
        upstream_proxy: str | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        # Optional upstream proxy (the lab's ZAP, itself confined to the lab network): the
        # socket then goes to that local proxy and the request names the registered host.
        # Every check below still runs first; the proxy only changes the last hop.
        self.upstream_proxy = _local_proxy(upstream_proxy) if upstream_proxy else None
        if transport is None and self.upstream_proxy:
            transport = httpx.HTTPTransport(proxy=self.upstream_proxy)
        # Real sockets only through the gate. Tests may inject httpx.MockTransport (no network).
        if not isinstance(transport, httpx.MockTransport):
            if gate is None:
                raise LabExecutionDisabled(
                    "LAB-NO-GATE", "real execution requires the lab execution gate"
                )
            gate.check()
        self.registry = registry
        self.scope = scope
        self.request_policy = request_policy
        self.payload_policy = payload_policy
        self.rate_limiter = rate_limiter
        self.audit = audit
        self.vault = vault
        self.gate = gate
        self.now = now
        self.monotonic = monotonic
        self._client = httpx.Client(
            transport=transport,
            follow_redirects=False,
            trust_env=False,
            verify=True,
            limits=httpx.Limits(max_connections=10, max_keepalive_connections=0),
        )

    def close(self) -> None:
        self._client.close()

    # -- public API --------------------------------------------------------------------------

    def run_test(
        self, authorization: CampaignAuthorization, test: TestCaseSpec, endpoint: InventoryEndpoint
    ) -> ExecutionRecord:
        return self._run(authorization, endpoint, test=test, auth_profile=test.auth_profile)

    def run_baseline(
        self,
        authorization: CampaignAuthorization,
        endpoint: InventoryEndpoint,
        *,
        auth_profile: str,
    ) -> ExecutionRecord:
        return self._run(authorization, endpoint, test=None, auth_profile=auth_profile)

    # -- pipeline ----------------------------------------------------------------------------

    def _run(
        self,
        authorization: CampaignAuthorization,
        endpoint: InventoryEndpoint,
        *,
        test: TestCaseSpec | None,
        auth_profile: str,
    ) -> ExecutionRecord:
        scan_id, target_id = authorization.scan_id, authorization.target_id
        kind: Literal["baseline", "test"] = "test" if test else "baseline"
        base = {
            "scan_id": scan_id,
            "endpoint_ref": endpoint.ref,
            "test_ref": test.ref if test else None,
            "kind": kind,
        }
        context = {
            **base,
            "target_id": target_id,
            "method": endpoint.method,
            "template": endpoint.path,
        }
        try:
            if self.gate is not None:
                self.gate.check()
            authorization.check(scan_id=scan_id, target_id=target_id, now=self.now(), test=test)
            target = self.registry.get(target_id)
            mutations = ()
            if test is not None:
                if test.endpoint_ref != endpoint.ref:
                    raise CampaignNotApproved(
                        "APPROVAL-ENDPOINT-MISMATCH", "test belongs to another endpoint"
                    )
                mutations = self.payload_policy.require(
                    test, self._placeholders(target), scan_id=scan_id, target_id=target_id
                )
            planned = build_request(
                target_id=target_id,
                scan_id=scan_id,
                endpoint=endpoint,
                auth_profile=auth_profile,
                mutations=mutations,
                object_ids=self.vault.object_ids(),
            )
            self.request_policy.check(target, planned)
            destination = self.scope.validate(target_id, self._url(target, planned))
            with self.rate_limiter.acquire(target_id, scan_id):
                return self._send(target, planned, destination, base, context)
        except RateLimitExceeded as exc:
            self.audit.denied("request.blocked", exc.rule, reason=exc.message, **context)
            error: ErrorClass = (
                "rate_limited" if exc.rule == "RATE-LIMIT-EXCEEDED" else "blocked_by_policy"
            )
            return ExecutionRecord(**base, outcome="blocked", rule=exc.rule, error_class=error)
        except EnforcementViolation as exc:
            self.audit.denied("request.blocked", exc.rule, reason=exc.message, **context)
            return ExecutionRecord(
                **base, outcome="blocked", rule=exc.rule, error_class="blocked_by_policy"
            )

    @staticmethod
    def _url(target: RegisteredTarget, planned: PlannedRequest) -> str:
        query = f"?{urlencode(planned.query)}" if planned.query else ""
        host = (urlsplit(target.base_url).hostname or "").lower()
        return f"{target.scheme}://{host}:{target.default_port}{planned.path}{query}"

    def _placeholders(self, target: RegisteredTarget) -> PlaceholderValues:
        return PlaceholderValues(canary_url=target.canary_url, object_ids=self.vault.object_ids())

    def _send(
        self,
        target: RegisteredTarget,
        planned: PlannedRequest,
        destination: ValidatedDestination,
        base: dict[str, object],
        context: dict[str, object],
    ) -> ExecutionRecord:
        headers = dict(planned.headers)
        if not self.upstream_proxy:  # direct: connect to the pinned IP, name in Host
            headers["Host"] = (
                destination.host
                if destination.port in (80, 443)
                else f"{destination.host}:{destination.port}"
            )
        headers["Accept-Encoding"] = "identity"
        if planned.content_type:
            headers["Content-Type"] = planned.content_type
        if not any(k.lower() == "authorization" for k in headers):
            # credentials are attached last, after every policy check
            headers.update(self.vault.auth_headers(planned.auth_profile))
        timeout = httpx.Timeout(
            connect=target.connect_timeout_s,
            read=target.read_timeout_s,
            write=target.read_timeout_s,
            pool=target.connect_timeout_s,
        )
        deadline = target.connect_timeout_s + 2 * target.read_timeout_s
        extensions = {"sni_hostname": destination.host} if destination.scheme == "https" else {}
        started = self.monotonic()
        self.audit.allowed(
            "request.sent",
            address=f"proxy:{self.upstream_proxy}"
            if self.upstream_proxy
            else str(destination.address),
            path=planned.path,
            profile=planned.auth_profile,
            **context,
        )
        chunks: list[bytes] = []
        received, truncated = 0, False
        try:
            with self._client.stream(
                planned.method,
                destination.proxy_url() if self.upstream_proxy else destination.connect_url(),
                headers=headers,
                content=planned.body,
                timeout=timeout,
                extensions=extensions,
            ) as response:
                declared = response.headers.get("content-length", "")
                if declared.isdigit() and int(declared) > target.max_response_bytes:
                    truncated = True
                else:
                    # In-memory transports hand over an already-buffered body; real ones stream.
                    raw = (
                        iter([response.content])
                        if response.is_stream_consumed
                        else response.iter_raw()
                    )
                    for chunk in raw:
                        remaining = target.max_response_bytes - received
                        chunks.append(chunk[:remaining])
                        received += min(len(chunk), remaining)
                        if len(chunk) > remaining or received >= target.max_response_bytes:
                            truncated = True
                            break
                        if self.monotonic() - started > deadline:
                            raise httpx.ReadTimeout("overall response deadline exceeded")
                status, raw_headers = response.status_code, list(response.headers.multi_items())
        except httpx.TimeoutException:
            self.audit.record("request.failed", outcome="info", rule="EXEC-TIMEOUT", **context)
            return ExecutionRecord(**base, outcome="failed", error_class="timeout")
        except httpx.HTTPError as exc:
            self.audit.record("request.failed", outcome="info", rule="EXEC-CONNECTION",
                              error=type(exc).__name__, **context)  # fmt: skip
            return ExecutionRecord(**base, outcome="failed", error_class="connection")
        latency = int((self.monotonic() - started) * 1000)

        location_view, redirect_blocked = None, False
        if 300 <= status < 400:
            location_view, redirect_blocked = self._redirect(destination, raw_headers, context)
        record = ExecutionRecord(
            **base,
            outcome="sent",
            status_code=status,
            latency_ms=latency,
            bytes_received=received,
            truncated=truncated,
            redirect_blocked=redirect_blocked,
            error_class="rate_limited"
            if status == 429
            else "server_error"
            if status >= 500
            else None,
            response_excerpt=sanitize_body(b"".join(chunks), scrub=self.vault.scrub),
            response_headers=sanitize_headers(
                raw_headers, scrub=self.vault.scrub, location=location_view
            ),
        )
        self.audit.allowed(
            "response.received",
            status=status,
            bytes=received,
            truncated=truncated,
            latency_ms=latency,
            **context,
        )
        return record

    def _redirect(
        self,
        destination: ValidatedDestination,
        raw_headers: list[tuple[str, str]],
        context: dict[str, object],
    ) -> tuple[str | None, bool]:
        """Never follow. Validate the Location and record what it would have done."""
        location = next((v for k, v in raw_headers if k.lower() == "location"), None)
        if location is None:
            return None, False
        origin = f"{destination.scheme}://{destination.host}:{destination.port}"
        absolute = urljoin(f"{origin}{destination.path}", location.strip())
        try:
            target = self.scope.validate(destination.target_id, absolute)
        except ScopeViolation as exc:
            self.audit.denied(
                "redirect.rejected", "REDIRECT-OUT-OF-SCOPE", scope_rule=exc.rule, **context
            )
            return "<redirect out of scope: not followed>", True
        if target.origin != destination.origin:
            self.audit.denied("redirect.rejected", "REDIRECT-HOST-CHANGE", **context)
            return "<redirect to another origin: not followed>", True
        self.audit.record(
            "redirect.not_followed", outcome="info", rule="REDIRECT-NOT-FOLLOWED", **context
        )
        return target.path, False


def _local_proxy(url: str) -> str:
    """The upstream proxy must be a plain http URL on a local or private address."""
    from aisec_worker.config import _is_local_host

    parts = urlsplit(url.strip())
    if parts.scheme != "http" or not parts.hostname or parts.username or parts.password:
        raise LabExecutionDisabled("LAB-PROXY-INVALID", "upstream proxy must be http://host:port")
    if not _is_local_host(parts.hostname):
        raise LabExecutionDisabled("LAB-PROXY-INVALID", "upstream proxy must be local or private")
    return f"http://{parts.hostname}:{parts.port or 80}"
