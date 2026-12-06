"""Authenticated client for the OWASP ZAP API, limited to an explicit allowlist of operations.

* Every API call carries the API key in the ``X-ZAP-API-Key`` header. The key is never
  put into URLs, logs or error messages.
* Only the operations listed below can be called. Anything else (scripts, add-on
  installation, shutdown, arbitrary URL access, spidering, fuzzing) is refused
  before a request is made.
* Active-scan operations additionally need an ``ActiveScanPermit``, which only the
  ``ActiveScanGuard`` issues after a reviewed laboratory configuration has been
  verified (zap/active.py). ZAP's mode can be set to ``safe`` at any time,
  ``protected`` only with a permit, and ``standard``/``attack`` never.
* The API URL must be a local or private address; proxies from the environment are
  ignored and redirects are not followed.

``ZapProxyChannel`` is the second, separate path: plain HTTP requests sent *through*
ZAP's proxy so that ZAP records them and runs its passive scanners. It has no API key
and is only used by ``ZapLabController`` after scope validation.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import httpx
from pydantic import SecretStr

from aisec_worker.config import _is_local_host
from aisec_worker.errors import AISecError

ZapOperation = tuple[str, str, str]  # (component, "view" | "action", name)

READ_OPERATIONS: frozenset[ZapOperation] = frozenset(
    {
        ("core", "view", "version"),
        ("core", "view", "mode"),
        ("context", "view", "contextList"),
        ("context", "view", "context"),
        ("context", "view", "includeRegexs"),
        ("context", "view", "excludeRegexs"),
        ("pscan", "view", "recordsToScan"),
        ("pscan", "view", "scanOnlyInScope"),
        ("alert", "view", "alerts"),
        ("alert", "view", "numberOfAlerts"),
        ("ascan", "view", "scans"),
        ("spider", "view", "scans"),
    }
)
CONFIG_OPERATIONS: frozenset[ZapOperation] = frozenset(
    {
        ("core", "action", "setMode"),
        ("core", "action", "newSession"),  # isolates one observation run from the previous ones
        ("context", "action", "newContext"),
        ("context", "action", "removeContext"),
        ("context", "action", "includeInContext"),
        ("context", "action", "excludeFromContext"),
        ("context", "action", "setContextInScope"),
        ("pscan", "action", "setEnabled"),
        ("pscan", "action", "setScanOnlyInScope"),
        ("pscan", "action", "enableAllScanners"),
    }
)
ACTIVE_SCAN_OPERATIONS: frozenset[ZapOperation] = frozenset(
    {
        ("ascan", "action", "scan"),
        ("ascan", "action", "addScanPolicy"),
        ("ascan", "action", "removeScanPolicy"),
        ("ascan", "action", "disableScanners"),
        ("ascan", "action", "setOptionMaxScanDurationInMins"),
        ("ascan", "action", "setOptionMaxRuleDurationInMins"),
        ("ascan", "action", "setOptionThreadPerHost"),
        ("ascan", "action", "setOptionDelayInMs"),
    }
)
# Stopping scans is always allowed (it can only reduce activity).
STOP_OPERATIONS: frozenset[ZapOperation] = frozenset({("ascan", "action", "stopAllScans")})
ALLOWED_OPERATIONS = READ_OPERATIONS | CONFIG_OPERATIONS | ACTIVE_SCAN_OPERATIONS | STOP_OPERATIONS
SAFE_MODE, PROTECTED_MODE = "safe", "protected"


class ZapError(AISecError):
    code = "zap_error"


class ZapUnavailableError(ZapError):
    code = "zap_unavailable"
    default_hint = (
        "Is the lab running? `docker compose -f infra/compose.yml ps zap` (see docs/LAB.md)."
    )


class ZapAuthError(ZapError):
    code = "zap_auth_failed"
    default_hint = "ZAP_API_KEY / ZAP_API_KEY_FILE must match the key ZAP was started with."


class ZapApiError(ZapError):
    code = "zap_api_error"


class ZapOperationRefused(ZapError):
    code = "zap_operation_refused"
    default_hint = "Only allowlisted ZAP operations can be called; active scans need a permit."


class ActiveScanPermit:
    """Proof that the ActiveScanGuard verified a reviewed configuration. Issued only there."""

    __slots__ = ("config_sha256", "target_id")

    def __init__(self, *, target_id: str, config_sha256: str, _issuer: object) -> None:
        from aisec_worker.zap.active import ActiveScanGuard  # local: avoid an import cycle

        if not isinstance(_issuer, ActiveScanGuard):
            raise ZapOperationRefused("active-scan permits are issued only by ActiveScanGuard")
        self.target_id = target_id
        self.config_sha256 = config_sha256


def _check_local_url(url: str, what: str) -> str:
    parts = urlsplit(url.strip().rstrip("/"))
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ZapError(f"{what} must be an http(s) URL")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ZapError(f"{what} must not contain credentials, a query or a fragment")
    if not _is_local_host(parts.hostname):
        raise ZapError(f"{what} must be a local or private address (ZAP never runs remotely)")
    return url.strip().rstrip("/")


class ZapClient:
    def __init__(
        self,
        api_url: str,
        api_key: SecretStr,
        *,
        timeout_s: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not api_key.get_secret_value():
            raise ZapAuthError("no ZAP API key configured")
        self.api_url = _check_local_url(api_url, "ZAP_API_URL")
        self._client = httpx.Client(
            base_url=self.api_url,
            transport=transport,
            timeout=timeout_s,
            trust_env=False,
            follow_redirects=False,
            # Host "zap" is ZAP's reserved API host: API calls work the same directly and
            # through the localhost portal (ZAP permits only this name and its own address).
            headers={
                "Host": "zap",
                "X-ZAP-API-Key": api_key.get_secret_value(),
                "Accept": "application/json",
            },
        )

    def close(self) -> None:
        self._client.close()

    def __repr__(self) -> str:
        return f"ZapClient(api_url={self.api_url!r})"

    # -- the only way to reach the API -------------------------------------------------------

    def call(
        self,
        component: str,
        kind: str,
        name: str,
        *,
        permit: ActiveScanPermit | None = None,
        **params: str | int | bool,
    ) -> dict[str, Any]:
        operation = (component, kind, name)
        if operation not in ALLOWED_OPERATIONS:
            raise ZapOperationRefused(f"ZAP operation {'/'.join(operation)} is not allowlisted")
        if operation in ACTIVE_SCAN_OPERATIONS and not isinstance(permit, ActiveScanPermit):
            raise ZapOperationRefused(
                f"{'/'.join(operation)} needs an active-scan permit (disabled by default)"
            )
        query = {k: str(v).lower() if isinstance(v, bool) else str(v) for k, v in params.items()}
        try:
            response = self._client.get(f"/JSON/{component}/{kind}/{name}/", params=query)
        except httpx.TimeoutException as exc:
            raise ZapUnavailableError(f"ZAP did not answer {component}/{name} in time") from exc
        except httpx.HTTPError as exc:
            raise ZapUnavailableError(f"cannot reach ZAP at {self.api_url}") from exc
        try:
            body = response.json()
        except (json.JSONDecodeError, ValueError):
            body = {}
        if not isinstance(body, dict):
            body = {}
        if response.status_code in (401, 403) or str(body.get("code", "")).startswith(
            "bad_api_key"
        ):
            raise ZapAuthError("ZAP refused the API key")
        if response.status_code != 200:
            code = str(body.get("code", response.status_code))
            raise ZapApiError(f"ZAP {component}/{name} failed: {code}")
        return body

    # -- typed helpers -----------------------------------------------------------------------

    def version(self) -> str:
        return str(self.call("core", "view", "version").get("version", ""))

    def mode(self) -> str:
        return str(self.call("core", "view", "mode").get("mode", "")).lower()

    def set_mode(self, mode: str, *, permit: ActiveScanPermit | None = None) -> None:
        if mode == PROTECTED_MODE and not isinstance(permit, ActiveScanPermit):
            raise ZapOperationRefused("protected mode (active scanning in scope) needs a permit")
        if mode not in (SAFE_MODE, PROTECTED_MODE):
            raise ZapOperationRefused(f"ZAP mode {mode!r} is never allowed")
        self.call("core", "action", "setMode", mode=mode)

    def context_names(self) -> list[str]:
        raw = self.call("context", "view", "contextList").get("contextList", [])
        if isinstance(raw, str):  # some ZAP versions return "[a, b]"
            raw = [n.strip() for n in raw.strip("[]").split(",") if n.strip()]
        return [str(n) for n in raw]

    def context(self, name: str) -> dict[str, Any] | None:
        if name not in self.context_names():
            return None
        context = self.call("context", "view", "context", contextName=name).get("context", {})
        return context if isinstance(context, dict) else {}

    def regexes(self, name: str, which: str) -> list[str]:
        key = "includeRegexs" if which == "include" else "excludeRegexs"
        raw = self.call("context", "view", key, contextName=name).get(key, [])
        if isinstance(raw, str):
            raw = [r.strip() for r in raw.strip("[]").split(", ") if r.strip()]
        return [str(r) for r in raw]

    def records_to_scan(self) -> int:
        return int(self.call("pscan", "view", "recordsToScan").get("recordsToScan", 0))

    def scan_only_in_scope(self) -> bool:
        value = self.call("pscan", "view", "scanOnlyInScope").get("scanOnlyInScope", "false")
        return str(value).lower() == "true"

    def alerts(self, baseurl: str, *, start: int, count: int) -> list[dict[str, Any]]:
        raw = self.call("alert", "view", "alerts", baseurl=baseurl, start=start, count=count)
        alerts = raw.get("alerts", [])
        return [a for a in alerts if isinstance(a, dict)] if isinstance(alerts, list) else []

    def number_of_alerts(self, baseurl: str) -> int:
        raw = self.call("alert", "view", "numberOfAlerts", baseurl=baseurl)
        return int(raw.get("numberOfAlerts", 0))

    def scans(self, component: str) -> list[dict[str, Any]]:
        raw = self.call(component, "view", "scans").get("scans", [])
        return [s for s in raw if isinstance(s, dict)] if isinstance(raw, list) else []


class ZapProxyChannel:
    """Sends observation requests through ZAP's proxy (recorded and passively scanned)."""

    def __init__(
        self,
        proxy_url: str,
        *,
        timeout_s: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.proxy_url = _check_local_url(proxy_url, "ZAP_PROXY_URL")
        self._client = httpx.Client(
            transport=transport or httpx.HTTPTransport(proxy=self.proxy_url),
            timeout=timeout_s,
            trust_env=False,
            follow_redirects=False,
        )

    def close(self) -> None:
        self._client.close()

    def fetch(
        self, url: str, *, headers: dict[str, str], max_bytes: int, method: str = "GET"
    ) -> tuple[int, dict[str, str], bytes, bool]:
        """GET/HEAD ``url`` through ZAP, keeping headers and up to ``max_bytes`` of the body."""
        if method not in ("GET", "HEAD"):
            raise ValueError("observation requests are GET or HEAD only")
        body, truncated = bytearray(), False
        with self._client.stream(method, url, headers=headers) as response:
            try:
                chunks = (
                    iter([response.content]) if response.is_stream_consumed else response.iter_raw()
                )
                for chunk in chunks:
                    body.extend(chunk[: max_bytes - len(body)])
                    if len(body) >= max_bytes:
                        truncated = True
                        break
            except (httpx.ReadTimeout, httpx.RemoteProtocolError):
                truncated = True  # status line and headers arrived (see get)
            return response.status_code, dict(response.headers.items()), bytes(body), truncated

    def get(self, url: str, *, headers: dict[str, str], max_bytes: int) -> tuple[int, int, bool]:
        """GET ``url`` through ZAP. Returns (status, bytes read, truncated). Body is discarded."""
        read, truncated = 0, False
        with self._client.stream("GET", url, headers=headers) as response:
            try:
                chunks = (
                    iter([response.content]) if response.is_stream_consumed else response.iter_raw()
                )
                for chunk in chunks:
                    read += len(chunk)
                    if read >= max_bytes:
                        truncated = True
                        break
            except (httpx.ReadTimeout, httpx.RemoteProtocolError):
                # The status line and headers arrived, so ZAP has recorded the exchange. Some
                # lab apps announce more bytes than they send (e.g. Juice Shop's /ftp/ listing).
                truncated = True
            return response.status_code, min(read, max_bytes), truncated
