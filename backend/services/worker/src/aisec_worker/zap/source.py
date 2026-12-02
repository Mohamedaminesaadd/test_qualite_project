"""Read-only sources of OWASP ZAP results.

Deliberately, there is no method here that starts, configures or steers a
scan: no spider, no active scan, no context or policy changes. In production,
alerts come from the execution gateway (the only component that can reach
ZAP, because ZAP is a proxy into the lab) through a signed, read-only GET. The
static source serves tests and offline analysis of exported alert files.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from typing import Any

from aisec_worker.execution.gateway_client import GatewayExecutionClient


class ZapResultsSource(ABC):
    """Read-only access to ZAP alerts for one scan."""

    @abstractmethod
    def fetch_alerts(self, scan_id: str) -> list[Mapping[str, Any]]:
        """Raw ZAP alert objects recorded for ``scan_id`` (already scoped by the gateway)."""


class StaticZapResultsSource(ZapResultsSource):
    def __init__(self, alerts: Sequence[Mapping[str, Any]]) -> None:
        self._alerts = [dict(a) for a in alerts]

    def fetch_alerts(self, scan_id: str) -> list[Mapping[str, Any]]:
        return list(self._alerts)


class GatewayZapResultsSource(ZapResultsSource):
    """Alerts relayed by the execution gateway (GET /internal/v1/scans/{id}/zap-alerts)."""

    def __init__(self, client: GatewayExecutionClient) -> None:
        self._client = client

    def fetch_alerts(self, scan_id: str) -> list[Mapping[str, Any]]:
        return self._client.zap_alerts(scan_id)
