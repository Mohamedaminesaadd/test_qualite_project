"""What a tool may see and do in one run, assembled by code (never by an LLM).

A ``ToolContext`` binds tools to one approved laboratory scope:

* the scan, the authorized lab target and the authorization record, re-read on
  every call from an ``AuthorizationSource`` so a revocation or expiry stops
  every tool mid-run;
* the run's data: registered API description(s), endpoint inventory, execution
  evidence, the safe testing catalogue and a read-only ZAP results source;
* per-tool call budgets.

Tools reach data only through this object. None of them receives a URL, host
or file path from the model.
"""

from __future__ import annotations

import threading
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from aisec_worker.catalogue import SafeTestingCatalogue
from aisec_worker.contracts.findings import ExecutionEvidence
from aisec_worker.contracts.recon import InventoryEndpoint, OpenAPIDigest
from aisec_worker.contracts.scope import LabScope, TargetAuthorization
from aisec_worker.errors import ConfigurationError
from aisec_worker.policy.authorization import AuthorizationSource, StaticAuthorizationSource
from aisec_worker.zap.source import ZapResultsSource


class ToolFailure(Exception):
    """A refused or failed tool call; becomes ``{"ok": false, "error": ...}`` for the agent."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ToolContext:
    scope: LabScope
    authorizations: AuthorizationSource
    catalogue: SafeTestingCatalogue | None = None
    specs: Mapping[str, bytes] = field(default_factory=dict)
    inventory: Sequence[InventoryEndpoint] = ()
    evidence: Sequence[ExecutionEvidence] = ()
    zap_source: ZapResultsSource | None = None
    max_calls_per_tool: int = 10
    openapi_max_bytes: int = 2_000_000
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))

    _calls: Counter[str] = field(default_factory=Counter, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _digests: dict[str, OpenAPIDigest] = field(default_factory=dict, init=False, repr=False)
    _cache: dict[str, Any] = field(default_factory=dict, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.max_calls_per_tool < 1:
            raise ConfigurationError("max_calls_per_tool must be at least 1")
        refs = [e.ref for e in self.inventory]
        if len(refs) != len(set(refs)):
            raise ConfigurationError("inventory endpoint refs must be unique")
        reason = self.inactive_reason()
        if reason:
            # Tools are never even constructed outside an approved, active lab scope.
            raise ConfigurationError(f"cannot bind tools outside an approved lab scope: {reason}")

    @classmethod
    def for_scope(cls, scope: LabScope, **kwargs: Any) -> ToolContext:
        """Convenience: authorizations served from the scope's own record (tests, offline)."""
        return cls(
            scope=scope, authorizations=StaticAuthorizationSource(scope.authorization), **kwargs
        )

    # -- scope ---------------------------------------------------------------------------------

    def current_authorization(self) -> TargetAuthorization | None:
        return self.authorizations.current(self.scope.authorization.authorization_id)

    def inactive_reason(self) -> str | None:
        auth = self.current_authorization()
        if auth is None:
            return "authorization no longer exists"
        if auth.target_id != self.scope.target.target_id:
            return "authorization belongs to a different target"
        return auth.inactive_reason(self.clock())

    def before_call(self, tool_name: str) -> None:
        """Run before every tool call: lab scope still approved, budget not exhausted."""
        reason = self.inactive_reason()
        if reason:
            raise ToolFailure("authorization_inactive", f"tool refused: {reason}")
        with self._lock:
            if self._calls[tool_name] >= self.max_calls_per_tool:
                raise ToolFailure(
                    "call_limit",
                    f"{tool_name} may be called at most {self.max_calls_per_tool} times per run; "
                    "answer with what you have",
                )
            self._calls[tool_name] += 1

    @property
    def call_counts(self) -> dict[str, int]:
        with self._lock:
            return dict(self._calls)

    # -- data access ---------------------------------------------------------------------------

    def endpoint(self, ref: str) -> InventoryEndpoint:
        for ep in self.inventory:
            if ep.ref == ref:
                return ep
        raise ToolFailure("out_of_scope", f"endpoint {ref} is not in this scan's inventory")

    def evidence_item(self, ref: str) -> ExecutionEvidence:
        for item in self.evidence:
            if item.ref == ref:
                return item
        raise ToolFailure("out_of_scope", f"evidence {ref} does not belong to this run")

    def digest(self, spec_id: str) -> OpenAPIDigest:
        from aisec_worker.openapi import parse_openapi  # local: keeps tool import light

        if spec_id not in self.specs:
            raise ToolFailure(
                "out_of_scope",
                f"spec {spec_id!r} is not registered; available: {sorted(self.specs)}",
            )
        with self._lock:
            if spec_id not in self._digests:
                self._digests[spec_id] = parse_openapi(
                    self.specs[spec_id], max_bytes=self.openapi_max_bytes
                )
            return self._digests[spec_id]

    def require_catalogue(self) -> SafeTestingCatalogue:
        if self.catalogue is None:
            raise ToolFailure(
                "catalogue_unavailable", "no safe testing catalogue is loaded (fail closed)"
            )
        return self.catalogue

    def memo(self, key: str, compute: Callable[[], Any]) -> Any:
        """Per-run memoisation for expensive reads (e.g. fetching ZAP alerts once)."""
        with self._lock:
            if key not in self._cache:
                self._cache[key] = compute()
            return self._cache[key]
