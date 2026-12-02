"""Where tools look up the *current* state of a target authorization.

Tools re-read the authorization on every call, so a revocation or expiry takes
effect mid-run. The in-memory source serves tests and offline runs. A
PostgreSQL-backed source (read-only DB role) replaces it once the control plane
exists.
"""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod

from aisec_worker.contracts.scope import TargetAuthorization


class AuthorizationSource(ABC):
    @abstractmethod
    def current(self, authorization_id: str) -> TargetAuthorization | None:
        """Latest version of the authorization, or None if it no longer exists."""


class StaticAuthorizationSource(AuthorizationSource):
    def __init__(self, *authorizations: TargetAuthorization) -> None:
        self._lock = threading.Lock()
        self._items = {a.authorization_id: a for a in authorizations}

    def current(self, authorization_id: str) -> TargetAuthorization | None:
        with self._lock:
            return self._items.get(authorization_id)

    def replace(self, authorization: TargetAuthorization) -> None:
        """Simulate an approver's change (e.g. revocation) for tests and demos."""
        with self._lock:
            self._items[authorization.authorization_id] = authorization
