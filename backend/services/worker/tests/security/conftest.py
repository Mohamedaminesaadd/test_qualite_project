"""Fixtures for the security suite (``aisec-worker security selftest`` runs this suite).

Everything is deterministic and offline: DNS answers come from a ``StaticResolver``,
the lab target is an ``httpx.MockTransport`` handler, and clocks are fakes.
"""

from __future__ import annotations

import pytest

from support.security_lab import Lab, make_lab


@pytest.fixture
def lab() -> Lab:
    return make_lab()
