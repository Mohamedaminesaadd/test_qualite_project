from __future__ import annotations

import socket
from pathlib import Path

import pytest

import aisec_worker  # noqa: F401  (applies privacy env defaults before crewai is imported)

WORKER_ROOT = Path(__file__).resolve().parents[1]


def free_closed_port() -> int:
    """A localhost port with nothing listening (bound then released)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture
def closed_port_url() -> str:
    return f"http://127.0.0.1:{free_closed_port()}"
