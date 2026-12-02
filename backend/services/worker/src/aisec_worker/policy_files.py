"""Locating reviewed policy files (``policies/*.yaml``) without trusting agent input."""

from __future__ import annotations

from pathlib import Path

POLICIES_DIR = Path("policies")


def find_policy_file(name: str, explicit: Path | None = None) -> Path | None:
    """``explicit`` if given, else the nearest ``policies/<name>`` above cwd or this package."""
    if explicit is not None:
        return explicit
    for start in (Path.cwd(), Path(__file__).resolve().parent):
        for directory in (start, *start.parents):
            candidate = directory / POLICIES_DIR / name
            if candidate.is_file():
                return candidate
    return None
