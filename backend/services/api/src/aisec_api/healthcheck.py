"""Container health check: the database answers. Deliberately imports nothing heavy (no CrewAI)."""

from __future__ import annotations

import sys

from sqlalchemy import create_engine, text

from aisec_api.settings import ApiSettings


def main() -> int:
    engine = create_engine(ApiSettings().sqlalchemy_url(), pool_pre_ping=False)
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return 0
    except Exception:
        return 1
    finally:
        engine.dispose()


if __name__ == "__main__":
    sys.exit(main())
