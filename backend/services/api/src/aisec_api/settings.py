"""Backend settings. Secrets come from files (Docker secrets) or the environment, not the image."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL


def _read_secret(value: SecretStr | None, path: Path | None) -> SecretStr | None:
    if value is not None and value.get_secret_value():
        return value
    if path is not None and path.is_file():
        text = path.read_text(encoding="utf-8").strip()
        return SecretStr(text) if text else None
    return None


def _nearest(relative: str, marker: str) -> Path | None:
    for start in (Path.cwd(), Path(__file__).resolve().parent):
        for directory in (start, *start.parents):
            candidate = directory / relative
            if (candidate / marker).exists():
                return candidate
    return None


class ApiSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="", extra="ignore")

    # bootstrap administrator token (hashed into the database at startup; never stored as is)
    api_token: SecretStr | None = None
    api_token_file: Path | None = None
    bootstrap_admin: str = Field(default="admin", pattern=r"^[A-Za-z][A-Za-z0-9._@\-]{1,63}$")

    # database
    database_url: SecretStr | None = Field(
        default=None, description="Full SQLAlchemy URL (tests); otherwise built from the parts."
    )
    database_host: str = "postgres"
    database_port: int = Field(default=5432, ge=1, le=65535)
    database_name: str = "aisec"
    database_user: str = "aisec"
    database_password: SecretStr | None = None
    database_password_file: Path | None = None

    # scan execution
    scan_worker: Literal["external", "embedded", "off"] = Field(
        default="external",
        description="external: a separate worker process; embedded: a thread in the API process.",
    )
    require_separate_approver: bool = Field(
        default=True, description="The person who started a scan cannot approve it."
    )
    seed_demo_target: bool = Field(
        default=True, description="Register the simulated mock-library target for demonstrations."
    )
    passive_scan_max_items: int = Field(default=50, ge=1, le=50)
    evaluation_dir: Path | None = Field(
        default=None, description="Ground truth and specs (default: nearest evaluation/ folder)."
    )
    frontend_dir: Path | None = Field(
        default=None, description="Compiled user interface (default: nearest frontend/dist)."
    )

    def evaluation_path(self) -> Path | None:
        return self.evaluation_dir or _nearest("evaluation", "ground-truth")

    def frontend_path(self) -> Path | None:
        return self.frontend_dir or _nearest("frontend/dist", "index.html")

    spec_max_bytes: int = Field(default=2_000_000, ge=1_000, le=20_000_000)

    def token(self) -> SecretStr | None:
        return _read_secret(self.api_token, self.api_token_file)

    def sqlalchemy_url(self) -> URL | str:
        if self.database_url is not None:
            return self.database_url.get_secret_value()
        password = _read_secret(self.database_password, self.database_password_file)
        return URL.create(
            "postgresql+psycopg",
            username=self.database_user,
            password=password.get_secret_value() if password else None,
            host=self.database_host,
            port=self.database_port,
            database=self.database_name,
            query={"application_name": "aisec-api", "connect_timeout": "5"},
        )
