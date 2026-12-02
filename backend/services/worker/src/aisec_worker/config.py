"""Typed configuration loaded from environment variables and an optional ``.env`` file.

Precedence (highest first): real environment variables, then ``.env`` in the
current working directory, then the defaults below. ``OLLAMA_MODEL`` has no
default on purpose: the model is always an explicit deployment decision and is
never hardcoded in agent definitions.
"""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from aisec_worker.errors import ConfigurationError

_ENV_FILE = ".env"

# Ollama model reference: [namespace/]name[:tag]. Lowercase names, permissive tags.
_MODEL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._\-]*(/[a-z0-9][a-z0-9._\-]*)?(:[A-Za-z0-9._\-]+)?$")
# Single-label hosts (e.g. the Docker service name "ollama") and local-only suffixes.
_LOCAL_HOST_SUFFIXES = (".local", ".internal", ".lan", ".localhost", ".home.arpa")


def _is_cloud_model(model: str) -> bool:
    """Ollama "cloud" models (e.g. ``gpt-oss:120b-cloud``) run on ollama.com, a paid remote API."""
    tag = model.rsplit(":", 1)[1] if ":" in model else ""
    return tag == "cloud" or tag.endswith("-cloud") or model.split(":", 1)[0].endswith("-cloud")


def validate_model_name(model: str) -> str:
    model = model.strip()
    if not _MODEL_NAME_RE.fullmatch(model):
        raise ValueError(
            f"invalid Ollama model reference {model!r}; expected [namespace/]name[:tag], "
            "e.g. 'qwen2.5:14b'"
        )
    if _is_cloud_model(model):
        raise ValueError(
            f"model {model!r} is an Ollama cloud model (remote, paid inference); only local "
            "models are allowed on this platform"
        )
    return model


def _is_local_host(host: str) -> bool:
    if host == "localhost" or ("." not in host and ":" not in host):
        return True
    if host.endswith(_LOCAL_HOST_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_loopback or (ip.is_private and not ip.is_link_local)


class _EnvSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=_ENV_FILE,
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )


class OllamaSettings(_EnvSettings):
    """``OLLAMA_*`` variables."""

    model_config = SettingsConfigDict(env_prefix="OLLAMA_")

    base_url: str = Field(
        default="http://localhost:11434",
        description="Ollama server root URL (no /v1 suffix).",
    )
    model: str = Field(description="Default model for all agents, e.g. 'qwen2.5:14b'.")
    agent_models: dict[str, str] = Field(
        default_factory=dict,
        description='Per-agent overrides as JSON, e.g. {"security_analyst": "qwen2.5:14b"}.',
    )
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    seed: int | None = Field(default=42, description="Fixed seed for reproducible runs.")
    num_ctx: int = Field(
        default=8192,
        ge=2048,
        le=131072,
        description="Context window the model must provide; also sent to CrewAI.",
    )
    max_tokens: int = Field(default=2048, ge=64, le=32768, description="Max tokens per response.")
    request_timeout_s: float = Field(default=300.0, gt=0, description="Per LLM request.")
    max_retries: int = Field(default=1, ge=0, le=5, description="Transport-level retries.")
    health_timeout_s: float = Field(default=5.0, gt=0, description="Per health-check request.")
    allow_remote_host: bool = Field(
        default=False,
        description="Allow a non-local OLLAMA_BASE_URL (only for self-hosted Ollama you control).",
    )

    @field_validator("base_url")
    @classmethod
    def _normalize_base_url(cls, value: str) -> str:
        value = value.strip().rstrip("/")
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"OLLAMA_BASE_URL must be an http(s) URL, got {value!r}")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("OLLAMA_BASE_URL must not contain credentials, query or fragment")
        if parts.path.endswith("/v1"):
            raise ValueError(
                "OLLAMA_BASE_URL must be the server root (e.g. http://localhost:11434), "
                "without the /v1 suffix"
            )
        return value

    @field_validator("model")
    @classmethod
    def _check_model(cls, value: str) -> str:
        return validate_model_name(value)

    @field_validator("agent_models")
    @classmethod
    def _check_agent_models(cls, value: dict[str, str]) -> dict[str, str]:
        return {agent.strip(): validate_model_name(model) for agent, model in value.items()}

    @model_validator(mode="after")
    def _enforce_local_endpoint(self) -> OllamaSettings:
        host = urlsplit(self.base_url).hostname or ""
        if not self.allow_remote_host and not _is_local_host(host):
            raise ValueError(
                f"OLLAMA_BASE_URL host {host!r} is not a local or private address. This "
                "platform must not send data to remote inference services; set "
                "OLLAMA_ALLOW_REMOTE_HOST=true only for a self-hosted Ollama you control"
            )
        return self


class Settings(_EnvSettings):
    """Top-level settings for the worker."""

    app_env: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    log_format: Literal["console", "json"] = "console"
    llm_provider: Literal["ollama"] = Field(
        default="ollama",
        description="LLM backend. Only local providers are supported.",
    )
    guardrail_max_retries: int = Field(default=2, ge=0, le=5)
    agent_max_iter: int = Field(default=3, ge=1, le=25)

    # -- untrusted imports ----------------------------------------------------------------------
    openapi_max_bytes: int = Field(default=2_000_000, ge=1_000, le=20_000_000)
    recon_batch_size: int = Field(default=6, ge=1, le=25, description="Operations per Recon run.")

    # -- safe testing catalogue (maintained outside agent code) ---------------------------------
    safe_catalogue_path: Path | None = Field(
        default=None,
        description="YAML catalogue; default: nearest policies/safe-testing-catalogue.yaml.",
    )
    safe_catalogue_sha256: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
        description="Pin the catalogue content; any other content is refused.",
    )

    # -- deterministic execution service (the only path to targets) ----------------------------
    execution_service_url: str | None = Field(
        default=None, description="Internal execution gateway, e.g. http://gateway:8081."
    )
    execution_service_key: SecretStr | None = Field(default=None, description="HMAC key.")
    execution_service_key_id: str = Field(default="worker", max_length=64)
    execution_batch_size: int = Field(default=10, ge=1, le=100)
    execution_max_tool_calls: int = Field(default=12, ge=1, le=100)

    # -- security testing campaign (workflow) ----------------------------------------------------
    campaign_max_endpoints: int = Field(default=3, ge=1, le=50, description="Endpoints to test.")
    campaign_tests_per_endpoint: int = Field(default=2, ge=1, le=10)
    analysis_batch_size: int = Field(default=8, ge=1, le=15, description="Endpoints per batch.")
    stage_max_attempts: int = Field(default=2, ge=1, le=5, description="Per batch/agent unit.")
    max_failed_batch_ratio: float = Field(default=0.34, ge=0.0, le=1.0)
    approval_ttl_hours: float = Field(default=24.0, gt=0, le=168)

    # -- deterministic enforcement and laboratory execution (docs/SECURITY.md) ---------------
    lab_execution_enabled: bool = Field(
        default=False,
        description="Real lab requests also need a passing `aisec-worker security selftest`.",
    )
    lab_targets_path: Path | None = Field(
        default=None, description="Registered lab targets; default: policies/lab-targets.yaml."
    )
    security_attestation_path: Path = Field(
        default=Path("out/security/selftest-attestation.json"),
        description="Written by `aisec-worker security selftest`, read by the lab gate.",
    )
    audit_log_path: Path = Field(
        default=Path("out/security/audit.jsonl"), description="Hash-chained enforcement audit log."
    )
    credential_vault_path: Path = Field(
        default=Path("out/security/vault.json"), description="Encrypted synthetic accounts."
    )
    credential_vault_key: SecretStr | None = Field(
        default=None, description="Fernet key for the credential vault (never stored with it)."
    )
    credential_vault_key_file: Path | None = Field(
        default=None, description="File holding the vault key (e.g. a Docker secret)."
    )

    # -- OWASP ZAP (docs/LAB.md) --------------------------------------------------------------
    zap_api_url: str = Field(
        default="http://127.0.0.1:8090",
        description="ZAP API (local/private only); the lab portal publishes it on localhost.",
    )
    zap_proxy_url: str | None = Field(
        default=None, description="ZAP proxy for observation traffic; default: ZAP_API_URL."
    )
    zap_api_key: SecretStr | None = Field(default=None, description="ZAP API key.")
    zap_api_key_file: Path | None = Field(
        default=None,
        description="File holding the ZAP API key (e.g. infra/secrets/zap_api_key.txt).",
    )
    zap_timeout_s: float = Field(default=15.0, gt=0, le=120)
    zap_passive_wait_s: float = Field(default=120.0, gt=0, le=1800)
    zap_active_scan_config_path: Path | None = Field(
        default=None,
        description="Reviewed active-scan configuration; default: policies/zap-active-scan.yaml.",
    )
    zap_active_scan_config_sha256: str | None = Field(
        default=None,
        pattern=r"^[0-9a-f]{64}$",
        description="Pin of the reviewed active-scan configuration (unset: active scan refused).",
    )

    def zap_key(self) -> SecretStr | None:
        if self.zap_api_key is not None:
            return self.zap_api_key
        if self.zap_api_key_file is not None and self.zap_api_key_file.is_file():
            return SecretStr(self.zap_api_key_file.read_text(encoding="utf-8").strip())
        return None

    def vault_key(self) -> SecretStr | None:
        if self.credential_vault_key is not None:
            return self.credential_vault_key
        if self.credential_vault_key_file is not None and self.credential_vault_key_file.is_file():
            return SecretStr(self.credential_vault_key_file.read_text(encoding="utf-8").strip())
        return None

    ollama: OllamaSettings = Field(default_factory=OllamaSettings)  # type: ignore[arg-type]

    @field_validator("execution_service_url")
    @classmethod
    def _check_execution_service_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip().rstrip("/")
        parts = urlsplit(value)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("EXECUTION_SERVICE_URL must be an http(s) URL")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise ValueError("EXECUTION_SERVICE_URL must not contain credentials or a query")
        if not _is_local_host(parts.hostname):
            raise ValueError(
                "EXECUTION_SERVICE_URL must be an internal address (the gateway is never public)"
            )
        return value


def _format_validation_error(err: ValidationError, *, prefix: str, model_level: str) -> str:
    lines = []
    for item in err.errors():
        loc = "_".join(str(p) for p in item["loc"]).upper()
        name = f"{prefix}{loc}" if loc else model_level
        message = str(item["msg"]).removeprefix("Value error, ")
        lines.append(f"  - {name}: {message}")
    return "Invalid configuration:\n" + "\n".join(lines)


def load_settings(**overrides: object) -> Settings:
    """Build settings, converting validation errors into a readable ``ConfigurationError``."""
    if "ollama" not in overrides:
        try:
            overrides["ollama"] = OllamaSettings()  # type: ignore[call-arg]
        except ValidationError as err:
            msg = _format_validation_error(err, prefix="OLLAMA_", model_level="OLLAMA_BASE_URL")
            raise ConfigurationError(msg) from err
    try:
        return Settings(**overrides)  # type: ignore[arg-type]
    except ValidationError as err:
        raise ConfigurationError(
            _format_validation_error(err, prefix="", model_level="settings")
        ) from err


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Process-wide settings singleton (use ``load_settings`` in tests)."""
    return load_settings()
