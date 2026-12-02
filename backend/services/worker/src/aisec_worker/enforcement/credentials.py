"""Synthetic test accounts, encrypted at rest and in memory.

* Only **synthetic** accounts are accepted: the username must be an ``aisec-``
  test identity or an e-mail address on a reserved test domain (``.lab``,
  ``.test``, ``.example``, ``.invalid``, ``example.com|org|net``). Real-looking
  identities are refused (``CRED-NOT-SYNTHETIC``).
* Secrets are Fernet-encrypted (AES-128-CBC + HMAC-SHA256) as soon as they are
  added; the vault keeps only ciphertext and decrypts at the moment a request is
  sent. ``save`` writes ciphertext only (file mode 0600). The key comes from
  ``CREDENTIAL_VAULT_KEY`` and is never stored next to the vault.
* Nothing here is logged, and ``repr`` shows profile names only.
* ``scrub`` removes the vault's own secrets from any evidence text, so a target
  that echoes a token back cannot leak it into reports or prompts.
"""

from __future__ import annotations

import base64
import json
import os
import re
from pathlib import Path
from typing import Literal

from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from aisec_worker.enforcement.errors import CredentialPolicyError

_SYNTHETIC_USER = re.compile(
    r"^(aisec[-_.][a-z0-9_.\-]{1,60}"
    r"|[a-z0-9_.+\-]{1,64}@([a-z0-9\-]+\.)*([a-z0-9\-]+\.(lab|test|example|invalid|localhost)"
    r"|example\.(com|org|net)))$"
)
_PROFILE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
_OBJECT_ID = re.compile(r"^[A-Za-z0-9_\-.:@]{1,64}$")


class SyntheticAccount(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    profile: str = Field(description="Auth profile name, e.g. user_a.")
    username: str
    secret: SecretStr = Field(description="Password or token of the synthetic account.")
    object_id: str = Field(description="Id of an object this account owns (for BOLA probes).")
    scheme: Literal["bearer", "basic", "header"] = "bearer"
    header_name: str = "Authorization"

    @field_validator("profile")
    @classmethod
    def _profile(cls, value: str) -> str:
        if not _PROFILE.fullmatch(value) or value == "anonymous":
            raise ValueError("invalid profile name")
        return value

    @field_validator("username")
    @classmethod
    def _synthetic(cls, value: str) -> str:
        if not _SYNTHETIC_USER.fullmatch(value.lower()):
            raise ValueError(
                "only synthetic accounts are allowed "
                "(aisec-* or an address on a reserved test domain)"
            )
        return value

    @field_validator("object_id")
    @classmethod
    def _object_id(cls, value: str) -> str:
        if not _OBJECT_ID.fullmatch(value):
            raise ValueError("object ids must be simple identifiers")
        return value

    @field_validator("header_name")
    @classmethod
    def _header(cls, value: str) -> str:
        if value.lower() not in {"authorization", "x-api-key", "cookie"}:
            raise ValueError("credentials may only be sent in Authorization, X-API-Key or Cookie")
        return value


class _Stored(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    username: str
    object_id: str
    scheme: Literal["bearer", "basic", "header"]
    header_name: str
    secret_ct: str


class CredentialVault:
    def __init__(self, key: SecretStr | str | bytes | None) -> None:
        raw = key.get_secret_value() if isinstance(key, SecretStr) else key
        if not raw:
            raise CredentialPolicyError("CRED-NO-KEY", "CREDENTIAL_VAULT_KEY is not configured")
        try:
            self._fernet = Fernet(raw.encode() if isinstance(raw, str) else raw)
        except (ValueError, TypeError) as exc:
            raise CredentialPolicyError(
                "CRED-BAD-KEY", "CREDENTIAL_VAULT_KEY is not a valid Fernet key"
            ) from exc
        self._accounts: dict[str, _Stored] = {}

    @staticmethod
    def generate_key() -> str:
        return Fernet.generate_key().decode()

    def __repr__(self) -> str:
        return f"CredentialVault(profiles={sorted(self._accounts)})"

    # -- content -----------------------------------------------------------------------------

    def add(self, account: SyntheticAccount) -> None:
        if account.profile in self._accounts:
            raise CredentialPolicyError(
                "CRED-DUPLICATE", f"profile {account.profile} already exists"
            )
        ciphertext = self._fernet.encrypt(account.secret.get_secret_value().encode()).decode()
        self._accounts[account.profile] = _Stored(
            username=account.username,
            object_id=account.object_id,
            scheme=account.scheme,
            header_name=account.header_name,
            secret_ct=ciphertext,
        )

    @property
    def profiles(self) -> tuple[str, ...]:
        return ("anonymous", *sorted(self._accounts))

    def object_ids(self) -> dict[str, str]:
        return {p: a.object_id for p, a in self._accounts.items()}

    def auth_headers(self, profile: str) -> dict[str, str]:
        """Credentials for one request. Call at send time; do not keep or log the result."""
        if profile == "anonymous":
            return {}
        stored = self._accounts.get(profile)
        if stored is None:
            raise CredentialPolicyError(
                "CRED-PROFILE-UNKNOWN", f"no synthetic account for {profile!r}"
            )
        secret = self._decrypt(stored)
        if stored.scheme == "bearer":
            return {stored.header_name: f"Bearer {secret}"}
        if stored.scheme == "basic":
            token = base64.b64encode(f"{stored.username}:{secret}".encode()).decode()
            return {stored.header_name: f"Basic {token}"}
        return {stored.header_name: secret}

    def scrub(self, text: str) -> str:
        for stored in self._accounts.values():
            secret = self._decrypt(stored)
            if len(secret) >= 4:
                text = text.replace(secret, "<redacted:credential>")
                if stored.scheme == "basic":
                    token = base64.b64encode(f"{stored.username}:{secret}".encode()).decode()
                    text = text.replace(token, "<redacted:credential>")
        return text

    def _decrypt(self, stored: _Stored) -> str:
        try:
            return self._fernet.decrypt(stored.secret_ct.encode()).decode()
        except InvalidToken as exc:
            raise CredentialPolicyError(
                "CRED-DECRYPT", "vault entry cannot be decrypted with this key"
            ) from exc

    # -- persistence (ciphertext only) -------------------------------------------------------

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        data = {p: a.model_dump() for p, a in sorted(self._accounts.items())}
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"version": 1, "accounts": data}, fh, indent=2)
        os.replace(tmp, path)

    @classmethod
    def load(cls, path: Path, key: SecretStr | str | bytes | None) -> CredentialVault:
        vault = cls(key)
        document = json.loads(path.read_text(encoding="utf-8"))
        for profile, raw in document.get("accounts", {}).items():
            stored = _Stored.model_validate(raw)
            SyntheticAccount(  # re-validate the synthetic-account policy on load
                profile=profile,
                username=stored.username,
                secret=SecretStr("x"),
                object_id=stored.object_id,
                scheme=stored.scheme,
                header_name=stored.header_name,
            )
            vault._accounts[profile] = stored
            vault._decrypt(stored)  # wrong key fails here, not at send time
        return vault
