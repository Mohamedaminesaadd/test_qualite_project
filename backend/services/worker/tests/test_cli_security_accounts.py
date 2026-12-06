"""`aisec-worker security import-accounts`: synthetic accounts into the encrypted vault."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pytest
from pydantic import SecretStr

from aisec_worker.cli_security import cmd_import_accounts, parse_accounts
from aisec_worker.config import load_settings
from aisec_worker.enforcement import CredentialVault

USERS = {  # the shape infra/scripts/init-secrets.sh writes for the library lab
    "user_a": {"username": "member1@library.lab", "name": "A", "member_id": 1,
               "password": "pw-a-123456", "token": "lib_token_a_0123456789"},
    "user_b": {"username": "member2@library.lab", "name": "B", "member_id": 2,
               "password": "pw-b-123456", "token": "lib_token_b_0123456789"},
}  # fmt: skip


def test_library_lab_users_import_with_their_bearer_tokens() -> None:
    accounts = parse_accounts(USERS)
    assert [(a.profile, a.object_id, a.scheme) for a in accounts] == [  # type: ignore[attr-defined]
        ("user_a", "1", "bearer"),
        ("user_b", "2", "bearer"),
    ]
    assert accounts[0].secret.get_secret_value() == "lib_token_a_0123456789"  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "document",
    [
        [],
        {},
        {"user_a": "x"},
        {"user_a": {"username": "member1@library.lab", "member_id": 1}},  # no secret
        {"user_a": {"username": "alice@gmail.com", "token": "t" * 12, "member_id": 1}},
        {"anonymous": {"username": "member1@library.lab", "token": "t" * 12, "member_id": 1}},
    ],
)
def test_invalid_or_non_synthetic_accounts_are_refused(document: object) -> None:
    with pytest.raises(ValueError):
        parse_accounts(document)


def test_the_vault_on_disk_holds_ciphertext_only(tmp_path: Path) -> None:
    source = tmp_path / "users.json"
    source.write_text(json.dumps(USERS))
    key = CredentialVault.generate_key()
    settings = load_settings().model_copy(
        update={
            "credential_vault_path": tmp_path / "vault.json",
            "credential_vault_key": SecretStr(key),
        }
    )
    args = argparse.Namespace(file=source, replace=False)
    assert cmd_import_accounts(args, settings) == 0
    stored = (tmp_path / "vault.json").read_text()
    assert "lib_token_a" not in stored and "pw-a" not in stored
    vault = CredentialVault.load(tmp_path / "vault.json", key)
    assert vault.auth_headers("user_b") == {"Authorization": "Bearer lib_token_b_0123456789"}
    assert cmd_import_accounts(args, settings) == 2  # duplicate profiles: nothing written
    assert CredentialVault.load(tmp_path / "vault.json", key).profiles == (
        "anonymous",
        "user_a",
        "user_b",
    )
    assert cmd_import_accounts(argparse.Namespace(file=source, replace=True), settings) == 0


def test_without_a_vault_key_nothing_is_written(tmp_path: Path) -> None:
    source = tmp_path / "users.json"
    source.write_text(json.dumps(USERS))
    settings = load_settings().model_copy(
        update={"credential_vault_path": tmp_path / "vault.json", "credential_vault_key": None,
                "credential_vault_key_file": None}
    )  # fmt: skip
    assert cmd_import_accounts(argparse.Namespace(file=source, replace=False), settings) == 2
    assert not (tmp_path / "vault.json").exists()
