"""Audit trail integrity, synthetic accounts and credentials that are never stored in plaintext."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest
from pydantic import ValidationError

from aisec_worker.enforcement import (
    AuditLogger,
    CredentialPolicyError,
    CredentialVault,
    SyntheticAccount,
    verify,
)
from support.builders import endpoint, make_test_case
from support.security_lab import SECRET_A, SECRET_B, Lab

# -- audit log -------------------------------------------------------------------------------


def _log(path: Path, n: int = 4) -> AuditLogger:
    audit = AuditLogger(path)
    for i in range(n):
        audit.denied("request.blocked", f"RULE-{i}", scan_id="s1", test_ref=f"TC{i:02d}")
    return audit


def test_audit_chain_verifies(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _log(path)
    assert verify(path) == (True, "4 records, chain intact")


def test_editing_a_record_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _log(path)
    lines = path.read_text().splitlines()
    record = json.loads(lines[1])
    record["outcome"] = "allowed"  # rewrite history
    lines[1] = json.dumps(record, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    ok, message = verify(path)
    assert not ok and "line 2" in message and "modified" in message


def test_deleting_or_reordering_records_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _log(path)
    lines = path.read_text().splitlines()
    path.write_text("\n".join([lines[0], *lines[2:]]) + "\n")
    assert verify(path)[0] is False
    path.write_text("\n".join([lines[1], lines[0], *lines[2:]]) + "\n")
    assert verify(path)[0] is False


def test_audit_log_continues_its_chain_after_a_restart(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _log(path, 2)
    _log(path, 3)  # a new process appends
    assert verify(path) == (True, "5 records, chain intact")


def test_audit_details_are_redacted_and_bounded() -> None:
    audit = AuditLogger()
    token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVl"
    entry = audit.denied(
        "x", "R", header=f"Bearer {token}", note="password=hunter2", big="a" * 5000
    )
    text = json.dumps(entry)
    assert token not in text and "hunter2" not in text
    assert len(entry["details"]["big"]) <= 500


# -- synthetic accounts and the vault --------------------------------------------------------


@pytest.mark.parametrize(
    "username",
    ["john.smith@gmail.com", "admin", "root", "ceo@company.com", "alice@corp.internal", "aisec"],
)
def test_only_synthetic_accounts_are_accepted(username: str) -> None:
    with pytest.raises(ValidationError, match="synthetic"):
        SyntheticAccount(profile="user_a", username=username, secret="x" * 12, object_id="1")


@pytest.mark.parametrize(
    "username", ["aisec-user-a", "aisec_tester.2", "user.b@shop.lab", "qa@example.com", "x@t.test"]
)
def test_synthetic_identities_are_accepted(username: str) -> None:
    SyntheticAccount(profile="user_a", username=username, secret="x" * 12, object_id="1")


def test_profile_names_and_credential_headers_are_restricted() -> None:
    with pytest.raises(ValidationError):
        SyntheticAccount(profile="anonymous", username="aisec-a", secret="x", object_id="1")
    with pytest.raises(ValidationError):
        SyntheticAccount(profile="user_a", username="aisec-a", secret="x", object_id="1",
                         header_name="X-Forwarded-For")  # fmt: skip
    with pytest.raises(ValidationError):
        SyntheticAccount(profile="user_a", username="aisec-a", secret="x", object_id="../1")


def test_vault_never_writes_plaintext_and_restricts_file_mode(tmp_path: Path) -> None:
    key = CredentialVault.generate_key()
    vault = CredentialVault(key)
    vault.add(
        SyntheticAccount(profile="user_a", username="aisec-a", secret=SECRET_A, object_id="1")
    )
    path = tmp_path / "vault.json"
    vault.save(path)
    content = path.read_text()
    assert SECRET_A not in content and key not in content
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert SECRET_A not in repr(vault)
    loaded = CredentialVault.load(path, key)
    assert loaded.auth_headers("user_a") == {"Authorization": f"Bearer {SECRET_A}"}


def test_vault_fails_closed_without_the_right_key(tmp_path: Path) -> None:
    with pytest.raises(CredentialPolicyError) as exc:
        CredentialVault(None)
    assert exc.value.rule == "CRED-NO-KEY"
    with pytest.raises(CredentialPolicyError) as exc:
        CredentialVault("not-a-fernet-key")
    assert exc.value.rule == "CRED-BAD-KEY"
    vault = CredentialVault(CredentialVault.generate_key())
    vault.add(
        SyntheticAccount(profile="user_a", username="aisec-a", secret=SECRET_A, object_id="1")
    )
    path = tmp_path / "vault.json"
    vault.save(path)
    with pytest.raises(CredentialPolicyError) as exc:
        CredentialVault.load(path, CredentialVault.generate_key())
    assert exc.value.rule == "CRED-DECRYPT"


def test_vault_rejects_a_tampered_file_with_a_real_identity(tmp_path: Path) -> None:
    key = CredentialVault.generate_key()
    vault = CredentialVault(key)
    vault.add(
        SyntheticAccount(profile="user_a", username="aisec-a", secret=SECRET_A, object_id="1")
    )
    path = tmp_path / "vault.json"
    vault.save(path)
    document = json.loads(path.read_text())
    document["accounts"]["user_a"]["username"] = "real.person@gmail.com"
    path.write_text(json.dumps(document))
    with pytest.raises(ValidationError, match="synthetic"):
        CredentialVault.load(path, key)


def test_anonymous_and_unknown_profiles(lab: Lab) -> None:
    assert lab.vault.auth_headers("anonymous") == {}
    with pytest.raises(CredentialPolicyError):
        lab.vault.auth_headers("user_z")


# -- credentials never leak into evidence or audit ----------------------------------------


def test_credentials_are_attached_at_send_time_and_never_logged_or_kept(lab: Lab) -> None:
    def echo(request):  # type: ignore[no-untyped-def]
        import httpx

        auth = request.headers.get("authorization", "")
        return httpx.Response(
            200,
            headers={"Set-Cookie": f"session={SECRET_B}; HttpOnly; Secure", "X-Echo": auth},
            json={"echo": auth, "other": SECRET_B},
        )

    lab.server.routes["/api/Users/2"] = echo
    test = make_test_case("TC01")
    record = lab.executor().run_test(lab.authorize(test), test, endpoint("E02"))
    (sent,) = lab.server.requests
    assert sent.headers["authorization"] == f"Bearer {SECRET_A}"  # the target did get credentials
    evidence = json.dumps([record.response_excerpt, record.response_headers])
    assert SECRET_A not in evidence and SECRET_B not in evidence
    assert record.response_headers["set-cookie"].startswith("session=<redacted>")
    assert "x-echo" not in record.response_headers  # not an allowlisted header
    audit = json.dumps(lab.audit.records)
    assert SECRET_A not in audit and SECRET_B not in audit
