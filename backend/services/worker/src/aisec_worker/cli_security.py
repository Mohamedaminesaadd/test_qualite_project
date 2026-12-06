"""`aisec-worker security ...`: self-test, gate status, audit verification, synthetic accounts."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from aisec_worker.config import Settings


def add_parser(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    security = sub.add_parser("security", help="deterministic enforcement and the lab gate")
    actions = security.add_subparsers(dest="security_command", required=True)
    actions.add_parser(
        "selftest", help="run the security test suite; record the attestation the lab gate needs"
    )
    status = actions.add_parser("status", help="lab gate, registered targets, audit log")
    status.add_argument("--json", action="store_true")
    audit = actions.add_parser("verify-audit", help="verify the hash chain of the audit log")
    audit.add_argument("--path", type=Path, help="default: AUDIT_LOG_PATH")
    actions.add_parser("vault-key", help="print a new credential vault key (store it as a secret)")
    account = actions.add_parser("add-account", help="add a synthetic account to the vault")
    account.add_argument("--profile", required=True, help="auth profile name, e.g. user_a")
    account.add_argument("--username", required=True, help="synthetic identity, e.g. aisec-user-a")
    account.add_argument("--object-id", required=True, help="id of an object this account owns")
    account.add_argument("--scheme", choices=["bearer", "basic", "header"], default="bearer")
    imported = actions.add_parser(
        "import-accounts",
        help="import synthetic lab accounts from a JSON file (e.g. the library lab users secret)",
    )
    imported.add_argument("--file", type=Path, required=True, help="profile -> account mapping")
    imported.add_argument(
        "--replace", action="store_true", help="start an empty vault instead of adding to it"
    )


def _out(text: str = "") -> None:
    sys.stdout.write(text + "\n")


def find_lab_targets(settings: Settings) -> Path | None:
    from aisec_worker.policy_files import find_policy_file

    return find_policy_file("lab-targets.yaml", settings.lab_targets_path)


def _catalogue_sha(settings: Settings) -> str:
    from aisec_worker.catalogue import load_catalogue

    return load_catalogue(
        settings.safe_catalogue_path, expected_sha256=settings.safe_catalogue_sha256
    ).sha256


def _gate(settings: Settings):  # type: ignore[no-untyped-def]
    from aisec_worker.enforcement import LabExecutionGate

    return LabExecutionGate(
        enabled=settings.lab_execution_enabled,
        attestation_path=settings.security_attestation_path,
        catalogue_sha256=_catalogue_sha(settings),
    )


def cmd_selftest(settings: Settings) -> int:
    from aisec_worker.enforcement.selftest import run_selftest

    attestation = run_selftest(
        catalogue_sha256=_catalogue_sha(settings),
        attestation_path=settings.security_attestation_path,
    )
    _out()
    _out(
        f"security self-test: {attestation.passed} passed, {attestation.failed} failed, "
        f"{attestation.errors} errors, {attestation.skipped} skipped"
    )
    if attestation.missing_modules:
        _out(f"required test modules without a clean pass: {attestation.missing_modules}")
    _out(f"attestation written to {settings.security_attestation_path}")
    enabled, message = _gate(settings).status()
    _out(f"lab execution gate: {'OPEN' if enabled else 'CLOSED'} ({message})")
    return 0 if attestation.ok else 1


def cmd_status(args: argparse.Namespace, settings: Settings) -> int:
    from aisec_worker.enforcement import load_targets, verify

    enabled, message = _gate(settings).status()
    path = find_lab_targets(settings)
    targets = []
    if path is not None:
        registry = load_targets(path)
        for target_id in registry.ids():
            t = registry.get(target_id)
            targets.append(
                {
                    "target_id": t.target_id,
                    "hosts": list(t.allowed_hosts),
                    "networks": list(t.lab_networks),
                    "methods": list(t.allowed_methods),
                }
            )
    audit = settings.audit_log_path
    audit_state = verify(audit)[1] if audit.is_file() else "no audit log yet"
    report = {
        "lab_execution_gate": "open" if enabled else "closed",
        "gate_detail": message,
        "lab_targets_file": str(path) if path else None,
        "lab_targets": targets,
        "audit_log": str(audit),
        "audit_chain": audit_state,
        "credential_vault": str(settings.credential_vault_path),
        "vault_key_configured": settings.vault_key() is not None,
    }
    if args.json:
        _out(json.dumps(report, indent=2))
    else:
        for key, value in report.items():
            _out(f"{key:22} {value}")
    return 0


def cmd_verify_audit(args: argparse.Namespace, settings: Settings) -> int:
    from aisec_worker.enforcement import verify

    path = args.path or settings.audit_log_path
    if not path.is_file():
        _out(f"no audit log at {path}")
        return 1
    ok, message = verify(path)
    _out(f"{'OK' if ok else 'TAMPERED'}: {message}")
    return 0 if ok else 1


def cmd_add_account(args: argparse.Namespace, settings: Settings) -> int:
    from aisec_worker.enforcement import CredentialVault, SyntheticAccount

    key = settings.vault_key()
    path = settings.credential_vault_path
    vault = CredentialVault.load(path, key) if path.is_file() else CredentialVault(key)
    secret = getpass.getpass(f"secret for {args.username} (not echoed): ")
    vault.add(
        SyntheticAccount(
            profile=args.profile,
            username=args.username,
            secret=secret,
            object_id=args.object_id,
            scheme=args.scheme,
        )
    )
    vault.save(path)
    _out(f"added {args.profile} to {path} (encrypted; profiles: {', '.join(vault.profiles)})")
    return 0


def parse_accounts(document: object) -> list[object]:
    """``{profile: {username, token|secret|password, member_id|object_id, scheme?}}``.

    A bearer ``token`` is preferred over a ``password`` (the executor never logs in).
    """
    from aisec_worker.enforcement import SyntheticAccount

    if not isinstance(document, dict) or not document:
        raise ValueError("expected a JSON object mapping auth profiles to accounts")
    accounts = []
    for profile, raw in sorted(document.items()):
        if not isinstance(raw, dict):
            raise ValueError(f"{profile}: expected an object")
        secret = raw.get("token") or raw.get("secret") or raw.get("password")
        object_id = raw.get("object_id", raw.get("member_id"))
        if not secret or object_id is None or not raw.get("username"):
            raise ValueError(f"{profile}: username, token (or secret) and member_id are required")
        accounts.append(
            SyntheticAccount(
                profile=profile,
                username=str(raw["username"]),
                secret=str(secret),  # type: ignore[arg-type]
                object_id=str(object_id),
                scheme=raw.get("scheme", "bearer"),
            )
        )
    return accounts


def cmd_import_accounts(args: argparse.Namespace, settings: Settings) -> int:
    from aisec_worker.enforcement import CredentialPolicyError, CredentialVault

    key = settings.vault_key()
    if key is None:
        _out("CREDENTIAL_VAULT_KEY (or CREDENTIAL_VAULT_KEY_FILE) is not configured")
        return 2
    path = settings.credential_vault_path
    try:
        accounts = parse_accounts(json.loads(args.file.read_text(encoding="utf-8")))
    except (OSError, ValueError) as exc:  # pydantic errors are ValueErrors
        _out(f"cannot import {args.file}: {str(exc).splitlines()[0]}")
        return 2
    vault = (
        CredentialVault.load(path, key) if path.is_file() and not args.replace
        else CredentialVault(key)
    )  # fmt: skip
    try:
        for account in accounts:
            vault.add(account)  # type: ignore[arg-type]
    except CredentialPolicyError as exc:  # e.g. a profile already in the vault
        _out(f"nothing imported: {exc} (use --replace to start a new vault)")
        return 2
    vault.save(path)
    _out(f"imported {len(accounts)} account(s) into {path} (encrypted; profiles: "
         f"{', '.join(vault.profiles)})")  # fmt: skip
    return 0


def run(args: argparse.Namespace, settings: Settings) -> int:
    command = args.security_command
    if command == "selftest":
        return cmd_selftest(settings)
    if command == "status":
        return cmd_status(args, settings)
    if command == "verify-audit":
        return cmd_verify_audit(args, settings)
    if command == "add-account":
        return cmd_add_account(args, settings)
    if command == "import-accounts":
        return cmd_import_accounts(args, settings)
    from aisec_worker.enforcement import CredentialVault

    _out(CredentialVault.generate_key())
    return 0
