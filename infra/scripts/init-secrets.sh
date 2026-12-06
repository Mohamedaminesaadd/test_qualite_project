#!/usr/bin/env bash
# Create the lab secrets (once). Existing files are kept.
#   infra/secrets/zap_api_key.txt        ZAP API key
#   infra/secrets/api_token.txt          bearer token of the FastAPI backend
#   infra/secrets/postgres_password.txt  PostgreSQL password
#   infra/secrets/library_lab_users.json synthetic accounts of the Library lab app
#   infra/secrets/credential_vault_key.txt Fernet key of the worker's credential vault
#                                        (used only by compose.lab-execution.yml)
# The directory is 0700 (other host users cannot read it). Files are 0644 because the
# containers read them as their own non-root users (zap, uid 10001, postgres, nobody).
set -euo pipefail
dir="$(cd "$(dirname "$0")/.." && pwd)/secrets"
mkdir -p "$dir"
chmod 700 "$dir"
for name in zap_api_key api_token postgres_password; do
    file="$dir/$name.txt"
    if [[ -s "$file" ]]; then
        echo "kept    $file"
    else
        python3 -c 'import secrets; print(secrets.token_urlsafe(32))' > "$file"
        echo "created $file"
    fi
    chmod 644 "$file"
done
users="$dir/library_lab_users.json"
if [[ -s "$users" ]]; then
    echo "kept    $users"
else
    python3 - "$users" <<'PY'
import json, secrets, sys
accounts = {
    profile: {"username": f"member{n}@library.lab", "name": name, "member_id": n,
              "password": secrets.token_urlsafe(12), "token": "lib_" + secrets.token_urlsafe(24)}
    for profile, n, name in (("user_a", 1, "Alice Synthetic"), ("user_b", 2, "Bob Synthetic"))
}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(accounts, fh, indent=2)
PY
    echo "created $users"
fi
chmod 644 "$users"

vault_key="$dir/credential_vault_key.txt"
if [[ -s "$vault_key" ]]; then
    echo "kept    $vault_key"
else
    python3 -c 'import base64, os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())' \
        > "$vault_key"
    echo "created $vault_key"
fi
chmod 644 "$vault_key"
