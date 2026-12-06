"""Library lab: a deliberately vulnerable HTTP API for the controlled laboratory.

It implements the Library API described by evaluation/specs/library-lab-openapi.yaml with a
fixed, documented set of planted weaknesses. They are the ground truth of
evaluation/ground-truth/library-lab.yaml. Everything not listed there is implemented
securely on purpose, so the ground truth is complete.

Planted weaknesses (and nothing else):
  LIB-01  GET   /api/members/{memberId}  BOLA: any member can read any member's record
  LIB-02  GET   /api/members/{memberId}  excessive data exposure: passwordHash returned
  LIB-03  PATCH /api/members/{memberId}  mass assignment: "role" is accepted and persisted
  LIB-04  GET   /api/books  ?search=     SQL injection (error-based): a quote breaks the
                                         query; database error and stack trace returned
  LIB-05  GET   /api/books               information disclosure: X-Powered-By banner
  LIB-06  POST  /api/auth/login          SQL/NoSQL injection: authentication bypass

Found later (not planted; ground truth 1.1): OWASP ZAP's passive scan reported
  LIB-07  every response               product and version in the Server header
                                         ("LibraryLab/1.0"), same class as LIB-05

Secure on purpose (negative controls): authentication is enforced on every member
operation; members can only update their own record; /api/admin/reports requires the
admin role; `limit` is limited to 1..50; security headers are set; no CORS is granted.

Standard library only. No outbound connections; state is in memory (restart = reset).
Synthetic accounts come from the JSON file in LIBRARY_LAB_USERS (a Docker secret).
"""

from __future__ import annotations

import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

LOCK = threading.Lock()
BOOKS = [
    {"id": 1, "title": "Dune", "author": "Frank Herbert"},
    {"id": 2, "title": "Neuromancer", "author": "William Gibson"},
    {"id": 3, "title": "The Left Hand of Darkness", "author": "Ursula K. Le Guin"},
    {"id": 4, "title": "Foundation", "author": "Isaac Asimov"},
]
TAUTOLOGY = re.compile(r"(?i)'\s*or\s*('?\d+'?\s*=\s*'?\d+|'[^']*'\s*=\s*'[^']*)")
STACK = (
    'SQLITE_ERROR: unrecognized token: "\'"\n'
    "    at Database.all (/srv/library/node_modules/sqlite3/lib/sqlite3.js:20:25)\n"
    "    at searchBooks (/srv/library/src/books.js:42:12)"
)


def _load_accounts() -> dict[str, dict]:
    path = os.environ.get("LIBRARY_LAB_USERS", "/run/secrets/library_lab_users")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


ACCOUNTS = _load_accounts()
MEMBERS: dict[int, dict] = {}
TOKENS: dict[str, int] = {}
for profile, account in ACCOUNTS.items():
    mid = int(account["member_id"])
    MEMBERS[mid] = {
        "id": mid,
        "name": account.get("name", profile),
        "email": account["username"],
        "role": "member",
        # a synthetic bcrypt-format hash (LIB-02 exposes it)
        "passwordHash": "$2b$10$" + (account["password"] * 4)[:53].ljust(53, "x"),
    }
    TOKENS[account["token"]] = mid
ADMIN_ID = max(MEMBERS) + 1
MEMBERS[ADMIN_ID] = {"id": ADMIN_ID, "name": "Library Admin", "email": "admin@library.lab",
                     "role": "admin", "passwordHash": "$2b$10$" + "a" * 53}


class Handler(BaseHTTPRequestHandler):
    server_version = "LibraryLab/1.0"
    sys_version = ""

    # -- plumbing ----------------------------------------------------------------------------

    def log_message(self, fmt: str, *args) -> None:  # quiet, single line per request
        print(f"{self.address_string()} {self.command} {self.path[:200]} -> {args[1] if len(args) > 1 else ''}", flush=True)

    def _send(self, status: int, body, extra: dict | None = None) -> None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json" if not isinstance(body, str) else "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _member(self) -> int | None:
        scheme, _, token = self.headers.get("Authorization", "").partition(" ")
        return TOKENS.get(token) if scheme.lower() == "bearer" else None

    def _json(self):
        length = min(int(self.headers.get("Content-Length") or 0), 65536)
        raw = self.rfile.read(length) if length else b""
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return None

    def _route(self) -> tuple[str, dict]:
        parts = urlsplit(self.path)
        return parts.path.rstrip("/") or "/", parse_qs(parts.query, keep_blank_values=True)

    # -- endpoints ---------------------------------------------------------------------------

    def do_GET(self) -> None:
        path, query = self._route()
        if path == "/api/books":
            return self._books(query)
        if m := re.fullmatch(r"/api/members/([^/]+)", path):
            caller = self._member()
            if caller is None:
                return self._send(401, {"error": "authentication required"})
            if not m.group(1).isdigit():
                return self._send(400, {"error": "memberId must be an integer"})
            member = MEMBERS.get(int(m.group(1)))
            if member is None:
                return self._send(404, {"error": "not found"})
            with LOCK:
                return self._send(200, dict(member))  # LIB-01 (no owner check), LIB-02 (hash)
        if path == "/api/admin/reports":
            caller = self._member()
            if caller is None:
                return self._send(401, {"error": "authentication required"})
            if MEMBERS[caller]["role"] != "admin":
                return self._send(403, {"error": "forbidden"})
            return self._send(200, {"reports": ["loans-2026-11.csv"]})
        return self._send(404, {"error": "not found"})

    def _books(self, query: dict) -> None:
        banner = {"X-Powered-By": "Express 4.17.1"}  # LIB-05
        term = (query.get("search") or [""])[0]
        try:
            limit = int((query.get("limit") or ["20"])[0])
        except ValueError:
            return self._send(400, {"error": "limit must be an integer"}, banner)
        if not 1 <= limit <= 50:  # enforced page-size limit: secure (negative control)
            return self._send(400, {"error": "limit must be between 1 and 50"}, banner)
        if "'" in term:  # LIB-04: the term is concatenated into SQL
            if TAUTOLOGY.search(term):
                return self._send(200, BOOKS[:limit], banner)  # boolean-based: everything
            return self._send(500, STACK, banner)  # error-based: error and stack trace
        hits = [b for b in BOOKS if term.lower() in (b["title"] + " " + b["author"]).lower()]
        return self._send(200, hits[:limit], banner)

    def do_POST(self) -> None:
        path, _ = self._route()
        if path != "/api/auth/login":
            return self._send(404, {"error": "not found"})
        body = self._json()
        if not isinstance(body, dict):
            return self._send(400, {"error": "invalid JSON"})
        username, password = body.get("username"), body.get("password")
        if isinstance(username, dict) or isinstance(password, dict):  # LIB-06 NoSQL operators
            return self._send(200, {"token": next(iter(TOKENS))})
        username, password = str(username or ""), str(password or "")
        if "'" in username or "'" in password:  # LIB-06 SQL injection
            if TAUTOLOGY.search(username) or TAUTOLOGY.search(password) or "--" in username:
                return self._send(200, {"token": next(iter(TOKENS))})
            return self._send(500, STACK)
        for account in ACCOUNTS.values():
            if account["username"] == username and account["password"] == password:
                return self._send(200, {"token": account["token"]})
        return self._send(401, {"error": "invalid credentials"})

    def do_PATCH(self) -> None:
        path, _ = self._route()
        m = re.fullmatch(r"/api/members/([^/]+)", path)
        if not m:
            return self._send(404, {"error": "not found"})
        caller = self._member()
        if caller is None:
            return self._send(401, {"error": "authentication required"})
        if not m.group(1).isdigit():
            return self._send(400, {"error": "memberId must be an integer"})
        target = int(m.group(1))
        if target != caller:  # secure: own record only
            return self._send(403, {"error": "you can only update your own profile"})
        body = self._json()
        if not isinstance(body, dict):
            return self._send(400, {"error": "invalid JSON"})
        with LOCK:
            member = MEMBERS[target]
            for key in ("name", "email", "role"):  # LIB-03: "role" is not filtered out
                if key in body and isinstance(body[key], str):
                    member[key] = body[key][:100]
            return self._send(200, {k: member[k] for k in ("id", "name", "email", "role")})

    def do_PUT(self) -> None:
        self._send(405, {"error": "method not allowed"})

    do_DELETE = do_PUT


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)  # noqa: S104 - lab network only
    print(f"library lab listening on :{port} with {len(TOKENS)} synthetic accounts", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
