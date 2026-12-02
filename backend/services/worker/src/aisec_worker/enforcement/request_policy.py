"""RequestPolicy: the shape of every outgoing request, checked before it is sent.

Deterministic. The request must be an operation of the target's registered API
surface (the method and path template come from the deterministically parsed
OpenAPI document, never from an agent's inventory), use an allowed method, stay
inside the target's path prefixes and outside its excluded paths, and carry no
smuggling material:

* paths: no ``.``/``..`` segments, no ``//``, no backslashes, no ``;`` matrix
  parameters, no control characters, no encoded separators or dots
  (``%2f``, ``%5c``, ``%2e``), no double encoding (``%25``), and the
  normalised path must equal the path that is sent;
* headers: RFC 7230 token names, no CR/LF/NUL (header injection), and none of
  the routing/smuggling headers (``Host``, ``X-Forwarded-*``,
  ``Transfer-Encoding``, ``X-HTTP-Method-Override`` and others);
* query and body: bounded counts and sizes, bodies only on write methods, JSON
  or form encoded only.
"""

from __future__ import annotations

import posixpath
import re
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import unquote

from aisec_worker.enforcement.errors import RequestViolation
from aisec_worker.enforcement.targets import RegisteredTarget

ALWAYS_DENIED_METHODS = frozenset(
    {
        "TRACE",
        "TRACK",
        "CONNECT",
        "DEBUG",
        "PROPFIND",
        "PROPPATCH",
        "MKCOL",
        "COPY",
        "MOVE",
        "LOCK",
        "UNLOCK",
    }
)
KNOWN_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
BODY_METHODS = frozenset({"POST", "PUT", "PATCH"})
FORBIDDEN_HEADERS = frozenset(
    {
        "host", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade", "te",
        "trailer", "proxy-authorization", "proxy-connection", "forwarded", "x-forwarded-for",
        "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "x-forwarded-server",
        "x-forwarded-prefix", "x-real-ip", "x-client-ip", "x-remote-ip", "x-remote-addr",
        "x-originating-ip", "true-client-ip", "cf-connecting-ip", "x-cluster-client-ip", "x-host",
        "x-original-url", "x-rewrite-url", "x-original-host", "x-http-method-override",
        "x-http-method", "x-method-override", "expect",
    }
)  # fmt: skip
ALLOWED_CONTENT_TYPES = frozenset({"application/json", "application/x-www-form-urlencoded"})
_TOKEN = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~\-]{1,64}$")
_QUERY_NAME = re.compile(r"^[A-Za-z0-9_\-.\[\]]{1,100}$")
_PATH_CHARS = re.compile(r"^/[A-Za-z0-9\-._~!$&'()*+,;=:@/%]*$")
_PCT = re.compile(r"%(?![0-9A-Fa-f]{2})")
_TEMPLATE_PARAM = re.compile(r"\{([A-Za-z0-9_.\-]{1,64})\}")
MAX_PATH = 2048
MAX_QUERY_PARAMS = 30
MAX_HEADERS = 20
MAX_HEADER_VALUE = 2048
MAX_QUERY_VALUE = 2048


@dataclass(frozen=True)
class PlannedRequest:
    """A fully built request, before credentials are attached. Never built by an agent."""

    target_id: str
    method: str
    path_template: str
    path: str  # percent-encoded, as it will be sent
    query: tuple[tuple[str, str], ...] = ()
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes | None = None
    content_type: str | None = None
    auth_profile: str = "anonymous"


class ApiSurface:
    """Operations (method, path template) each target is allowed to receive.

    Built by code from the deterministic OpenAPI parser's digest of the registered
    specification. Agents' inventories never extend it.
    """

    def __init__(self) -> None:
        self._ops: dict[str, frozenset[tuple[str, str]]] = {}
        self._lock = threading.Lock()

    def register(self, target_id: str, operations: Iterable[tuple[str, str]]) -> None:
        ops = frozenset((m.upper(), p) for m, p in operations)
        for method, path in ops:
            if method not in KNOWN_METHODS or not path.startswith("/"):
                raise RequestViolation("REQ-SURFACE-INVALID", f"invalid operation {method} {path}")
        with self._lock:
            self._ops[target_id] = ops

    def operations(self, target_id: str) -> frozenset[tuple[str, str]]:
        with self._lock:
            ops = self._ops.get(target_id)
        if ops is None:
            raise RequestViolation(
                "REQ-NO-API-SURFACE", f"no registered API surface for {target_id}"
            )
        return ops

    @classmethod
    def from_digest(cls, target_id: str, digest: object) -> ApiSurface:
        surface = cls()
        surface.register(target_id, ((op.method, op.path) for op in digest.operations))  # type: ignore[attr-defined]
        return surface


class RequestPolicy:
    def __init__(self, surface: ApiSurface) -> None:
        self.surface = surface

    def check(self, target: RegisteredTarget, request: PlannedRequest) -> None:
        if request.target_id != target.target_id:
            raise RequestViolation("REQ-TARGET-MISMATCH", "request built for a different target")
        self._method(target, request.method)
        if (request.method, request.path_template) not in self.surface.operations(target.target_id):
            raise RequestViolation(
                "REQ-OPERATION-UNKNOWN",
                f"{request.method} {request.path_template} is not a registered API operation",
            )
        self._path(target, request.path, request.path_template)
        self._query(request.query)
        self._headers(request.headers)
        self._body(target, request)

    # -- checks ------------------------------------------------------------------------------

    @staticmethod
    def _method(target: RegisteredTarget, method: str) -> None:
        if (
            method != method.upper()
            or method in ALWAYS_DENIED_METHODS
            or method not in KNOWN_METHODS
        ):
            raise RequestViolation("REQ-METHOD-DENIED", f"method {method!r} is never allowed")
        if method not in target.allowed_methods:
            raise RequestViolation(
                "REQ-METHOD-NOT-ALLOWED", f"{method} is not allowed for {target.target_id}"
            )

    @classmethod
    def _path(cls, target: RegisteredTarget, path: str, template: str) -> None:
        cls.check_path(target, path)
        if not _matches_template(path, template):
            raise RequestViolation("REQ-PATH-TEMPLATE-MISMATCH", f"path does not match {template}")

    @staticmethod
    def check_path(target: RegisteredTarget, path: str) -> None:
        """Path rules without an API operation (e.g. for ZAP's passive observation traffic)."""
        if not path.startswith("/") or len(path) > MAX_PATH:
            raise RequestViolation(
                "REQ-PATH-INVALID", "path must be absolute and at most 2048 bytes"
            )
        if not path.isascii() or any(ord(c) < 33 or ord(c) == 127 for c in path):
            raise RequestViolation(
                "REQ-PATH-INVALID", "whitespace, control or non-ASCII characters in path"
            )
        if "\\" in path:
            raise RequestViolation("REQ-PATH-BACKSLASH", "backslashes are not allowed in paths")
        if "?" in path or "#" in path:
            raise RequestViolation("REQ-PATH-INVALID", "query or fragment inside the path")
        if not _PATH_CHARS.fullmatch(path) or _PCT.search(path):
            raise RequestViolation(
                "REQ-PATH-BAD-ENCODING", "invalid characters or percent-encoding in path"
            )
        if "//" in path:
            raise RequestViolation("REQ-PATH-EMPTY-SEGMENT", "empty path segments are not allowed")
        if ";" in path:
            raise RequestViolation("REQ-PATH-MATRIX", "';' path parameters are not allowed")
        segments = path.split("/")[1:]
        if any(s in (".", "..") for s in segments):
            raise RequestViolation("REQ-PATH-TRAVERSAL", "dot segments are not allowed in paths")
        lowered = path.lower()
        if "%25" in lowered:
            raise RequestViolation("REQ-PATH-DOUBLE-ENCODING", "double percent-encoding in path")
        if any(code in lowered for code in ("%2f", "%5c", "%2e", "%00", "%3b", "%3f", "%23")):
            raise RequestViolation(
                "REQ-PATH-ENCODED-SEPARATOR",
                "encoded separators, dots or NUL are not allowed in paths",
            )
        decoded = unquote(path)
        if posixpath.normpath(decoded) != decoded.rstrip("/") and decoded != "/":
            raise RequestViolation("REQ-PATH-TRAVERSAL", "path does not normalise to itself")
        if not any(_under(path, prefix) for prefix in target.path_prefixes):
            raise RequestViolation(
                "REQ-PATH-OUT-OF-SCOPE", "path is outside the target's allowed prefixes"
            )
        if any(_under(lowered, excluded.lower()) for excluded in target.excluded_paths):
            raise RequestViolation(
                "REQ-PATH-EXCLUDED", "path is explicitly excluded for this target"
            )

    @staticmethod
    def check_query(query: tuple[tuple[str, str], ...]) -> None:
        RequestPolicy._query(query)

    @staticmethod
    def _query(query: tuple[tuple[str, str], ...]) -> None:
        if len(query) > MAX_QUERY_PARAMS:
            raise RequestViolation(
                "REQ-QUERY-TOO-MANY", f"more than {MAX_QUERY_PARAMS} query parameters"
            )
        for name, value in query:
            if not _QUERY_NAME.fullmatch(name):
                raise RequestViolation(
                    "REQ-QUERY-NAME", f"invalid query parameter name {name[:40]!r}"
                )
            if len(value) > MAX_QUERY_VALUE or any(c in value for c in "\r\n\x00"):
                raise RequestViolation(
                    "REQ-QUERY-VALUE", f"invalid value for query parameter {name!r}"
                )

    @staticmethod
    def _headers(headers: tuple[tuple[str, str], ...]) -> None:
        if len(headers) > MAX_HEADERS:
            raise RequestViolation("REQ-HEADER-TOO-MANY", f"more than {MAX_HEADERS} headers")
        for name, value in headers:
            if not _TOKEN.fullmatch(name):
                raise RequestViolation("REQ-HEADER-NAME", f"invalid header name {name[:40]!r}")
            if any(c in value for c in "\r\n\x00") or any(ord(c) < 32 and c != "\t" for c in value):
                raise RequestViolation(
                    "REQ-HEADER-INJECTION", f"CR/LF or control characters in {name}"
                )
            if len(value) > MAX_HEADER_VALUE:
                raise RequestViolation("REQ-HEADER-TOO-LONG", f"header {name} is too long")
            low = name.lower()
            if low in FORBIDDEN_HEADERS or low.startswith(("proxy-", "x-forwarded-", "sec-")):
                raise RequestViolation("REQ-HEADER-FORBIDDEN", f"header {name!r} may never be set")

    @staticmethod
    def _body(target: RegisteredTarget, request: PlannedRequest) -> None:
        if request.body is None:
            return
        if request.method not in BODY_METHODS:
            raise RequestViolation(
                "REQ-BODY-NOT-ALLOWED", f"{request.method} requests carry no body"
            )
        if len(request.body) > target.max_request_body_bytes:
            raise RequestViolation(
                "REQ-BODY-TOO-LARGE", f"body exceeds {target.max_request_body_bytes} bytes"
            )
        if request.content_type not in ALLOWED_CONTENT_TYPES:
            raise RequestViolation(
                "REQ-CONTENT-TYPE", f"content type {request.content_type!r} is not allowed"
            )


def _under(path: str, prefix: str) -> bool:
    if prefix == "/":
        return True
    base = prefix.rstrip("/")
    return path == base or path.startswith(base + "/")


def _matches_template(path: str, template: str) -> bool:
    pattern = (
        "^"
        + "".join(
            "[^/]+" if part.startswith("{") else re.escape(part)
            for part in re.split(r"(\{[A-Za-z0-9_.\-]{1,64}\})", template)
            if part
        )
        + "$"
    )
    return re.fullmatch(pattern, path) is not None


def template_params(template: str) -> list[str]:
    return _TEMPLATE_PARAM.findall(template)
