"""Deterministic, hostile-input-safe OpenAPI 3.x parser.

An imported API description is untrusted input. It may be malformed, huge,
deeply recursive, contain YAML alias bombs, point ``$ref`` at remote URLs, or
carry prompt-injection text in its descriptions. This parser:

* enforces a byte limit, parses YAML only with ``yaml.safe_load`` (no object
  construction), and walks the document under a node budget and a depth limit,
  so alias bombs and cycles cannot exhaust CPU or memory;
* resolves only local ``#/...`` references and **never fetches** external ones
  (they are dropped with a warning; no network or file access happens);
* drops ``servers``: agents never see hosts or URLs;
* sanitises and truncates every free-text field and flags text that looks
  like prompt injection, without ever relying on that flag for safety;
* emits facts (methods, paths, parameters, effective security) that the Recon
  agent's guardrail later checks the agent's output against.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from typing import Any

import yaml

from aisec_worker.agents.untrusted import looks_like_prompt_injection, sanitize_text
from aisec_worker.contracts.recon import (
    DigestField,
    DigestOperation,
    DigestParameter,
    DigestSecurityScheme,
    OpenAPIDigest,
)
from aisec_worker.errors import UntrustedInputError

HTTP_METHODS = ("get", "put", "post", "delete", "patch", "head", "options")
_PATH_RE = re.compile(r"^/[A-Za-z0-9_\-./{}~%:]*$")
_IDENT_RE = re.compile(r"[^A-Za-z0-9_.\-]")
_TYPES = {"string", "integer", "number", "boolean", "object", "array"}

MAX_OPERATIONS = 300
MAX_DEPTH = 32
NODE_BUDGET = 250_000
MAX_FIELDS = 40


class _Budget:
    def __init__(self, limit: int) -> None:
        self.left = limit

    def spend(self, n: int = 1) -> None:
        self.left -= n
        if self.left < 0:
            raise UntrustedInputError(
                "API description is too complex to process safely (node budget exceeded)",
                hint="Possible YAML alias bomb or pathological nesting.",
            )


class _Parser:
    def __init__(self, root: dict[str, Any]) -> None:
        self.root = root
        self.budget = _Budget(NODE_BUDGET)
        self.warnings: list[str] = []
        self._warned: set[str] = set()

    # -- helpers ---------------------------------------------------------------------------

    def warn(self, message: str) -> None:
        if message not in self._warned and len(self.warnings) < 50:
            self._warned.add(message)
            self.warnings.append(message)

    def text(self, value: Any, max_len: int, where: str) -> str | None:
        if value is None or isinstance(value, dict | list):
            return None
        cleaned = sanitize_text(value, max_len)
        if cleaned and looks_like_prompt_injection(cleaned):
            self.warn(f"possible prompt-injection text in {where} (treated as data)")
        return cleaned or None

    def resolve(self, node: Any, stack: tuple[str, ...] = ()) -> Any:
        """Follow local $refs; external refs are never fetched."""
        self.budget.spend()
        hops = 0
        while isinstance(node, dict) and "$ref" in node:
            ref = node.get("$ref")
            hops += 1
            if not isinstance(ref, str) or hops > MAX_DEPTH:
                self.warn("invalid or too deeply chained $ref ignored")
                return {}
            if not ref.startswith("#/"):
                self.warn("external $ref ignored (never fetched)")
                return {}
            if ref in stack:
                return {}  # cycle
            stack = (*stack, ref)
            node = self._pointer(ref)
        return node

    def _pointer(self, ref: str) -> Any:
        current: Any = self.root
        for raw_part in ref[2:].split("/"):
            part = raw_part.replace("~1", "/").replace("~0", "~")
            self.budget.spend()
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                self.warn("unresolvable local $ref ignored")
                return {}
        return current

    def schema_type(self, schema: Any, depth: int = 0) -> str:
        schema = self.resolve(schema)
        if (
            not isinstance(schema, dict) or depth > MAX_DEPTH
        ):  # YAML anchors can be self-referential
            return "unknown"
        kind = schema.get("type")
        if isinstance(kind, list):  # OpenAPI 3.1: ["string", "null"]
            kind = next((k for k in kind if k != "null"), None)
        if kind in _TYPES:
            return str(kind)
        if "properties" in schema:
            return "object"
        for combiner in ("allOf", "oneOf", "anyOf"):
            options = schema.get(combiner)
            if isinstance(options, list) and options:
                return self.schema_type(options[0], depth + 1)
        return "unknown"

    def fields(self, schema: Any, prefix: str = "", depth: int = 0) -> Iterator[DigestField]:
        schema = self.resolve(schema)
        if not isinstance(schema, dict) or depth > 2:
            return
        if schema.get("type") == "array" or "items" in schema:
            yield from self.fields(
                schema.get("items"), f"{prefix}[]" if prefix else "[]", depth + 1
            )
            return
        properties: dict[str, Any] = {}
        for part in schema.get("allOf") or []:
            part = self.resolve(part)
            if isinstance(part, dict) and isinstance(part.get("properties"), dict):
                properties.update(part["properties"])
        if isinstance(schema.get("properties"), dict):
            properties.update(schema["properties"])
        if not properties:
            for combiner in ("oneOf", "anyOf"):
                options = schema.get(combiner)
                if isinstance(options, list) and options:
                    yield from self.fields(options[0], prefix, depth)
                    return
        for name, sub in list(properties.items())[:MAX_FIELDS]:
            self.budget.spend()
            clean = _IDENT_RE.sub("", str(name))[:60]
            if not clean:
                continue
            full = f"{prefix}.{clean}" if prefix else clean
            kind = self.schema_type(sub)
            yield DigestField(name=full[:120], schema_type=kind)  # type: ignore[arg-type]
            if kind in ("object", "array"):
                yield from self.fields(sub, full, depth + 1)

    def bounded_fields(self, schema: Any) -> list[DigestField]:
        out: list[DigestField] = []
        for f in self.fields(schema):
            if len(out) >= MAX_FIELDS:
                self.warn("schema field list truncated")
                break
            out.append(f)
        return out

    # -- sections --------------------------------------------------------------------------

    def security_schemes(self) -> list[DigestSecurityScheme]:
        components = self.resolve(self.root.get("components") or {})
        schemes = self.resolve((components or {}).get("securitySchemes") or {})
        result: list[DigestSecurityScheme] = []
        if not isinstance(schemes, dict):
            return result
        for name, raw in list(schemes.items())[:20]:
            spec = self.resolve(raw)
            if not isinstance(spec, dict):
                continue
            kind = spec.get("type")
            kind = (
                kind
                if kind in ("http", "apiKey", "oauth2", "openIdConnect", "mutualTLS")
                else "unknown"
            )
            location = spec.get("in") if spec.get("in") in ("header", "query", "cookie") else None
            result.append(
                DigestSecurityScheme(
                    name=sanitize_text(name, 100),
                    type=kind,
                    scheme=sanitize_text(spec["scheme"], 30) if spec.get("scheme") else None,
                    location=location,
                    param_name=sanitize_text(spec["name"], 100) if spec.get("name") else None,
                )
            )
        return result

    @staticmethod
    def requirement_names(requirements: Any) -> list[str] | None:
        """Scheme names from a security requirement list; [] if anonymous access is allowed."""
        if not isinstance(requirements, list):
            return None
        names: list[str] = []
        for requirement in requirements:
            if not isinstance(requirement, dict):
                continue
            if not requirement:  # `{}` = authentication optional -> anonymous access allowed
                return []
            names.extend(sanitize_text(k, 100) for k in requirement)
        return sorted(set(names))

    def parameters(self, *lists: Any) -> list[DigestParameter]:
        merged: dict[tuple[str, str], DigestParameter] = {}
        for plist in lists:
            for raw in plist if isinstance(plist, list) else []:
                param = self.resolve(raw)
                if not isinstance(param, dict):
                    continue
                location = param.get("in")
                name = param.get("name")
                if location not in ("path", "query", "header", "cookie") or not name:
                    continue
                clean_name = sanitize_text(name, 100)
                merged[(clean_name, location)] = DigestParameter(
                    name=clean_name,
                    location=location,
                    required=bool(param.get("required")) or location == "path",
                    schema_type=self.schema_type(param.get("schema")),  # type: ignore[arg-type]
                    description=self.text(param.get("description"), 200, f"parameter {clean_name}"),
                )
        return list(merged.values())[:40]

    def operations(self, global_security: list[str] | None) -> list[DigestOperation]:
        paths = self.resolve(self.root.get("paths") or {})
        if not isinstance(paths, dict):
            raise UntrustedInputError("'paths' must be a mapping")
        ops: list[DigestOperation] = []
        for raw_path, raw_item in paths.items():
            path = str(raw_path)
            if len(path) > 300 or not _PATH_RE.fullmatch(path):
                self.warn("path with unsupported characters skipped")
                continue
            item = self.resolve(raw_item)
            if not isinstance(item, dict):
                continue
            for method in HTTP_METHODS:
                op = self.resolve(item.get(method))
                if not isinstance(op, dict):
                    continue
                if len(ops) >= MAX_OPERATIONS:
                    self.warn(f"more than {MAX_OPERATIONS} operations; remainder ignored")
                    return ops
                ops.append(self.operation(len(ops) + 1, method, path, item, op, global_security))
        return ops

    def operation(
        self,
        index: int,
        method: str,
        path: str,
        item: dict[str, Any],
        op: dict[str, Any],
        global_security: list[str] | None,
    ) -> DigestOperation:
        ref = f"E{index:02d}"
        body = self.resolve(op.get("requestBody") or {})
        content = self.resolve(body.get("content") or {}) if isinstance(body, dict) else {}
        content = content if isinstance(content, dict) else {}
        media = content.get("application/json") or next(iter(content.values()), {})
        media = self.resolve(media) if media else {}

        responses = self.resolve(op.get("responses") or {})
        responses = responses if isinstance(responses, dict) else {}
        entries = list(responses.items())[:15]  # YAML may give int keys (200) or "2XX"
        codes = [sanitize_text(code, 5) for code, _ in entries]
        response_fields: list[DigestField] = []
        for code, raw_resp in entries:
            if str(code).startswith("2"):
                resp = self.resolve(raw_resp)
                resp_content = (
                    self.resolve(resp.get("content") or {}) if isinstance(resp, dict) else {}
                )
                if isinstance(resp_content, dict) and resp_content:
                    first = resp_content.get("application/json") or next(
                        iter(resp_content.values())
                    )
                    first = self.resolve(first)
                    if isinstance(first, dict):
                        response_fields = self.bounded_fields(first.get("schema"))
                break

        op_security = self.requirement_names(op.get("security"))
        if op_security is not None:
            security, source = op_security, "operation"
        elif global_security is not None:
            security, source = global_security, "global"
        else:
            security, source = [], "none"

        summary = self.text(op.get("summary") or op.get("description"), 300, f"{ref} summary")
        operation_id = op.get("operationId")
        return DigestOperation(
            ref=ref,
            method=method.upper(),  # type: ignore[arg-type]
            path=path,
            operation_id=_IDENT_RE.sub("", str(operation_id))[:100] if operation_id else None,
            summary=summary,
            tags=[sanitize_text(t, 50) for t in (op.get("tags") or [])[:5] if isinstance(t, str)],
            parameters=self.parameters(item.get("parameters"), op.get("parameters")),
            request_content_types=[sanitize_text(c, 60) for c in list(content)[:5]],
            request_fields=self.bounded_fields(
                media.get("schema") if isinstance(media, dict) else None
            ),
            response_codes=codes,
            response_fields=response_fields,
            security=security,
            security_source=source,  # type: ignore[arg-type]
        )


def _load(raw: bytes) -> Any:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UntrustedInputError("API description is not valid UTF-8") from exc
    stripped = text.lstrip()
    try:
        if stripped.startswith("{"):
            return json.loads(text)
        return yaml.safe_load(text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise UntrustedInputError(
            f"API description is not valid JSON/YAML: {type(exc).__name__}"
        ) from exc
    except RecursionError as exc:
        raise UntrustedInputError("API description is nested too deeply") from exc


def parse_openapi(raw: bytes | str, *, max_bytes: int = 2_000_000) -> OpenAPIDigest:
    """Parse an untrusted OpenAPI 3.x description into a bounded, sanitised digest."""
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(data) > max_bytes:
        raise UntrustedInputError(
            f"API description is {len(data)} bytes; the limit is {max_bytes}",
            hint="Raise OPENAPI_MAX_BYTES only for descriptions you trust to be benign.",
        )
    root = _load(data)
    if not isinstance(root, dict):
        raise UntrustedInputError("API description must be a mapping at the top level")
    version = str(root.get("openapi", ""))
    if not version.startswith("3."):
        if "swagger" in root:
            raise UntrustedInputError(
                "Swagger 2.0 is not supported", hint="Convert the description to OpenAPI 3.x."
            )
        raise UntrustedInputError("Not an OpenAPI 3.x description (missing 'openapi: 3.x')")

    parser = _Parser(root)
    info = parser.resolve(root.get("info") or {})
    info = info if isinstance(info, dict) else {}
    servers = root.get("servers")
    global_security = parser.requirement_names(root.get("security"))
    schemes = parser.security_schemes()
    operations = parser.operations(global_security)
    if not operations:
        raise UntrustedInputError("API description contains no operations")

    return OpenAPIDigest(
        title=parser.text(info.get("title"), 200, "info.title") or "untitled API",
        api_version=sanitize_text(info.get("version", "unknown"), 50) or "unknown",
        openapi_version=sanitize_text(version, 20),
        security_schemes=schemes,
        operations=operations,
        servers_ignored=len(servers) if isinstance(servers, list) else 0,
        warnings=parser.warnings,
        source_sha256=hashlib.sha256(data).hexdigest(),
    )
