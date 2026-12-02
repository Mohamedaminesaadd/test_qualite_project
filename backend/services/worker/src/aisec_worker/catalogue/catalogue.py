"""Loading the safe testing catalogue and checking test cases against it (deterministic).

The catalogue is the authority on what a test may do. ``check`` never consults
an LLM, and a test it rejects is never shown to the Payload Validator agent.
Loading fails closed: a missing, invalid or tampered catalogue raises
``CatalogueError``, and nothing can be approved.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from pathlib import Path

import yaml
from pydantic import ValidationError

from aisec_worker.catalogue.model import CatalogueDocument, CatalogueTechnique
from aisec_worker.contracts.recon import InventoryEndpoint
from aisec_worker.contracts.test_plan import TechniqueView, TestCaseSpec
from aisec_worker.contracts.validation import CatalogueDecision
from aisec_worker.errors import CatalogueError

CATALOGUE_RELATIVE_PATH = Path("policies") / "safe-testing-catalogue.yaml"

_PLACEHOLDER = re.compile(r"\{\{\s*([A-Z_]+)(?::([a-z0-9_]+))?\s*\}\}")
_URL_LIKE = [
    re.compile(r"(?i)\b[a-z][a-z0-9+.\-]{1,15}://"),  # any scheme://
    re.compile(r"(?<![\w/.])//[A-Za-z0-9\-]+\.[A-Za-z]"),  # scheme-relative //host.tld
    re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),  # IPv4 literal
    re.compile(r"\[[0-9A-Fa-f:]{2,}\]"),  # bracketed IPv6
    re.compile(r"(?i)\b(localhost|metadata\.google\.internal)\b"),
]
_SLEEP = re.compile(
    r"(?i)(?:sleep|pg_sleep|benchmark|waitfor\s+delay)\s*\(?\s*'?\s*(\d+(?:\.\d+)?)"
)


def find_catalogue(start_dirs: Iterable[Path]) -> Path | None:
    for start in start_dirs:
        for directory in (start, *start.parents):
            candidate = directory / CATALOGUE_RELATIVE_PATH
            if candidate.is_file():
                return candidate
    return None


class SafeTestingCatalogue:
    """Read-only view of a validated catalogue document plus the deterministic checks."""

    def __init__(self, document: CatalogueDocument, *, sha256: str, source: str) -> None:
        self._doc = document
        self.sha256 = sha256
        self.source = source
        self._by_id = {t.id: t for t in document.techniques}

    # -- metadata ----------------------------------------------------------------------------

    @property
    def id(self) -> str:
        return self._doc.catalogue.id

    @property
    def version(self) -> str:
        return self._doc.catalogue.version

    @property
    def rules(self):  # type: ignore[no-untyped-def]
        return self._doc.rules

    def technique(self, technique_id: str) -> CatalogueTechnique | None:
        return self._by_id.get(technique_id)

    def views(self, technique_ids: Iterable[str] | None = None) -> list[TechniqueView]:
        wanted = set(technique_ids) if technique_ids is not None else None
        return [
            TechniqueView(
                id=t.id,
                category=t.category,
                name=t.name,
                description=t.description,
                methods=list(t.methods),
                detectors=list(t.detectors),
                requires_two_user_profiles=t.requires_two_user_profiles,
                allows_new_body_fields=t.allows_new_body_fields,
                allows_headers=t.allows_headers,
                payloads={p.id: p.value for p in t.payloads},
            )
            for t in self._doc.techniques
            if t.enabled and not t.destructive and (wanted is None or t.id in wanted)
        ]

    # -- deterministic check -----------------------------------------------------------------

    def check(
        self, test: TestCaseSpec, endpoint: InventoryEndpoint | None, auth_profiles: Iterable[str]
    ) -> CatalogueDecision:
        violations = self.violations(test, endpoint, auth_profiles)
        return CatalogueDecision(
            test_ref=test.ref,
            allowed=not violations,
            rule_ids=sorted({rule for rule, _ in violations}),
            reasons=[reason for _, reason in violations],
        )

    def violations(
        self, test: TestCaseSpec, endpoint: InventoryEndpoint | None, auth_profiles: Iterable[str]
    ) -> list[tuple[str, str]]:
        """Ordered (rule_id, reason) pairs; empty means the test is allowed."""
        violations: list[tuple[str, str]] = []

        def deny(rule: str, reason: str) -> None:
            violations.append((rule, reason))

        profiles = set(auth_profiles)
        technique = self.technique(test.technique_id)
        if endpoint is None:
            deny("CAT-ENDPOINT-UNKNOWN", f"endpoint {test.endpoint_ref} is not in the inventory")
        if technique is None:
            deny("CAT-TECH-UNKNOWN", f"technique {test.technique_id!r} is not in the catalogue")
        elif not technique.enabled:
            deny("CAT-TECH-DISABLED", f"technique {technique.id} is disabled")
        elif technique.destructive:
            deny("CAT-TECH-DESTRUCTIVE", f"technique {technique.id} is destructive")

        if technique is not None and endpoint is not None:
            self._check_technique_fit(test, technique, endpoint, profiles, deny)
            self._check_mutations(test, technique, endpoint, profiles, deny)
        if test.auth_profile not in profiles:
            deny("CAT-PROFILE-UNKNOWN", f"auth profile {test.auth_profile!r} does not exist")
        return violations

    def _check_technique_fit(self, test, technique, endpoint, profiles, deny) -> None:  # type: ignore[no-untyped-def]
        if test.category != technique.category:
            deny("CAT-CATEGORY-MISMATCH", f"{technique.id} belongs to {technique.category.code}")
        if endpoint.method not in technique.methods:
            deny("CAT-METHOD-NOT-ALLOWED", f"{technique.id} is not allowed for {endpoint.method}")
        extra = sorted(set(test.detectors) - set(technique.detectors))
        if extra:
            deny(
                "CAT-DETECTOR-NOT-ALLOWED", f"detectors {extra} are not allowed for {technique.id}"
            )
        if technique.required_auth_profile and test.auth_profile != technique.required_auth_profile:
            deny(
                "CAT-PROFILE-REQUIRED",
                f"{technique.id} must use profile {technique.required_auth_profile!r}",
            )
        users = {p for p in profiles if p != "anonymous"}
        if technique.requires_two_user_profiles and len(users) < 2:
            deny("CAT-REQUIRES-TWO-USERS", f"{technique.id} needs two distinct user profiles")

    def _check_mutations(self, test, technique, endpoint, profiles, deny) -> None:  # type: ignore[no-untyped-def]
        rules = self._doc.rules
        if len(test.mutations) > rules.max_mutations:
            deny("CAT-MUTATION-COUNT", f"at most {rules.max_mutations} mutations are allowed")
        params = {(p.name, p.location) for p in endpoint.parameters}
        body_fields = {f.name.split(".", 1)[0].removesuffix("[]") for f in endpoint.request_fields}
        values: list[str] = []
        for m in test.mutations:
            if (m.value is None) == (m.payload_ref is None):
                deny(
                    "CAT-MUTATION-SHAPE",
                    f"mutation {m.name!r} needs exactly one of value/payload_ref",
                )
                continue
            if m.payload_ref is not None:
                payload = technique.payload(m.payload_ref)
                if payload is None:
                    deny(
                        "CAT-PAYLOAD-UNKNOWN",
                        f"payload {m.payload_ref!r} is not defined for {technique.id}",
                    )
                    continue
                values.append(payload.value)
            else:
                values.append(m.value or "")

            if m.location in ("path", "query") and (m.name, m.location) not in params:
                deny("CAT-PARAM-UNKNOWN", f"{m.location} parameter {m.name!r} does not exist")
            elif m.location == "header":
                if not technique.allows_headers:
                    deny("CAT-HEADER-NOT-ALLOWED", f"{technique.id} may not set headers")
                elif m.name.lower() in rules.forbidden_headers:
                    deny("CAT-HEADER-FORBIDDEN", f"header {m.name!r} may never be set")
            elif m.location == "body":
                top = m.name.split(".", 1)[0]
                if top not in body_fields and not technique.allows_new_body_fields:
                    deny("CAT-FIELD-UNKNOWN", f"body field {m.name!r} is not part of the request")

        found_placeholders = self._check_values(values, test, profiles, deny)
        need = technique.requires_placeholder
        if need and need not in found_placeholders:
            deny(
                "CAT-PLACEHOLDER-REQUIRED",
                f"{technique.id} requires the {{{{{need}}}}} placeholder",
            )

    def _check_values(self, values, test, profiles, deny) -> set[str]:  # type: ignore[no-untyped-def]
        rules = self._doc.rules
        found: set[str] = set()
        for value in values:
            if len(value.encode("utf-8")) > rules.max_value_bytes:
                deny("CAT-VALUE-TOO-LONG", f"value exceeds {rules.max_value_bytes} bytes")
            for match in _PLACEHOLDER.finditer(value):
                name, arg = match.group(1), match.group(2)
                if name not in rules.allowed_placeholders:
                    deny("CAT-PLACEHOLDER-UNKNOWN", f"placeholder {name!r} is not allowed")
                    continue
                found.add(name)
                if name == "OBJECT_ID_OF" and (arg not in profiles or arg == test.auth_profile):
                    deny(
                        "CAT-PLACEHOLDER-PROFILE", "OBJECT_ID_OF must name another existing profile"
                    )
            stripped = _PLACEHOLDER.sub("", value)
            if "{{" in stripped or "}}" in stripped:
                deny("CAT-PLACEHOLDER-MALFORMED", "malformed placeholder")
            if any(p.search(stripped) for p in _URL_LIKE):
                deny(
                    "CAT-URL-NOT-ALLOWED",
                    "URLs, hosts and IPs are not allowed (use {{CANARY_URL}})",
                )
            for pattern in rules.denied_patterns:
                if pattern.regex.search(value):
                    deny(pattern.id, pattern.description)
            for seconds in _SLEEP.findall(value):
                if float(seconds) > rules.max_sleep_seconds:
                    deny(
                        "CAT-TIME-BOUND",
                        f"time delays above {rules.max_sleep_seconds}s are not allowed",
                    )
        return found


def content_sha256(test: TestCaseSpec) -> str:
    canonical = json.dumps(test.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load_catalogue(
    path: Path | None = None,
    *,
    expected_sha256: str | None = None,
    search_from: Iterable[Path] = (),
) -> SafeTestingCatalogue:
    resolved = path or find_catalogue([*search_from, Path.cwd(), Path(__file__).resolve().parent])
    if resolved is None or not resolved.is_file():
        raise CatalogueError(
            f"Safe testing catalogue not found ({resolved or CATALOGUE_RELATIVE_PATH})"
        )
    data = resolved.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if expected_sha256 and digest != expected_sha256:
        raise CatalogueError(
            f"Safe testing catalogue content hash {digest[:12]}… does not match the pinned "
            f"SAFE_CATALOGUE_SHA256 {expected_sha256[:12]}…"
        )
    try:
        document = CatalogueDocument.model_validate(yaml.safe_load(data))
    except (yaml.YAMLError, ValidationError, TypeError) as exc:
        raise CatalogueError(f"Safe testing catalogue is invalid: {exc}") from exc
    return SafeTestingCatalogue(document, sha256=digest, source=str(resolved))
