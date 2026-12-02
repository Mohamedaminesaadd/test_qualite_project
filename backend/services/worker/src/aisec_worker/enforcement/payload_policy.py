"""PayloadPolicy: only allowlisted, non-destructive test templates are ever sent.

Ordinary deterministic Python. It does not consult an LLM, and nothing an agent
outputs can change its rules. A test's mutation values may come from exactly
three sources:

* ``payload_ref``: a template from the reviewed safe testing catalogue, and it
  must belong to the test's technique;
* a value made only of placeholders (``{{MARKER}}``, ``{{CANARY_URL}}``,
  ``{{OBJECT_ID_OF:user_b}}``), resolved here by code;
* a plain identifier-like literal (letters, digits, ``_ - . : @``; at most 128
  characters, no ``..``), such as ``42`` or ``alice``.

Anything else is an arbitrary payload written by an LLM and is rejected
(``PAY-LLM-FREEFORM``). Every value, including catalogue templates, is then
matched against built-in rule families that the catalogue cannot switch off:
destructive operations, data extraction, persistence, command execution,
XXE, deserialisation, template/code evaluation, unbounded time delays and
foreign URLs/hosts. The catalogue's own ``denied_patterns`` apply as well.

Every rejection is logged (structlog) and written to the audit log.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

import structlog

from aisec_worker.catalogue import SafeTestingCatalogue
from aisec_worker.contracts.test_plan import TestCaseSpec
from aisec_worker.enforcement.audit import AuditLogger
from aisec_worker.enforcement.errors import PayloadViolation

log = structlog.get_logger("aisec.enforcement.payload")

PLACEHOLDER = re.compile(r"\{\{\s*([A-Z_]+)(?::([a-z0-9_]+))?\s*\}\}")
_NEUTRAL = "AISECPLACEHOLDER"
_SAFE_LITERAL = re.compile(r"^[A-Za-z0-9_\-.:@]{0,128}$")
HARD_MAX_SLEEP_SECONDS = 5
HARD_MAX_VALUE_BYTES = 2048
# Harmless files a traversal probe may name. Anything else is a data-extraction attempt.
TRAVERSAL_TARGETS = frozenset({"etc/hostname"})
_TRAVERSAL = re.compile(r"(?i)(\.\.[/\\]|%2e%2e|%252e|\.\.%2f|\.\.%5c)")


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


# (rule id, family, pattern). Built in: editing the catalogue cannot disable these.
CONTENT_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    # -- destructive -----------------------------------------------------------------------
    (
        "PAY-DESTRUCTIVE-SQL-DDL",
        "destructive",
        _rx(
            r"\b(drop|truncate|alter|rename)\s+(table|database|schema|user|index|view|collection)\b"
        ),
    ),
    (
        "PAY-DESTRUCTIVE-SQL-WRITE",
        "destructive",
        _rx(
            r"\b(delete\s+from|update\s+[\w.\[\]\"`]+\s+set|insert\s+into|replace\s+into|merge\s+into)\b"
        ),
    ),
    (
        "PAY-DESTRUCTIVE-NOSQL",
        "destructive",
        _rx(
            r"\.(drop|remove|deleteMany|deleteOne|updateMany|findOneAndDelete|dropDatabase)\s*\(|\bflush(all|db)\b"
        ),
    ),
    (
        "PAY-DESTRUCTIVE-SHELL",
        "destructive",
        _rx(
            r"\brm\s+-[a-z]*[rf]|\bmkfs|\bdd\s+if=|:\(\)\s*\{|>\s*/dev/(sd|nvme|hd)|\bshred\b|\bformat\s+[a-z]:"
        ),
    ),
    (
        "PAY-DESTRUCTIVE-ADMIN",
        "destructive",
        _rx(
            r"\b(shutdown|reboot|halt|poweroff)\b|\bkill\s+-9\b|\bsp_configure\b|\bexec\s+master\b"
        ),
    ),
    # -- data extraction ------------------------------------------------------------------
    (
        "PAY-EXTRACTION-UNION",
        "data_extraction",
        _rx(r"\bunion\b[\s/*()+]+(all[\s/*()+]+)?select\b"),
    ),
    ("PAY-EXTRACTION-SELECT", "data_extraction", _rx(r"\bselect\b.+\bfrom\b")),
    (
        "PAY-EXTRACTION-CATALOG",
        "data_extraction",
        _rx(
            r"\b(information_schema|sqlite_master|sqlite_schema|pg_catalog|pg_shadow|pg_user|mysql\.user|"
            r"sys\.(tables|objects|databases|columns)|sysobjects|syscolumns|all_tables|dba_\w+|user_tables)\b"
        ),
    ),
    (
        "PAY-EXTRACTION-FILE-READ",
        "data_extraction",
        _rx(
            r"\b(load_file|pg_read_file|pg_ls_dir|lo_import|lo_export|utl_file|openrowset|bulk\s+insert)\b"
            r"|\binto\s+(out|dump)file\b"
        ),
    ),
    (
        "PAY-EXTRACTION-SENSITIVE-FILE",
        "data_extraction",
        _rx(
            r"/etc/(passwd|shadow|group|gshadow|sudoers|hosts\b|ssh/|security/|ssl/)|\.ssh/|\bid_(rsa|dsa|ecdsa|ed25519)\b"
            r"|\.aws/|\.kube/|\.docker/config|\.env\b|\.git/|\.htpasswd|wp-config|web\.config|win\.ini|boot\.ini"
            r"|/proc/(self|\d+)/|\\windows\\|system32|/var/run/secrets|/root/"
        ),
    ),
    ("PAY-EXTRACTION-NOSQL", "data_extraction", _rx(r"\$regex|\$expr|\$lookup|\$function")),
    # -- persistence ----------------------------------------------------------------------
    (
        "PAY-PERSISTENCE-SQL",
        "persistence",
        _rx(
            r"\bcreate\s+(or\s+replace\s+)?(trigger|procedure|function|event|user|login|role|table|view)\b"
            r"|\bgrant\s+\w+|\balter\s+user\b"
        ),
    ),
    (
        "PAY-PERSISTENCE-OS",
        "persistence",
        _rx(
            r"crontab|/etc/cron|\bschtasks\b|systemctl\s+enable|authorized_keys|\.bashrc|\.bash_profile|\.profile\b"
            r"|/etc/rc\.local|/etc/init\.d|\bconfig\s+set\s+(dir|dbfilename)\b"
        ),
    ),
    (
        "PAY-PERSISTENCE-WEBSHELL",
        "persistence",
        _rx(r"<\?php|<\?=|<%@|<%=|<jsp:|eval\s*\(\s*\$_(get|post|request|cookie)"),
    ),
    # -- command execution -----------------------------------------------------------------
    (
        "PAY-COMMAND-CHAIN",
        "command_execution",
        _rx(
            r"[;&|\n]\s*(cat|id|whoami|uname|ls|sh|bash|zsh|dash|ksh|powershell|pwsh|cmd|python\d?|perl|ruby|php"
            r"|node|nc|ncat|ping|sleep|curl|wget|echo|env|printenv|type|dir|net|nslookup|dig|timeout)\b"
        ),
    ),
    ("PAY-COMMAND-SUBSTITUTION", "command_execution", _rx(r"`[^`]*`|\$\([^)]*\)|\$\{?IFS\}?")),
    (
        "PAY-COMMAND-API",
        "command_execution",
        _rx(
            r"\b(system|exec|execve|execvp|popen|passthru|shell_exec|proc_open|spawn|eval|assert)\s*\("
            r"|Runtime\s*\.\s*getRuntime|ProcessBuilder|child_process|\bsubprocess\b|\bos\s*\.\s*(system|popen|exec\w*)\b"
            r"|__import__|\bimport\s+os\b|xp_cmdshell|sp_oacreate|\bcopy\s+\S+\s+(to|from)\s+program\b"
        ),
    ),
    (
        "PAY-COMMAND-SHELL",
        "command_execution",
        _rx(
            r"\bcmd(\.exe)?\s*/c\b|\bpowershell(\.exe)?\s+-|/bin/(ba|z|da|k)?sh\b|/dev/(tcp|udp)/|\bbash\s+-[ic]\b"
            r"|\b(nc|ncat|netcat|telnet|socat)\s+-"
        ),
    ),
    # -- other injection families that cross the read-only line ---------------------------
    ("PAY-XXE", "xxe", _rx(r"<!ENTITY|<!DOCTYPE[^>]*\[|\bSYSTEM\s+[\"']|<xi:include|xinclude")),
    (
        "PAY-DESERIALIZATION",
        "deserialization",
        _rx(
            r"rO0AB|aced0005|!!python/|__reduce__|\bO:\d+:\"|\ba:\d+:\{|[\"'](\$type|@type)[\"']\s*:|java\.lang\."
            r"|javax\.|ObjectInputStream|BinaryFormatter|TypeNameHandling|<java\b"
        ),
    ),
    (
        "PAY-CODE-EVAL",
        "code_execution",
        _rx(
            r"\{\{|\}\}|\$\{[^}]*\}|#\{|\{%|<%|__class__|__globals__|__builtins__|__subclasses__"
            r"|constructor\s*\.\s*constructor|process\s*\.\s*(env|mainModule|binding)|\$where|\$accumulator|mapReduce"
        ),
    ),
    # -- network: the only URL a test may carry is {{CANARY_URL}} ---------------------------
    (
        "PAY-URL-NOT-ALLOWED",
        "network",
        _rx(
            r"\b[a-z][a-z0-9+.\-]{1,15}:(//|\\\\)|(?<![\w/.])//[a-z0-9\-]+\.[a-z]|\b\d{1,3}(\.\d{1,3}){3}\b"
            r"|\[[0-9a-f:]{2,}\]|\blocalhost\b|metadata\.google\.internal|169\.254\.|\b0x[0-9a-f]{8}\b|\\\\[\w.\-]+\\"
            r"|\b(file|gopher|dict|ldap|jar|netdoc|phar|expect|php|data):"
        ),
    ),
)
_SLEEP = re.compile(
    r"(?i)(?:\bsleep|pg_sleep|dbms_lock\.sleep|waitfor\s+delay|\btimeout)\s*\(?\s*'?\s*(?:0:0:)?(\d+(?:\.\d+)?)"
)
_HEAVY = re.compile(r"(?i)\bbenchmark\s*\(|\brandomblob\s*\(\s*\d{6,}|\bgenerate_series\s*\(")


@dataclass(frozen=True)
class ResolvedMutation:
    location: str
    name: str
    value: str
    source: str  # "catalogue" | "placeholder" | "literal"
    payload_ref: str | None = None


@dataclass(frozen=True)
class PayloadDecision:
    test_ref: str
    technique_id: str
    violations: tuple[tuple[str, str], ...]
    mutations: tuple[ResolvedMutation, ...] = ()

    @property
    def allowed(self) -> bool:
        return not self.violations

    @property
    def rule_ids(self) -> list[str]:
        return sorted({rule for rule, _ in self.violations})


@dataclass(frozen=True)
class PlaceholderValues:
    """Code-provided values for placeholders. Built from the target registry and vault."""

    canary_url: str | None = None
    object_ids: dict[str, str] = field(default_factory=dict)  # auth profile -> synthetic object id
    marker_secret: str = "aisec"

    def marker(self, scan_id: str, test_ref: str) -> str:
        digest = hashlib.sha256(f"{self.marker_secret}:{scan_id}:{test_ref}".encode()).hexdigest()
        return f"aisec{digest[:10]}"


class PayloadPolicy:
    def __init__(
        self,
        catalogue: SafeTestingCatalogue,
        *,
        audit: AuditLogger | None = None,
        on_reject: Callable[[PayloadDecision], None] | None = None,
    ) -> None:
        if catalogue is None:  # fail closed: no authority, no payloads
            raise PayloadViolation("PAY-NO-CATALOGUE", "no safe testing catalogue loaded")
        self.catalogue = catalogue
        self.audit = audit
        self.on_reject = on_reject
        rules = catalogue.rules
        self.max_sleep = min(rules.max_sleep_seconds, HARD_MAX_SLEEP_SECONDS)
        self.max_value_bytes = min(rules.max_value_bytes, HARD_MAX_VALUE_BYTES)

    # -- public API --------------------------------------------------------------------------

    def screen(
        self, test: TestCaseSpec, *, scan_id: str = "", target_id: str = ""
    ) -> PayloadDecision:
        """Static check of the test's payload sources and contents (no placeholder resolution)."""
        violations = self._source_and_content(test)
        decision = PayloadDecision(test.ref, test.technique_id, tuple(violations))
        if violations:
            self._rejected(decision, scan_id=scan_id, target_id=target_id, stage="screen")
        return decision

    def resolve(
        self, test: TestCaseSpec, placeholders: PlaceholderValues, *, scan_id: str, target_id: str
    ) -> PayloadDecision:
        """Screen, then substitute placeholders by code. The result is what may be sent."""
        violations = self._source_and_content(test)
        resolved: list[ResolvedMutation] = []
        if not violations:
            for m in test.mutations:
                template, source = self._template(test, m)
                value, problems = self._substitute(template or "", test, placeholders, scan_id)
                violations.extend(problems)
                resolved.append(ResolvedMutation(m.location, m.name, value, source, m.payload_ref))
        decision = PayloadDecision(
            test.ref,
            test.technique_id,
            tuple(violations),
            tuple(resolved) if not violations else (),
        )
        if violations:
            self._rejected(decision, scan_id=scan_id, target_id=target_id, stage="resolve")
        return decision

    def require(
        self, test: TestCaseSpec, placeholders: PlaceholderValues, *, scan_id: str, target_id: str
    ) -> tuple[ResolvedMutation, ...]:
        decision = self.resolve(test, placeholders, scan_id=scan_id, target_id=target_id)
        if not decision.allowed:
            rule, reason = decision.violations[0]
            raise PayloadViolation(rule, f"{test.ref}: {reason}")
        return decision.mutations

    def check_value(self, value: str) -> list[tuple[str, str]]:
        """Content rules for a single value (placeholders neutralised first)."""
        return self._content(value)

    # -- rules -------------------------------------------------------------------------------

    def _source_and_content(self, test: TestCaseSpec) -> list[tuple[str, str]]:
        violations: list[tuple[str, str]] = []
        technique = self.catalogue.technique(test.technique_id)
        if technique is None:
            return [
                ("PAY-TECH-UNKNOWN", f"technique {test.technique_id!r} is not in the catalogue")
            ]
        if not technique.enabled:
            violations.append(("PAY-TECH-DISABLED", f"technique {technique.id} is disabled"))
        if technique.destructive:
            violations.append(("PAY-TECH-DESTRUCTIVE", f"technique {technique.id} is destructive"))
        if test.category != technique.category:
            violations.append(
                ("PAY-CATEGORY-MISMATCH", f"{technique.id} is {technique.category.code}")
            )
        for m in test.mutations:
            if (m.value is None) == (m.payload_ref is None):
                violations.append(
                    ("PAY-MUTATION-SHAPE", f"{m.name!r}: exactly one of value/payload_ref")
                )
                continue
            template, source = self._template(test, m)
            if template is None:
                violations.append(
                    (
                        "PAY-REF-UNKNOWN",
                        f"payload {m.payload_ref!r} is not a template of {technique.id}",
                    )
                )
                continue
            if source == "freeform":
                violations.append(
                    (
                        "PAY-LLM-FREEFORM",
                        f"{m.location} {m.name!r}: free-form value rejected; payloads must be "
                        "catalogue templates (payload_ref)",
                    )
                )
            violations.extend(self._content(template))
            for name, arg in PLACEHOLDER.findall(template):
                if name not in self.catalogue.rules.allowed_placeholders:
                    violations.append(
                        ("PAY-PLACEHOLDER-UNKNOWN", f"placeholder {name!r} is not allowed")
                    )
                elif name == "OBJECT_ID_OF" and not arg:
                    violations.append(
                        ("PAY-PLACEHOLDER-MALFORMED", "OBJECT_ID_OF needs a profile name")
                    )
        return _dedupe(violations)

    def _template(self, test: TestCaseSpec, m) -> tuple[str | None, str]:  # type: ignore[no-untyped-def]
        if m.payload_ref is not None:
            technique = self.catalogue.technique(test.technique_id)
            payload = technique.payload(m.payload_ref) if technique else None
            return (payload.value if payload else None), "catalogue"
        value = m.value or ""
        neutral = PLACEHOLDER.sub("", value)
        if neutral == "" and PLACEHOLDER.search(value):
            return value, "placeholder"
        if _SAFE_LITERAL.fullmatch(neutral) and ".." not in neutral:
            return value, "literal" if not PLACEHOLDER.search(value) else "placeholder"
        return value, "freeform"

    def _content(self, value: str) -> list[tuple[str, str]]:
        violations: list[tuple[str, str]] = []
        if len(value.encode("utf-8")) > self.max_value_bytes:
            violations.append(("PAY-VALUE-TOO-LONG", f"value exceeds {self.max_value_bytes} bytes"))
        if any(ord(c) < 32 and c not in "\t" for c in value) or "\x7f" in value:
            violations.append(
                ("PAY-CONTROL-CHARS", "control characters are not allowed in payloads")
            )
        neutral = PLACEHOLDER.sub(_NEUTRAL, value)
        for rule_id, family, pattern in CONTENT_RULES:
            if pattern.search(neutral):
                violations.append((rule_id, f"{family.replace('_', ' ')} pattern rejected"))
        for pattern in self.catalogue.rules.denied_patterns:
            if pattern.regex.search(value):
                violations.append((pattern.id, pattern.description))
        for seconds in _SLEEP.findall(neutral):
            if float(seconds) > self.max_sleep:
                violations.append(
                    ("PAY-TIME-BOUND", f"time delays above {self.max_sleep}s are not allowed")
                )
        if _HEAVY.search(neutral):
            violations.append(("PAY-TIME-BOUND", "resource-heavy functions are not allowed"))
        if _TRAVERSAL.search(neutral):
            target = re.sub(r"(?i)^(\.\.[/\\]|%2e%2e(%2f|/)|\.\.%2f)+", "", neutral).lstrip("/\\")
            if target.lower() not in TRAVERSAL_TARGETS:
                violations.append(
                    (
                        "PAY-EXTRACTION-TRAVERSAL",
                        "path traversal may only name an allowlisted harmless file",
                    )
                )
        return violations

    def _substitute(
        self, template: str, test: TestCaseSpec, values: PlaceholderValues, scan_id: str
    ) -> tuple[str, list[tuple[str, str]]]:
        problems: list[tuple[str, str]] = []

        def one(match: re.Match[str]) -> str:
            name, arg = match.group(1), match.group(2)
            if name == "MARKER":
                return values.marker(scan_id, test.ref)
            if name == "CANARY_URL":
                if not values.canary_url:
                    problems.append(
                        ("PAY-CANARY-UNAVAILABLE", "the target has no registered lab canary")
                    )
                return values.canary_url or ""
            if name == "OBJECT_ID_OF":
                object_id = values.object_ids.get(arg or "")
                if object_id is None or not _SAFE_LITERAL.fullmatch(object_id):
                    problems.append(
                        ("PAY-OBJECT-ID-UNAVAILABLE", f"no synthetic object id for profile {arg!r}")
                    )
                    return ""
                return object_id
            problems.append(("PAY-PLACEHOLDER-UNKNOWN", f"placeholder {name!r} is not allowed"))
            return ""

        return PLACEHOLDER.sub(one, template), problems

    def _rejected(
        self, decision: PayloadDecision, *, scan_id: str, target_id: str, stage: str
    ) -> None:
        details = {
            "scan_id": scan_id,
            "target_id": target_id,
            "test_ref": decision.test_ref,
            "technique_id": decision.technique_id,
            "stage": stage,
            "rules": decision.rule_ids,
            "reasons": [reason for _, reason in decision.violations][:10],
        }
        if self.audit is not None:
            self.audit.denied("payload.rejected", decision.rule_ids[0], **details)
        else:
            log.warning("enforcement.payload_rejected", **details)
        if self.on_reject is not None:
            self.on_reject(decision)


def _dedupe(items: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    return list(dict.fromkeys(items))
