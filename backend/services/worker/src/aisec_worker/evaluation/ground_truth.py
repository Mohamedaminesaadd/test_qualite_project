"""Ground truth: verified vulnerabilities (and verified-secure controls) of a lab target.

A ground-truth file lists, per target:

* ``vulnerabilities``: known weaknesses, each with a category, an endpoint (method + path
  template, or ``*`` for target-wide issues such as a missing header everywhere), an
  optional parameter, references (CWE, ZAP plugin ids, catalogue techniques, external
  sources), the evidence that proves it, and how to verify it;
* ``negative_controls``: units (category + endpoint [+ parameter]) known to be secure.
  They are the only basis for true negatives: an untested unit is never a true negative.

``completeness: complete`` means every weakness of the evaluated surface is listed (true
for purpose-built lab apps), so an unmatched detection is a false positive. ``partial``
means the list is known to be incomplete (third-party apps), so unmatched detections are
reported as *unverified* instead of being counted either way.

An entry counts as verified only if a verification record exists for its exact content
(``evaluation/ground-truth/verification/``). Construction-verified entries (the lab app's
source implements them) are listed with ``verification.kind: construction`` and must
still be confirmed by an empirical check before an experiment can require verified-only.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from aisec_worker.contracts.common import category_by_code
from aisec_worker.contracts.recon import OpenAPIDigest

Method = Literal["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "*"]


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class References(_Model):
    cwe: tuple[int, ...] = ()
    zap_plugins: tuple[int, ...] = ()
    techniques: tuple[str, ...] = ()
    external: tuple[str, ...] = ()


class Expectation(_Model):
    status: tuple[int, ...] = ()
    header_present: tuple[str, ...] = ()
    header_absent: tuple[str, ...] = ()
    header_equals: dict[str, str] = Field(default_factory=dict)
    body_contains: tuple[str, ...] = ()
    body_not_contains: tuple[str, ...] = ()


class PassiveRequest(_Model):
    """A read-only, unauthenticated request (GET/HEAD) that observes the weakness."""

    method: Literal["GET", "HEAD"] = "GET"
    path: str = Field(pattern=r"^/[^\s]*$", max_length=300)


class ActiveTest(_Model):
    """An exploit expressed as a safe-catalogue test case (runs only through the executor)."""

    technique_id: str
    auth_profile: str = "anonymous"
    mutations: tuple[dict[str, Any], ...] = ()
    detectors: tuple[str, ...] = ("status_differential",)


class Verification(_Model):
    kind: Literal["passive", "active", "construction"]
    passive: PassiveRequest | None = None
    active: ActiveTest | None = None
    expect: Expectation = Expectation()
    source: str | None = Field(default=None, description="Code location for construction.")


class _Unit(_Model):
    id: str = Field(pattern=r"^[A-Z]{2,5}-N?\d{2}$")
    title: str = Field(max_length=200)
    method: Method
    endpoint: str = Field(description="Path template from the specification, or '*'.")
    parameter: str | None = None
    references: References = References()
    verification: Verification

    @field_validator("endpoint")
    @classmethod
    def _endpoint(cls, value: str) -> str:
        if value != "*" and not value.startswith("/"):
            raise ValueError("endpoint must be a path template or '*'")
        return value

    def content_sha256(self) -> str:
        canonical = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()


class Vulnerability(_Unit):
    categories: tuple[str, ...] = Field(min_length=1, description="First = primary category.")
    evidence: str = Field(max_length=500)

    @field_validator("categories")
    @classmethod
    def _codes(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(category_by_code(c).code for c in value)

    @property
    def category(self) -> str:
        return self.categories[0]


class NegativeControl(_Unit):
    category: str
    rationale: str = Field(max_length=500)

    @field_validator("category")
    @classmethod
    def _code(cls, value: str) -> str:
        return category_by_code(value).code


class GroundTruth(_Model):
    id: str
    version: str
    target_id: str
    specification: str = Field(description="Repository-relative path of the API description.")
    completeness: Literal["complete", "partial"]
    sources: tuple[str, ...] = ()
    vulnerabilities: tuple[Vulnerability, ...] = Field(min_length=1)
    negative_controls: tuple[NegativeControl, ...] = ()

    def unit(self, unit_id: str) -> Vulnerability | NegativeControl | None:
        return next(
            (u for u in (*self.vulnerabilities, *self.negative_controls) if u.id == unit_id), None
        )


class VerificationResult(_Model):
    unit_id: str
    content_sha256: str
    kind: Literal["passive", "active", "construction"]
    status: Literal["verified", "failed", "not_run"]
    checked_at: datetime
    observed: dict[str, Any] = Field(default_factory=dict)
    note: str = ""


class VerificationRun(_Model):
    ground_truth_id: str
    ground_truth_sha256: str
    started_at: datetime
    results: tuple[VerificationResult, ...]


def load_ground_truth(path: Path) -> tuple[GroundTruth, str]:
    data = path.read_bytes()
    document = yaml.safe_load(data)
    return GroundTruth.model_validate(document), hashlib.sha256(data).hexdigest()


def check_against_spec(gt: GroundTruth, digest: OpenAPIDigest) -> list[str]:
    """Problems with endpoints that the API description does not define (empty = fine)."""
    operations = {(op.method, op.path) for op in digest.operations}
    paths = {op.path for op in digest.operations}
    problems = []
    for unit in (*gt.vulnerabilities, *gt.negative_controls):
        if unit.endpoint == "*":
            continue
        if unit.method == "*" and unit.endpoint not in paths:
            problems.append(f"{unit.id}: {unit.endpoint} is not in the specification")
        elif unit.method != "*" and (unit.method, unit.endpoint) not in operations:
            problems.append(f"{unit.id}: {unit.method} {unit.endpoint} is not in the specification")
    return problems


def verification_dir(gt_path: Path, gt: GroundTruth) -> Path:
    return gt_path.parent / "verification" / gt.id


def verified_units(gt_path: Path, gt: GroundTruth) -> dict[str, VerificationResult]:
    """Latest verification result per unit, only if it is for the unit's current content."""
    latest: dict[str, VerificationResult] = {}
    folder = verification_dir(gt_path, gt)
    if not folder.is_dir():
        return latest
    for file in sorted(folder.glob("*.json")):
        run = VerificationRun.model_validate_json(file.read_text(encoding="utf-8"))
        for result in run.results:
            unit = gt.unit(result.unit_id)
            if unit is None or result.content_sha256 != unit.content_sha256():
                continue  # stale: the entry changed after it was verified
            if result.status == "not_run":
                continue
            previous = latest.get(result.unit_id)
            if previous is None or result.checked_at >= previous.checked_at:
                latest[result.unit_id] = result
    return latest
