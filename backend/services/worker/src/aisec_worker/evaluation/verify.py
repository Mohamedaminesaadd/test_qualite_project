"""Empirical verification of ground-truth entries against the running lab.

Only ``verification.kind: passive`` entries are checked here: one unauthenticated GET or
HEAD request per entry, sent through the lab's OWASP ZAP proxy after the same scope,
path, query and rate-limit checks as ZAP observation traffic. The observed status,
headers and body are compared with the entry's expectation by code.

``active`` entries need an exploit request (a safe-catalogue test case) and therefore run
only through the controlled executor, with the lab gate and a human approval; they are
recorded here as ``not_run`` with the reason. Nothing is ever recorded as verified
without an observation.

Each run is saved as raw JSON under ``evaluation/ground-truth/verification/<id>/``; the
evaluation counts an entry as verified only if the latest record matches its content.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from aisec_worker.enforcement import EnforcementViolation, RateLimiter, ScopeValidator
from aisec_worker.enforcement.request_policy import RequestPolicy
from aisec_worker.enforcement.sanitize import sanitize_body
from aisec_worker.enforcement.targets import TargetRegistry
from aisec_worker.evaluation.ground_truth import (
    Expectation,
    GroundTruth,
    NegativeControl,
    VerificationResult,
    VerificationRun,
    Vulnerability,
    verification_dir,
)

USER_AGENT = "aisec-gt-verifier/1.0"
Fetch = Callable[..., tuple[int, dict[str, str], bytes, bool]]


def check_expectation(
    expect: Expectation, status: int, headers: dict[str, str], body: str
) -> list[str]:
    """Failed checks (empty = the observation matches the expectation)."""
    lower = {k.lower(): v.strip() for k, v in headers.items()}
    failed = []
    if expect.status and status not in expect.status:
        failed.append(f"status {status} not in {list(expect.status)}")
    failed += [f"header {h} absent" for h in expect.header_present if h.lower() not in lower]
    failed += [f"header {h} present" for h in expect.header_absent if h.lower() in lower]
    for name, value in expect.header_equals.items():
        if lower.get(name.lower()) != value:
            failed.append(f"header {name} is {lower.get(name.lower())!r}, expected {value!r}")
    failed += [f"body lacks {s!r}" for s in expect.body_contains if s not in body]
    failed += [f"body contains {s!r}" for s in expect.body_not_contains if s in body]
    return failed


def _shown_headers(expect: Expectation, headers: dict[str, str]) -> dict[str, str]:
    wanted = {"content-type"} | {
        h.lower() for h in (*expect.header_present, *expect.header_absent, *expect.header_equals)
    }
    return {k: v[:200] for k, v in headers.items() if k.lower() in wanted}


def verify_passive(
    gt: GroundTruth,
    gt_sha256: str,
    *,
    registry: TargetRegistry,
    scope: ScopeValidator,
    rate_limiter: RateLimiter,
    fetch: Fetch,
    only: set[str] | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> VerificationRun:
    target = registry.get(gt.target_id)  # SCOPE-TARGET-NOT-REGISTERED
    origin = urlsplit(target.base_url)
    started = clock()
    run_id = f"gt-verify-{started:%Y%m%dT%H%M%SZ}"
    results = []
    units: list[Vulnerability | NegativeControl] = [*gt.vulnerabilities, *gt.negative_controls]
    for unit in units:
        if only is not None and unit.id not in only:
            continue
        v = unit.verification
        base: dict[str, Any] = {
            "unit_id": unit.id,
            "content_sha256": unit.content_sha256(),
            "kind": v.kind,
        }
        if v.kind != "passive" or v.passive is None:
            note = (
                "active verification runs only through the controlled executor "
                "(lab gate + human approval)"
                if v.kind == "active"
                else "construction entries need an empirical check"
            )
            results.append(
                VerificationResult(**base, status="not_run", checked_at=clock(), note=note)
            )
            continue
        url = f"{origin.scheme}://{origin.hostname}:{target.default_port}{v.passive.path}"
        try:
            destination = scope.validate(target.target_id, url)
            RequestPolicy.check_path(target, destination.path)
            RequestPolicy.check_query(tuple(parse_qsl(destination.query, keep_blank_values=True)))
            with rate_limiter.acquire(target.target_id, run_id):
                status, headers, raw, truncated = fetch(
                    destination.proxy_url(),
                    method=v.passive.method,
                    headers={
                        "User-Agent": USER_AGENT,
                        "Accept-Encoding": "identity",
                        "X-AISec-Scan": run_id,
                    },
                    max_bytes=min(target.max_response_bytes, 200_000),
                )
        except EnforcementViolation as exc:
            results.append(
                VerificationResult(
                    **base, status="not_run", checked_at=clock(), note=f"refused: {exc.rule}"
                )
            )
            continue
        except Exception as exc:  # transport failure: not observed, so not verified
            results.append(
                VerificationResult(
                    **base,
                    status="not_run",
                    checked_at=clock(),
                    note=f"no observation: {type(exc).__name__}",
                )
            )
            continue
        body = raw.decode("utf-8", errors="replace")
        failed = check_expectation(v.expect, status, headers, body)
        results.append(
            VerificationResult(
                **base,
                status="failed" if failed else "verified",
                checked_at=clock(),
                observed={
                    "method": v.passive.method,
                    "url": url,
                    "status": status,
                    "headers": _shown_headers(v.expect, headers),
                    "body_excerpt": sanitize_body(raw[:4000])[:300],
                    "body_bytes": len(raw),
                    "truncated": truncated,
                    "failed_checks": failed,
                },
            )
        )
    return VerificationRun(
        ground_truth_id=gt.id,
        ground_truth_sha256=gt_sha256,
        started_at=started,
        results=tuple(results),
    )


def write_run(
    gt_path: Path, gt: GroundTruth, run: VerificationRun, *, label: str = "passive"
) -> Path:
    folder = verification_dir(gt_path, gt)
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{run.started_at:%Y%m%dT%H%M%SZ}-{label}.json"
    path.write_text(run.model_dump_json(indent=2) + "\n", encoding="utf-8")
    return path
