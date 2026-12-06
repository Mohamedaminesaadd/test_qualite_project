"""Evaluation framework: matching rules, metrics, ground truth files, passive verification.

The rules under test are the ones the experiment relies on:
duplicates are not independent vulnerabilities, untested units are never true negatives,
undefined ratios are reported as undefined, and nothing is "verified" without an observation.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from aisec_worker.enforcement import RateLimiter, RegistryResolver, ScopeValidator, load_targets
from aisec_worker.evaluation.coverage import Coverage, TestedUnit
from aisec_worker.evaluation.ground_truth import (
    Expectation,
    GroundTruth,
    check_against_spec,
    load_ground_truth,
    verified_units,
)
from aisec_worker.evaluation.matching import Confusion, evaluate
from aisec_worker.evaluation.metrics import aggregate, scores
from aisec_worker.evaluation.normalize import Detection, from_zap, merge
from aisec_worker.evaluation.verify import check_expectation, verify_passive, write_run
from aisec_worker.openapi import parse_openapi

REPO = Path(__file__).resolve().parents[5]
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


def _gt(completeness: str = "complete") -> GroundTruth:
    banner = {"X-Powered-By": "Express 4.17.1"}
    passive = {
        "kind": "passive",
        "passive": {"method": "GET", "path": "/api/books"},
        "expect": {"status": [200], "header_equals": banner},
    }
    active = {"kind": "active", "active": {"technique_id": "api1.cross_user_object_access"}}
    return GroundTruth.model_validate(
        {
            "id": "t-v1",
            "version": "1",
            "target_id": "library-lab",
            "specification": "evaluation/specs/library-lab-openapi.yaml",
            "completeness": completeness,
            "vulnerabilities": [
                {
                    "id": "TST-01",
                    "title": "BOLA",
                    "categories": ["API1:2023"],
                    "method": "GET",
                    "endpoint": "/api/members/{memberId}",
                    "parameter": "memberId",
                    "references": {"cwe": [639], "techniques": ["api1.cross_user_object_access"]},
                    "evidence": "cross-user read",
                    "verification": active,
                },
                {
                    "id": "TST-02",
                    "title": "Banner",
                    "categories": ["API8:2023"],
                    "method": "GET",
                    "endpoint": "/api/books",
                    "references": {"zap_plugins": [10037], "cwe": [497]},
                    "evidence": "X-Powered-By",
                    "verification": passive,
                },
            ],
            "negative_controls": [
                {
                    "id": "TST-N01",
                    "title": "Limit checked",
                    "category": "API4:2023",
                    "method": "GET",
                    "endpoint": "/api/books",
                    "rationale": "400 outside 1..50",
                    "verification": {
                        "kind": "passive",
                        "passive": {"path": "/api/books?limit=10000"},
                        "expect": {"status": [400]},
                    },
                },
                {
                    "id": "TST-N02",
                    "title": "Admin role",
                    "category": "API5:2023",
                    "method": "GET",
                    "endpoint": "/api/admin/reports",
                    "rationale": "403 for members",
                    "verification": active,
                },
            ],
        }
    )


def _zap(endpoint: str, plugin: int, cwe: int, **kw: Any) -> Detection:
    kw.setdefault("parameter", None)
    return Detection(system="zap", category="API8:2023", method="GET", endpoint=endpoint,
                     zap_plugins=(plugin,), cwe=(cwe,), **kw)  # fmt: skip


def _ai(endpoint: str, category: str, technique: str, **kw: Any) -> Detection:
    kw.setdefault("parameter", None)
    return Detection(system="ai", category=category, method="GET", endpoint=endpoint,
                     techniques=(technique,), **kw)  # fmt: skip


def _coverage(*units: tuple[str, str]) -> Coverage:
    return Coverage(units=[TestedUnit(category=c, method="GET", endpoint=e) for c, e in units])


# -- matching ----------------------------------------------------------------------------------


def test_duplicate_detections_of_one_vulnerability_count_once() -> None:
    gt = _gt()
    detections = [
        _zap("/api/books", 10037, 497, source_ids=("a1",)),
        _zap("/api/books", 10037, 497, parameter="search", source_ids=("a2",)),
    ]
    ev = evaluate(gt, detections, _coverage(("API8:2023", "/api/books")))
    assert ev.confusion.tp == 1 and ev.confusion.duplicates == 1 and ev.confusion.fp == 0
    assert [o.outcome for o in ev.detections] == ["TP", "duplicate"]


def test_identical_alerts_are_merged_before_matching() -> None:
    merged = merge([_zap("/api/books", 10037, 497, source_ids=(f"a{i}",)) for i in range(5)])
    assert len(merged) == 1 and merged[0].occurrences == 5


def test_untested_negative_controls_are_never_true_negatives() -> None:
    gt = _gt()
    ev = evaluate(gt, [], _coverage(("API4:2023", "/api/books")))
    outcomes = {u.unit_id: u.outcome for u in ev.units}
    assert outcomes["TST-N01"] == "TN"  # tested and nothing reported
    assert outcomes["TST-N02"] == "untested"  # never tested: not a TN
    assert ev.confusion.tn == 1 and ev.confusion.untested_negatives == 1


def test_untested_vulnerabilities_are_false_negatives_flagged_as_untested() -> None:
    ev = evaluate(_gt(), [], Coverage())
    assert ev.confusion.fn == 2 and ev.confusion.fn_untested == 2
    s = scores(ev.confusion)
    assert s["recall"] == 0.0 and s["recall_on_tested"] is None and s["precision"] is None


def test_unrelated_zap_rule_on_the_same_endpoint_does_not_claim_the_entry() -> None:
    ev = evaluate(_gt(), [_zap("/api/books", 10021, 693)], _coverage())
    assert ev.confusion.tp == 0 and ev.confusion.fp == 1  # complete ground truth


def test_partial_ground_truth_reports_unmatched_detections_as_unverified() -> None:
    ev = evaluate(_gt("partial"), [_zap("/api/books", 10021, 693)], _coverage())
    assert ev.confusion.fp == 0 and ev.confusion.unverified == 1


def test_a_detection_on_a_negative_control_is_a_false_positive() -> None:
    ev = evaluate(
        _gt(), [_ai("/api/books", "API4:2023", "api4.pagination_limit_abuse")], _coverage()
    )
    assert {u.unit_id: u.outcome for u in ev.units}["TST-N01"] == "FP"
    assert ev.confusion.fp == 1


def test_verified_only_excludes_unverified_entries() -> None:
    ev = evaluate(
        _gt(),
        [_ai("/api/members/2", "API1:2023", "api1.cross_user_object_access")],
        _coverage(("API1:2023", "/api/members/{memberId}")),
        verified={"TST-02"},
    )
    outcomes = {u.unit_id: u.outcome for u in ev.units}
    assert outcomes["TST-01"] == "excluded" and ev.confusion.tp == 0 and ev.confusion.excluded == 1


def test_ai_detection_on_a_concrete_path_matches_the_template() -> None:
    ev = evaluate(
        _gt(),
        [_ai("/api/members/2", "API1:2023", "api1.cross_user_object_access")],
        _coverage(("API1:2023", "/api/members/{memberId}")),
    )
    assert {u.unit_id: u.outcome for u in ev.units}["TST-01"] == "TP"


def test_zap_informational_and_false_positive_alerts_are_excluded_not_counted() -> None:
    alerts = [
        {"alert_ref": "1", "plugin_id": "10037", "cwe_id": 497, "risk": "low",
         "confidence": "medium", "method": "GET", "path": "/api/books", "occurrences": 3},
        {"alert_ref": "2", "plugin_id": "10027", "cwe_id": 615, "risk": "informational",
         "confidence": "low", "method": "GET", "path": "/api/books"},
        {"alert_ref": "3", "plugin_id": "10021", "cwe_id": 693, "risk": "low",
         "confidence": "false_positive", "method": "GET", "path": "/api/books"},
    ]  # fmt: skip
    detections, excluded = from_zap(alerts, operations=[("GET", "/api/books")])
    assert len(detections) == 1 and detections[0].occurrences == 3
    assert sorted(e.reason for e in excluded) == ["confidence false_positive", "informational"]


# -- metrics -----------------------------------------------------------------------------------


def test_undefined_ratios_are_none_not_zero() -> None:
    s = scores(Confusion())
    assert s == {"precision": None, "recall": None, "f1": None, "specificity": None,
                 "recall_on_tested": None}  # fmt: skip
    s = scores(Confusion(tp=3, fp=1, fn=1, tn=2))
    assert s["precision"] == 0.75 and s["recall"] == 0.75 and s["f1"] == pytest.approx(0.75)
    assert s["specificity"] == pytest.approx(2 / 3)


def test_aggregate_over_repetitions_pools_counts() -> None:
    runs = [
        {"confusion": Confusion(tp=1, fn=1).model_dump(), "scores": scores(Confusion(tp=1, fn=1)),
         "duration_s": 10.0},
        {"confusion": Confusion(tp=2).model_dump(), "scores": scores(Confusion(tp=2)),
         "duration_s": 14.0},
    ]  # fmt: skip
    out = aggregate(runs)
    assert out["repetitions"] == 2 and out["pooled_confusion"]["tp"] == 3
    assert out["recall"]["mean"] == pytest.approx(0.75) and out["duration_s"]["mean"] == 12.0


# -- the repository's ground-truth files -------------------------------------------------------


@pytest.mark.parametrize("name", ["library-lab", "juice-shop"])
def test_ground_truth_files_match_their_specifications(name: str) -> None:
    gt, sha = load_ground_truth(REPO / "evaluation" / "ground-truth" / f"{name}.yaml")
    assert len(sha) == 64 and gt.target_id == name
    digest = parse_openapi((REPO / gt.specification).read_bytes())
    assert check_against_spec(gt, digest) == []
    assert gt.completeness == ("complete" if name == "library-lab" else "partial")


# -- passive verification ----------------------------------------------------------------------


def test_expectation_checks() -> None:
    expect = Expectation(
        status=(200,),
        header_equals={"X-Powered-By": "Express 4.17.1"},
        header_absent=("Content-Security-Policy",),
        body_contains=("Dune",),
    )
    assert check_expectation(expect, 200, {"x-powered-by": "Express 4.17.1"}, "[Dune]") == []
    failed = check_expectation(
        expect, 500, {"X-Powered-By": "nginx", "Content-Security-Policy": "x"}, ""
    )
    assert len(failed) == 4


def _verifier_parts() -> tuple[Any, ScopeValidator, RateLimiter]:
    registry = load_targets(REPO / "policies" / "lab-targets.yaml")
    return (
        registry,
        ScopeValidator(registry, RegistryResolver(registry)),
        RateLimiter(registry, sleep=lambda _s: None),
    )


def test_passive_verification_records_observations_and_skips_active_entries(
    tmp_path: Path,
) -> None:
    registry, scope, limiter = _verifier_parts()
    sent: list[tuple[str, str]] = []

    def fetch(url: str, *, method: str, headers: dict[str, str], max_bytes: int):  # type: ignore[no-untyped-def]
        sent.append((method, url))
        assert "authorization" not in {k.lower() for k in headers}
        if "limit=10000" in url:
            return 400, {"Content-Type": "application/json"}, b'{"error":"limit"}', False
        return 200, {"X-Powered-By": "Express 4.17.1"}, b"[]", False

    gt = _gt()
    run = verify_passive(gt, "0" * 64, registry=registry, scope=scope, rate_limiter=limiter,
                         fetch=fetch, clock=lambda: NOW)  # fmt: skip
    status = {r.unit_id: r.status for r in run.results}
    assert status == {"TST-01": "not_run", "TST-02": "verified", "TST-N01": "verified",
                      "TST-N02": "not_run"}  # fmt: skip
    assert sent == [
        ("GET", "http://library.lab:8080/api/books"),
        ("GET", "http://library.lab:8080/api/books?limit=10000"),
    ]
    gt_path = tmp_path / "t.yaml"
    record = write_run(gt_path, gt, run)
    assert record.parent == tmp_path / "verification" / "t-v1"
    assert set(verified_units(gt_path, gt)) == {"TST-02", "TST-N01"}


def test_a_mismatch_is_recorded_as_failed_and_transport_errors_as_not_run() -> None:
    registry, scope, limiter = _verifier_parts()

    def fetch(url: str, **_kw: Any):  # type: ignore[no-untyped-def]
        if "limit" in url:
            raise httpx.ConnectError("refused")
        return 200, {"X-Powered-By": "nginx"}, b"", False

    run = verify_passive(_gt(), "0" * 64, registry=registry, scope=scope, rate_limiter=limiter,
                         fetch=fetch, clock=lambda: NOW)  # fmt: skip
    by_id = {r.unit_id: r for r in run.results}
    assert by_id["TST-02"].status == "failed" and by_id["TST-02"].observed["failed_checks"]
    assert by_id["TST-N01"].status == "not_run" and "ConnectError" in by_id["TST-N01"].note


def test_paths_outside_the_registered_scope_are_refused_before_sending() -> None:
    registry, scope, limiter = _verifier_parts()
    data = _gt().model_dump(mode="json")
    data["vulnerabilities"][1]["verification"]["passive"]["path"] = "/admin/../../etc/passwd"
    gt = GroundTruth.model_validate(data)
    sent: list[str] = []

    def fetch(url: str, **_kw: Any):  # type: ignore[no-untyped-def]
        sent.append(url)
        return 200, {}, b"", False

    run = verify_passive(gt, "0" * 64, registry=registry, scope=scope, rate_limiter=limiter,
                         fetch=fetch, only={"TST-02"}, clock=lambda: NOW)  # fmt: skip
    (result,) = run.results
    assert result.status == "not_run" and result.note.startswith("refused:") and sent == []


def test_a_changed_entry_invalidates_its_old_verification(tmp_path: Path) -> None:
    registry, scope, limiter = _verifier_parts()
    gt = _gt()
    run = verify_passive(
        gt, "0" * 64, registry=registry, scope=scope, rate_limiter=limiter,
        fetch=lambda url, **_kw: (200, {"X-Powered-By": "Express 4.17.1"}, b"", False),
        only={"TST-02"}, clock=lambda: NOW,
    )  # fmt: skip
    write_run(tmp_path / "t.yaml", gt, run)
    data = gt.model_dump(mode="json")
    data["vulnerabilities"][1]["evidence"] = "edited after verification"
    assert verified_units(tmp_path / "t.yaml", GroundTruth.model_validate(data)) == {}


def _gt_with(*vulns: dict[str, Any]) -> GroundTruth:
    data = _gt().model_dump(mode="json")
    data["vulnerabilities"] = list(vulns)
    data["negative_controls"] = []
    return GroundTruth.model_validate(data)


def _vuln(
    uid: str, endpoint: str, refs: dict[str, Any], categories: tuple[str, ...] = ("API8:2023",)
) -> dict[str, Any]:
    return {"id": uid, "title": uid, "categories": list(categories), "method": "GET",
            "endpoint": endpoint, "references": refs, "evidence": "e",
            "verification": {"kind": "construction", "source": "x"}}  # fmt: skip


def test_a_shared_cwe_does_not_claim_an_entry_that_names_other_zap_plugins() -> None:
    # Regression: a "Server header" alert (10036, CWE-497) claimed a password-hash entry
    # that lists CWE-497 among others but names the Hash Disclosure rule (10097).
    gt = _gt_with(
        _vuln("TST-01", "/api/members/{memberId}", {"cwe": [200, 497], "zap_plugins": [10097]},
              ("API3:2023", "API8:2023")),
    )  # fmt: skip
    ev = evaluate(gt, [_zap("/api/members/{memberId}", 10036, 497)], _coverage())
    assert ev.confusion.tp == 0 and ev.confusion.fp == 1


def test_cwe_agreement_still_applies_to_entries_without_plugins() -> None:
    gt = _gt_with(_vuln("TST-01", "/api/books", {"cwe": [497]}))
    ev = evaluate(gt, [_zap("/api/books", 10036, 497)], _coverage())
    assert ev.confusion.tp == 1


def test_the_same_check_wins_over_a_more_specific_endpoint() -> None:
    gt = _gt_with(
        _vuln("TST-01", "/api/books", {"cwe": [497]}),  # specific endpoint, CWE only
        _vuln("TST-02", "*", {"cwe": [497], "zap_plugins": [10036]}),  # target-wide, same rule
    )
    ev = evaluate(gt, [_zap("/api/books", 10036, 497)], _coverage())
    assert [(o.outcome, o.unit_id) for o in ev.detections] == [("TP", "TST-02")]


def test_different_zap_rules_on_one_endpoint_credit_different_entries() -> None:
    # Regression: missing CSP (10038) and permissive CORS (10098) on the same endpoints were
    # merged into one detection, so the CSP entry was reported as missed.
    gt = _gt_with(
        _vuln("TST-04", "*", {"cwe": [264, 942], "zap_plugins": [10098]}),
        _vuln("TST-06", "*", {"cwe": [693], "zap_plugins": [10038]}),
    )
    alerts = [
        {"alert_ref": f"{p}-{path}", "plugin_id": str(p), "cwe_id": cwe, "risk": "medium",
         "confidence": "medium", "method": "GET", "path": path}
        for path in ("/api/books", "/api/admin/reports")
        for p, cwe in ((10098, 264), (10038, 693))
    ]  # fmt: skip
    detections, _ = from_zap(
        alerts, operations=[("GET", "/api/books"), ("GET", "/api/admin/reports")]
    )
    assert len(detections) == 4  # same endpoint, different rules: separate claims
    ev = evaluate(gt, detections, _coverage())
    assert {u.unit_id: u.outcome for u in ev.units} == {"TST-04": "TP", "TST-06": "TP"}
    assert ev.confusion.tp == 2 and ev.confusion.duplicates == 2 and ev.confusion.fp == 0
