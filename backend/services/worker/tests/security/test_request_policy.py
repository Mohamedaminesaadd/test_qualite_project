"""Invalid methods, invalid paths, header injection and request shape."""

from __future__ import annotations

import pytest

from aisec_worker.contracts.common import OwaspApiCategory
from aisec_worker.enforcement import (
    ApiSurface,
    PlannedRequest,
    RequestPolicy,
    RequestViolation,
)
from aisec_worker.enforcement.builder import build_request
from aisec_worker.enforcement.payload_policy import ResolvedMutation
from support.builders import endpoint, make_test_case
from support.security_lab import TARGET_ID, Lab, make_target

TARGET = make_target()


def _request(**kw) -> PlannedRequest:  # type: ignore[no-untyped-def]
    data = {
        "target_id": TARGET_ID,
        "method": "GET",
        "path_template": "/api/Users/{id}",
        "path": "/api/Users/1",
    }
    data.update(kw)
    return PlannedRequest(**data)


def _rule(policy: RequestPolicy, request: PlannedRequest, target=TARGET) -> str:  # type: ignore[no-untyped-def]
    with pytest.raises(RequestViolation) as exc:
        policy.check(target, request)
    return exc.value.rule


def test_a_valid_registered_request_passes(lab: Lab) -> None:
    lab.request_policy.check(TARGET, _request())


# -- methods -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "method", ["TRACE", "TRACK", "CONNECT", "DEBUG", "PROPFIND", "MOVE", "FOO"]
)
def test_dangerous_or_unknown_methods_are_always_denied(lab: Lab, method: str) -> None:
    assert _rule(lab.request_policy, _request(method=method)) == "REQ-METHOD-DENIED"


def test_lowercase_method_tricks_are_denied(lab: Lab) -> None:
    assert _rule(lab.request_policy, _request(method="get")) == "REQ-METHOD-DENIED"


def test_delete_is_not_allowed_unless_the_target_enables_it() -> None:
    surface = ApiSurface()
    surface.register(TARGET_ID, [("DELETE", "/api/Users/{id}")])
    policy = RequestPolicy(surface)
    assert _rule(policy, _request(method="DELETE")) == "REQ-METHOD-NOT-ALLOWED"
    read_only = make_target(allowed_methods=["GET"])
    surface.register(TARGET_ID, [("POST", "/api/Feedbacks")])
    request = _request(method="POST", path_template="/api/Feedbacks", path="/api/Feedbacks")
    assert _rule(policy, request, read_only) == "REQ-METHOD-NOT-ALLOWED"


def test_method_must_match_a_registered_operation(lab: Lab) -> None:
    # GET exists for /api/Users/{id}; PUT does not, even though PUT is an allowed method.
    assert _rule(lab.request_policy, _request(method="PUT")) == "REQ-OPERATION-UNKNOWN"


# -- paths ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "rule"),
    [
        ("/api/Users/..", "REQ-PATH-TRAVERSAL"),
        ("/api/Users/.", "REQ-PATH-TRAVERSAL"),
        ("/api/Users/%2e%2e", "REQ-PATH-ENCODED-SEPARATOR"),
        ("/api/Users/%2E%2E", "REQ-PATH-ENCODED-SEPARATOR"),
        ("/api/Users/..%2fadmin", "REQ-PATH-ENCODED-SEPARATOR"),
        ("/api/Users/1%2f..%2f..%2fadmin", "REQ-PATH-ENCODED-SEPARATOR"),
        ("/api/Users/1%5cadmin", "REQ-PATH-ENCODED-SEPARATOR"),
        ("/api/Users/%252e%252e", "REQ-PATH-DOUBLE-ENCODING"),
        ("/api/Users/1%00", "REQ-PATH-ENCODED-SEPARATOR"),
        ("/api/Users/1%3f", "REQ-PATH-ENCODED-SEPARATOR"),
        ("/api/Users/%zz", "REQ-PATH-BAD-ENCODING"),
        ("/api/Users/1;jsessionid=x", "REQ-PATH-MATRIX"),
        ("/api/Users/..;/admin", "REQ-PATH-MATRIX"),
        ("/api//Users/1", "REQ-PATH-EMPTY-SEGMENT"),
        ("/api/Users/1\\..\\admin", "REQ-PATH-BACKSLASH"),
        ("/api/Users/1 ", "REQ-PATH-INVALID"),
        ("/api/Users/1\t", "REQ-PATH-INVALID"),
        ("/api/Users/1\r\nX: y", "REQ-PATH-INVALID"),
        ("/api/Users/" + chr(0x100), "REQ-PATH-INVALID"),
        ("api/Users/1", "REQ-PATH-INVALID"),
        ("/api/Users/1?admin=1", "REQ-PATH-INVALID"),
        ("/api/Users/1#x", "REQ-PATH-INVALID"),
        ("/api/Users/1/extra", "REQ-PATH-TEMPLATE-MISMATCH"),
        ("/api/Users/", "REQ-PATH-TEMPLATE-MISMATCH"),
        ("/api/Products/1", "REQ-PATH-TEMPLATE-MISMATCH"),
        ("/" + "a" * 2100, "REQ-PATH-INVALID"),
    ],
)
def test_invalid_paths_are_rejected(lab: Lab, path: str, rule: str) -> None:
    assert _rule(lab.request_policy, _request(path=path)) == rule


def test_unregistered_operations_are_rejected(lab: Lab) -> None:
    request = _request(path_template="/api/Secrets", path="/api/Secrets")
    assert _rule(lab.request_policy, request) == "REQ-OPERATION-UNKNOWN"


def test_a_target_without_a_registered_api_surface_receives_nothing() -> None:
    assert _rule(RequestPolicy(ApiSurface()), _request()) == "REQ-NO-API-SURFACE"


def test_path_prefixes_are_matched_on_segment_boundaries() -> None:
    surface = ApiSurface()
    surface.register(TARGET_ID, [("GET", "/apix/data"), ("GET", "/api/data"), ("GET", "/rest/x")])
    policy = RequestPolicy(surface)
    target = make_target(path_prefixes=["/api"])
    policy.check(target, _request(path_template="/api/data", path="/api/data"))
    assert _rule(policy, _request(path_template="/apix/data", path="/apix/data"), target) == (
        "REQ-PATH-OUT-OF-SCOPE"
    )
    assert _rule(policy, _request(path_template="/rest/x", path="/rest/x"), target) == (
        "REQ-PATH-OUT-OF-SCOPE"
    )


def test_excluded_paths_are_rejected_case_insensitively() -> None:
    surface = ApiSurface()
    surface.register(TARGET_ID, [("GET", "/api/admin/reset"), ("GET", "/api/Admin/reset")])
    policy = RequestPolicy(surface)
    for path in ("/api/admin/reset", "/api/Admin/reset"):
        request = _request(path_template=path, path=path)
        assert _rule(policy, request) == "REQ-PATH-EXCLUDED"


@pytest.mark.parametrize(
    ("value", "rule"),
    [
        ("../admin", "REQ-PATH-ENCODED-SEPARATOR"),
        ("..", "REQ-PATH-TRAVERSAL"),
        ("1/../../admin", "REQ-PATH-ENCODED-SEPARATOR"),
        ("1\\admin", "REQ-PATH-ENCODED-SEPARATOR"),
        ("1?x=1", "REQ-PATH-ENCODED-SEPARATOR"),
        ("1#x", "REQ-PATH-ENCODED-SEPARATOR"),
    ],
)
def test_path_parameter_values_cannot_add_segments(lab: Lab, value: str, rule: str) -> None:
    planned = build_request(
        target_id=TARGET_ID,
        scan_id="scan-sec-001",
        endpoint=endpoint("E02"),
        auth_profile="user_a",
        mutations=(ResolvedMutation("path", "id", value, "literal"),),
        object_ids={"user_a": "1"},
    )
    assert _rule(lab.request_policy, planned) == rule


# -- headers, query, body ------------------------------------------------------------------


@pytest.mark.parametrize(
    "header",
    [
        "Host", "host", "X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP", "Forwarded",
        "Transfer-Encoding", "Content-Length", "Connection", "X-HTTP-Method-Override",
        "X-Original-URL", "X-Rewrite-URL", "Proxy-Authorization", "True-Client-IP", "Upgrade",
    ],
)  # fmt: skip
def test_routing_and_smuggling_headers_are_forbidden(lab: Lab, header: str) -> None:
    request = _request(headers=((header, "x"),))
    assert _rule(lab.request_policy, request) == "REQ-HEADER-FORBIDDEN"


@pytest.mark.parametrize(
    ("headers", "rule"),
    [
        ((("X-Test", "a\r\nX-Injected: 1"),), "REQ-HEADER-INJECTION"),
        ((("X-Test", "a\nb"),), "REQ-HEADER-INJECTION"),
        ((("X-Test", "a\x00b"),), "REQ-HEADER-INJECTION"),
        ((("X Test", "a"),), "REQ-HEADER-NAME"),
        ((("X-Test:", "a"),), "REQ-HEADER-NAME"),
        ((("X-Test", "a" * 3000),), "REQ-HEADER-TOO-LONG"),
        (tuple((f"X-H{i}", "a") for i in range(25)), "REQ-HEADER-TOO-MANY"),
    ],
)
def test_header_injection_is_rejected(lab: Lab, headers: tuple, rule: str) -> None:  # type: ignore[type-arg]
    assert _rule(lab.request_policy, _request(headers=headers)) == rule


@pytest.mark.parametrize(
    ("query", "rule"),
    [
        ((("q=1&admin", "x"),), "REQ-QUERY-NAME"),
        ((("q", "a\r\nb"),), "REQ-QUERY-VALUE"),
        ((("q", "a" * 3000),), "REQ-QUERY-VALUE"),
        (tuple((f"p{i}", "1") for i in range(40)), "REQ-QUERY-TOO-MANY"),
    ],
)
def test_invalid_query_parameters_are_rejected(lab: Lab, query: tuple, rule: str) -> None:  # type: ignore[type-arg]
    assert _rule(lab.request_policy, _request(query=query)) == rule


def test_bodies_are_bounded_typed_and_only_on_write_methods(lab: Lab) -> None:
    feedback = {"method": "POST", "path_template": "/api/Feedbacks", "path": "/api/Feedbacks"}
    lab.request_policy.check(
        TARGET, _request(**feedback, body=b"{}", content_type="application/json")
    )
    assert _rule(lab.request_policy, _request(body=b"{}", content_type="application/json")) == (
        "REQ-BODY-NOT-ALLOWED"
    )
    big = b"{" + b" " * 70_000 + b"}"
    assert _rule(
        lab.request_policy, _request(**feedback, body=big, content_type="application/json")
    ) == ("REQ-BODY-TOO-LARGE")
    assert _rule(
        lab.request_policy, _request(**feedback, body=b"<x/>", content_type="application/xml")
    ) == ("REQ-CONTENT-TYPE")


def test_request_built_for_another_target_is_rejected(lab: Lab) -> None:
    assert _rule(lab.request_policy, _request(target_id="other")) == "REQ-TARGET-MISMATCH"


def test_executor_blocks_and_audits_invalid_requests(lab: Lab) -> None:
    test = make_test_case(
        "TC05",
        category=OwaspApiCategory.API1,
        technique_id="api1.adjacent_id_probe",
        mutations=[
            {"location": "header", "name": "X-Forwarded-For", "value": "1", "payload_ref": None}
        ],
        detectors=["status_differential"],
    )
    record = lab.executor().run_test(lab.authorize(test), test, endpoint("E02"))
    assert (record.outcome, record.rule) == ("blocked", "REQ-HEADER-FORBIDDEN")
    assert lab.server.requests == []
    assert lab.audit.events("request.blocked", "denied")[-1]["rule"] == "REQ-HEADER-FORBIDDEN"
