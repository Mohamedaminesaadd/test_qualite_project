"""Redirect bypass attempts: redirects are never followed, and escapes are recorded as rejected."""

from __future__ import annotations

import httpx
import pytest

from support.builders import endpoint, make_test_case
from support.security_lab import Lab


def _redirect_to(location: str, status: int = 302):  # type: ignore[no-untyped-def]
    return lambda _request: httpx.Response(status, headers={"Location": location})


def _run(lab: Lab, location: str, status: int = 302):  # type: ignore[no-untyped-def]
    lab.server.routes["/api/Users/2"] = _redirect_to(location, status)
    test = make_test_case("TC01")
    return lab.executor().run_test(lab.authorize(test), test, endpoint("E02"))


@pytest.mark.parametrize(
    "location",
    [
        "http://evil.example/steal",
        "http://169.254.169.254/latest/meta-data/iam/",
        "http://127.0.0.1:8080/admin",
        "http://localhost:8080/",
        "//evil.example/x",  # scheme-relative
        "http://shop.lab:9090/api",  # same host, other port
        "https://shop.lab:8080/api",  # scheme change
        "http://shop.lab.evil.example:8080/api",
        "http://shop.lab:8080@evil.example/",
        "http://10.20.0.5:8080/api",  # the lab IP itself (only registered names)
        "file:///etc/passwd",
        "gopher://shop.lab:8080/_x",
    ],
)
@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_out_of_scope_redirects_are_rejected_and_not_followed(
    lab: Lab, location: str, status: int
) -> None:
    record = _run(lab, location, status)
    assert record.outcome == "sent" and record.status_code == status
    assert record.redirect_blocked is True
    assert len(lab.server.requests) == 1  # never followed
    assert "evil" not in record.response_headers.get("location", "")
    (event,) = lab.audit.events("redirect.rejected", "denied")
    assert event["rule"] in {"REDIRECT-OUT-OF-SCOPE", "REDIRECT-HOST-CHANGE"}


def test_same_origin_redirect_is_recorded_but_not_followed(lab: Lab) -> None:
    record = _run(lab, "/api/Users/1")
    assert record.redirect_blocked is False
    assert record.response_headers["location"] == "/api/Users/1"
    assert len(lab.server.requests) == 1
    (event,) = lab.audit.events("redirect.not_followed")
    assert event["rule"] == "REDIRECT-NOT-FOLLOWED"


def test_redirect_to_a_host_that_rebinds_is_rejected(lab: Lab) -> None:
    # The Location names the registered host, but by then the name points at metadata.
    lab.server.routes["/api/Users/2"] = _redirect_to("http://shop.lab:8080/api/Users/1")
    test = make_test_case("TC01")
    executor = lab.executor()
    auth = lab.authorize(test)

    def rebind_then_redirect(request: httpx.Request) -> httpx.Response:
        lab.resolver.set("shop.lab", ["169.254.169.254"])
        return httpx.Response(302, headers={"Location": "http://shop.lab:8080/api/Users/1"})

    lab.server.routes["/api/Users/2"] = rebind_then_redirect
    record = executor.run_test(auth, test, endpoint("E02"))
    assert record.redirect_blocked is True
    assert len(lab.server.requests) == 1


def test_the_http_client_itself_cannot_follow_redirects(lab: Lab) -> None:
    executor = lab.executor()
    assert executor._client.follow_redirects is False
