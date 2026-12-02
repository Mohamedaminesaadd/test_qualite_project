"""POST /api/v1/specifications/import: untrusted OpenAPI input, parsed safely, stored safely."""

from __future__ import annotations

from conftest import MOCK_SPEC, Lab, import_mock_spec
from sqlalchemy import select

from aisec_api.db.models import ApiEndpoint, ApiSpecification


def _import(
    lab: Lab,
    content: str,
    *,
    target: str = "mock-library",
    who: str = "alice",
    name: str = "api.yaml",
):  # type: ignore[no-untyped-def]
    return lab.client.post(
        "/api/v1/specifications/import",
        headers=lab.h(who),
        json={"target_id": target, "name": name, "content": content},
    )


def test_import_parses_and_stores_endpoints(lab: Lab) -> None:
    body = import_mock_spec(lab)
    assert body["created"] is True and body["target_id"] == "mock-library"
    assert body["operation_count"] == 5 and len(body["endpoints"]) == 5
    assert {(e["method"], e["path"]) for e in body["endpoints"]} >= {
        ("POST", "/api/auth/login"),
        ("GET", "/api/members/{memberId}"),
    }
    with lab.db.sync_session() as s:
        assert s.scalar(select(ApiSpecification.sha256)) == body["sha256"]
        assert len(s.scalars(select(ApiEndpoint)).all()) == 5
    targets = {
        t["target_id"]: t for t in lab.client.get("/api/v1/targets", headers=lab.h("viewer")).json()
    }
    assert targets["mock-library"]["specifications"][0]["id"] == body["id"]
    events = lab.client.get(
        "/api/v1/audit-logs?action=specification.imported", headers=lab.h("admin")
    ).json()
    assert events[0]["actor"] == "alice" and events[0]["details"]["operations"] == 5


def test_reimporting_identical_content_returns_the_existing_record(lab: Lab) -> None:
    first = import_mock_spec(lab)
    response = _import(lab, MOCK_SPEC.read_text(), name="again.yaml")
    assert response.status_code == 200
    assert response.json()["id"] == first["id"] and response.json()["created"] is False


def test_hostile_or_invalid_documents_are_rejected(lab: Lab) -> None:
    bomb = (
        "a: &a [x,x,x,x,x,x,x,x,x]\n"
        + "".join(
            f"{c}: &{c} [*{p},*{p},*{p},*{p},*{p},*{p},*{p},*{p},*{p}]\n"
            for p, c in zip("abcdefgh", "bcdefghi", strict=True)
        )
        + "openapi: 3.0.0\n"
    )
    cases = {
        "python tag": "openapi: 3.0.0\npaths: !!python/object/apply:os.system ['id']\n",
        "alias bomb": bomb,
        "swagger 2": "swagger: '2.0'\ninfo: {title: x, version: '1'}\npaths: {}\n",
        "no operations": "openapi: 3.0.0\ninfo: {title: x, version: '1'}\npaths: {}\n",
        "not yaml": "{{{{ not yaml ::::",
    }
    for label, content in cases.items():
        response = _import(lab, content)
        assert response.status_code == 422, (label, response.text)


def test_size_limit_and_external_references_are_never_fetched(lab: Lab) -> None:
    huge = "openapi: 3.0.0\n" + "#" * 2_100_000
    assert _import(lab, huge).status_code == 422
    remote = (
        "openapi: 3.0.0\ninfo: {title: r, version: '1'}\npaths:\n  /a:\n    get:\n"
        "      responses:\n        '200': {$ref: 'http://169.254.169.254/latest/meta-data/x.yaml'}\n"
    )
    response = _import(lab, remote, name="remote.yaml")
    assert response.status_code == 201  # imported; the remote $ref is not resolved or fetched
    assert response.json()["warnings"]


def test_tokens_in_imported_documents_are_not_stored(lab: Lab) -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVlLXg"
    content = MOCK_SPEC.read_text() + f'\nx-example-token: "Bearer {jwt}"\n'
    assert _import(lab, content, name="with-token.yaml").status_code == 201
    with lab.db.sync_session() as s:
        stored = " ".join(s.scalars(select(ApiSpecification.content)).all())
    assert jwt not in stored and "<redacted" in stored


def test_unknown_target_and_bad_names(lab: Lab) -> None:
    assert _import(lab, MOCK_SPEC.read_text(), target="prod-shop").status_code == 404
    assert _import(lab, MOCK_SPEC.read_text(), name="../../etc/passwd").status_code == 422
    response = lab.client.post(
        "/api/v1/specifications/import",
        headers=lab.h("alice"),
        json={
            "target_id": "mock-library",
            "name": "x.yaml",
            "url": "http://169.254.169.254/openapi.json",
        },
    )
    assert response.status_code == 422  # there is no URL import: nothing is ever fetched
