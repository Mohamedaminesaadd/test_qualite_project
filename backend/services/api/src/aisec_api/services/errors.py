"""Domain errors mapped to HTTP responses by the application's exception handlers."""

from __future__ import annotations


class ApiError(Exception):
    status_code = 400
    code = "bad_request"

    def __init__(
        self, message: str, *, code: str | None = None, status_code: int | None = None
    ) -> None:
        super().__init__(message)
        self.message = message
        if code:
            self.code = code
        if status_code:
            self.status_code = status_code


class NotFound(ApiError):
    status_code, code = 404, "not_found"


class Conflict(ApiError):
    status_code, code = 409, "conflict"


class Forbidden(ApiError):
    status_code, code = 403, "forbidden"


class Unprocessable(ApiError):
    status_code, code = 422, "unprocessable"
