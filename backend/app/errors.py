"""Uniform error responses: code, message, optional field_errors, request_id.

Tracebacks and submitted URLs never appear in an error body.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from backend.app.schemas import ErrorResponse, FieldError

log = logging.getLogger("phishguard.api")


class MailboxError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


class APIError(Exception):
    def __init__(self, status: int, code: str, message: str, field_errors: list[FieldError] | None = None):
        self.status = status
        self.code = code
        self.message = message
        self.field_errors = field_errors


def _request_id(request: Request) -> str:
    return getattr(request.state, "request_id", "unknown")


def error_response(request: Request, status: int, code: str, message: str,
                   field_errors: list[FieldError] | None = None) -> JSONResponse:
    body = ErrorResponse(code=code, message=message, field_errors=field_errors, request_id=_request_id(request))
    return JSONResponse(status_code=status, content=body.model_dump(exclude_none=True),
                        headers={"X-Request-ID": body.request_id})


_STATUS_CODES = {400: "bad_request", 404: "not_found", 405: "method_not_allowed", 409: "conflict",
                 413: "payload_too_large", 422: "invalid_input", 503: "unavailable", 504: "timeout"}


def install(app: FastAPI) -> None:
    @app.exception_handler(APIError)
    async def _api_error(request: Request, exc: APIError):
        return error_response(request, exc.status, exc.code, exc.message, exc.field_errors)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):
        fields = []
        for e in exc.errors():
            loc = [str(p) for p in e.get("loc", []) if p != "body"]
            # e["msg"] is safe; e["input"] may contain the submitted URL and is dropped
            fields.append(FieldError(field=".".join(loc) or "body", code=str(e.get("type", "invalid")),
                                     message=str(e.get("msg", "Invalid value."))))
        return error_response(request, 422, "invalid_input", "The request is not valid.", fields)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        code = _STATUS_CODES.get(exc.status_code, "error")
        message = exc.detail if isinstance(exc.detail, str) else code
        return error_response(request, exc.status_code, code, message)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        log.error("unhandled error request_id=%s type=%s", _request_id(request), type(exc).__name__)
        return error_response(request, 500, "internal_error", "Something went wrong. Quote the request ID if you report it.")
