"""The API's error contract.

Every error is {"error": {"code", "message", "request_id"}}. Codes are stable, so
clients and tests can rely on them. Messages never carry internal detail: stack
traces and SQL errors go to the server log, tied to the response by request_id.
"""

import logging
from enum import StrEnum

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.http import API_SECURITY_HEADERS, request_id_of
from app.repositories.base import RepositoryUnavailable

logger = logging.getLogger("forensicvault.errors")


class ErrorCode(StrEnum):
    AUTH_REQUIRED = "AUTH_REQUIRED"
    AUTH_INVALID_CREDENTIALS = "AUTH_INVALID_CREDENTIALS"
    FORBIDDEN = "FORBIDDEN"
    CSRF_FAILED = "CSRF_FAILED"
    RATE_LIMITED = "RATE_LIMITED"
    VALIDATION_FAILED = "VALIDATION_FAILED"
    BAD_REQUEST = "BAD_REQUEST"
    NOT_FOUND = "NOT_FOUND"
    CONFLICT = "CONFLICT"
    METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"
    PAYLOAD_TOO_LARGE = "PAYLOAD_TOO_LARGE"
    SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"
    INTERNAL_ERROR = "INTERNAL_ERROR"


class ApiError(Exception):
    def __init__(
        self,
        status_code: int,
        code: ErrorCode,
        message: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(code.value)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.headers = headers


def forbidden() -> ApiError:
    """The one denial every caller sees, so it never confirms a resource exists."""
    return ApiError(403, ErrorCode.FORBIDDEN, "You do not have access to this resource.")


def auth_required() -> ApiError:
    return ApiError(401, ErrorCode.AUTH_REQUIRED, "Sign in to continue.")


def conflict(message: str) -> ApiError:
    """Another request changed the record first. The client should reload and retry."""
    return ApiError(409, ErrorCode.CONFLICT, message)


def error_body(
    code: ErrorCode, message: str, request_id: str | None, **extra: object
) -> dict[str, object]:
    return {"error": {"code": code.value, "message": message, "request_id": request_id, **extra}}


def _respond(
    request: Request,
    status_code: int,
    code: ErrorCode,
    message: str,
    headers: dict[str, str] | None = None,
    **extra: object,
) -> JSONResponse:
    return JSONResponse(
        error_body(code, message, request_id_of(request), **extra),
        status_code=status_code,
        headers=headers,
    )


_STATUS_TO_ERROR = {
    400: (ErrorCode.BAD_REQUEST, "The request could not be processed."),
    401: (ErrorCode.AUTH_REQUIRED, "Sign in to continue."),
    403: (ErrorCode.FORBIDDEN, "You do not have access to this resource."),
    404: (ErrorCode.NOT_FOUND, "Not found."),
    405: (ErrorCode.METHOD_NOT_ALLOWED, "That method is not allowed here."),
    409: (ErrorCode.CONFLICT, "The record was changed by another request."),
    413: (ErrorCode.PAYLOAD_TOO_LARGE, "The request body is too large."),
}


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    def handle_api_error(request: Request, error: ApiError) -> JSONResponse:
        return _respond(request, error.status_code, error.code, error.message, error.headers)

    @app.exception_handler(RequestValidationError)
    def handle_validation(request: Request, error: RequestValidationError) -> JSONResponse:
        # Field locations and error types only. Pydantic's own messages and "input"
        # would echo what was submitted, which on the login route is a password.
        fields = [
            {"field": ".".join(str(part) for part in item["loc"]), "type": item["type"]}
            for item in error.errors()
        ]
        _audit_rejected_input(request, fields)
        return _respond(
            request,
            422,
            ErrorCode.VALIDATION_FAILED,
            "The request failed validation.",
            fields=fields,
        )

    @app.exception_handler(StarletteHTTPException)
    def handle_http_exception(request: Request, error: StarletteHTTPException) -> JSONResponse:
        code, message = _STATUS_TO_ERROR.get(
            error.status_code, (ErrorCode.BAD_REQUEST, "The request could not be processed.")
        )
        return _respond(request, error.status_code, code, message, error.headers)

    @app.exception_handler(RepositoryUnavailable)
    def handle_repository_down(request: Request, error: RepositoryUnavailable) -> JSONResponse:
        logger.error("database unavailable request_id=%s", request_id_of(request), exc_info=error)
        return _respond(
            request,
            503,
            ErrorCode.SERVICE_UNAVAILABLE,
            "The service is temporarily unavailable. Try again shortly.",
            headers={"Retry-After": "5"},
        )

    @app.exception_handler(Exception)
    def handle_unexpected(request: Request, error: Exception) -> JSONResponse:
        # This handler runs outside the middleware stack, so add the headers here.
        logger.error("unhandled error request_id=%s", request_id_of(request), exc_info=error)
        request_id = request_id_of(request)
        return JSONResponse(
            error_body(ErrorCode.INTERNAL_ERROR, "Something went wrong on our side.", request_id),
            status_code=500,
            headers={**API_SECURITY_HEADERS, "X-Request-ID": request_id or ""},
        )


def _audit_rejected_input(request: Request, fields: list[dict[str, str]]) -> None:
    """Log input that failed schema validation: which fields and why, never the values.

    Protected routes authenticate before the body is validated, so these entries
    come from signed-in users or the login form. A failed write is logged to the
    console and does not change the 422 the client gets.
    """
    from app.services import audit  # imported here: audit depends on this module

    route = request.scope.get("route")
    try:
        audit.record(
            request.app.state.repository,
            request,
            action="request.rejected",
            outcome="denied",
            rule="input.schema_invalid",
            details={
                "method": request.method,
                "route": getattr(route, "path", "unmatched"),
                "fields": fields[:20],
            },
        )
    except Exception:  # noqa: BLE001 - the client still needs its 422
        logger.warning("could not audit rejected input request_id=%s", request_id_of(request))
