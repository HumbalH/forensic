"""ASGI middleware: request IDs, security headers and request body limits."""

import json
import re
import uuid

from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

API_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
}

# Evidence chunks are the only requests allowed past the JSON size limit.
_CHUNK_PATH = re.compile(r"^/api/v1/cases/[^/]+/evidence/[^/]+/chunks/[^/]+$")


def request_id_of(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


class RequestContextMiddleware:
    """Give each request a server-generated ID and add security headers.

    The ID is never taken from the client, so it cannot be used to forge log lines.
    """

    def __init__(self, app: ASGIApp, *, send_hsts: bool) -> None:
        self.app = app
        self.headers = dict(API_SECURITY_HEADERS)
        if send_hsts:
            self.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {name.lower() for name, _ in headers}
                for name, value in {**self.headers, "X-Request-ID": request_id}.items():
                    if name.lower().encode() not in existing:
                        headers.append((name.encode(), value.encode()))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, send_with_headers)


class BodyLimitMiddleware:
    """Refuse oversized bodies before any route parses them.

    The body is counted as it arrives rather than trusting Content-Length, which a
    client can omit by using chunked transfer encoding.
    """

    def __init__(self, app: ASGIApp, *, json_limit: int, chunk_limit: int) -> None:
        self.app = app
        self.json_limit = json_limit
        self.chunk_limit = chunk_limit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        limit = self.chunk_limit if _CHUNK_PATH.match(scope["path"]) else self.json_limit
        messages: list[Message] = []
        received = 0
        while True:
            message = await receive()
            if message["type"] != "http.request":
                messages.append(message)
                break
            received += len(message.get("body", b""))
            if received > limit:
                await self._send_too_large(scope, send)
                return
            messages.append(message)
            if not message.get("more_body", False):
                break

        async def replay() -> Message:
            return messages.pop(0) if messages else await receive()

        await self.app(scope, replay, send)

    @staticmethod
    async def _send_too_large(scope: Scope, send: Send) -> None:
        body = json.dumps(
            {
                "error": {
                    "code": "PAYLOAD_TOO_LARGE",
                    "message": "The request body is too large.",
                    "request_id": scope.get("state", {}).get("request_id"),
                }
            }
        ).encode()
        await send(
            {
                "type": "http.response.start",
                "status": 413,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode()),
                    (b"connection", b"close"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
