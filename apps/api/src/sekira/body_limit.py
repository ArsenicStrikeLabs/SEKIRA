"""ASGI request-body limiter that also handles chunked requests."""

from __future__ import annotations

from typing import Any

from starlette.datastructures import Headers

from sekira.errors import error_response


class BodyLimitMiddleware:
    """Reject bodies larger than the configured limit before route handling."""

    def __init__(self, app: Any, *, max_body_size: int) -> None:
        self.app = app
        self.max_body_size = max_body_size

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        content_length = headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > self.max_body_size:
                    await error_response(
                        413, "payload_too_large", "request body is too large", None
                    )(scope, receive, send)
                    return
            except ValueError:
                await error_response(400, "bad_request", "invalid Content-Length", None)(
                    scope, receive, send
                )
                return

        if headers.get("transfer-encoding") is None and content_length is None:
            await self.app(scope, receive, send)
            return

        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            body = message.get("body", b"")
            total += len(body)
            if total > self.max_body_size:
                await error_response(413, "payload_too_large", "request body is too large", None)(
                    scope, receive, send
                )
                return
            chunks.append(body)
            if not message.get("more_body", False):
                break

        replayed = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": b"".join(chunks), "more_body": False}
            result: dict[str, Any] = await receive()
            return result

        await self.app(scope, replay_receive, send)
