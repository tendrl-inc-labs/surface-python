"""Surface middleware for scanning HTTP request/response bodies.

Provides both a FastAPI/Starlette ASGI middleware and a per-route decorator
for scanning payloads flowing between services or agents.

Usage (ASGI middleware — scans all matching routes)::

    from surface import SurfaceClient
    from surface.middleware import ScanMiddleware

    client = SurfaceClient("your-surface-token")
    app.add_middleware(ScanMiddleware, client=client)  # rejects what Surface recommends blocking

Usage (decorator — per-route control)::

    from surface import SurfaceClient
    from surface.middleware import scan_request

    client = SurfaceClient("your-surface-token")

    @app.post("/agent/receive")
    @scan_request(client, reject=["Malicious", "Suspicious"])
    async def receive_message(request: Request):
        ...
"""

from __future__ import annotations

import functools
import inspect
import logging
import sys
from typing import Any, Callable, Sequence

from .models import SOURCES

logger = logging.getLogger("surface.middleware")

_UNSCANNED = {"error": "security scan unavailable"}


def _rejected(safety_score: Any, reject_levels: set[str]) -> bool:
    """True if the scan's threat level or recommended action is in ``reject_levels``.

    ``reject_levels`` must already be lowercased. Threat levels
    ("clean"/"suspicious"/"malicious") and recommended actions
    ("allow"/"review"/"block") don't overlap, so one set covers both.
    """
    return (
        safety_score.threat_level.lower() in reject_levels
        or safety_score.recommended_action.lower() in reject_levels
    )


def _source_kw(source: str | None) -> dict:
    """scan_payload keyword arguments for a middleware ``source`` setting."""
    if source is None:
        return {}
    if source not in SOURCES:
        raise ValueError(f"source must be one of {', '.join(SOURCES)}")
    return {"context": {"source": source}}


def _looks_like_request(value: Any) -> bool:
    """True for a Starlette/FastAPI, Flask or Django request object."""
    return hasattr(value, "method") and hasattr(value, "headers") and (
        hasattr(value, "body") or hasattr(value, "get_data")
    )


def _find_request(args: tuple, kwargs: dict) -> Any:
    """The request a handler is serving, or None.

    FastAPI and Django pass it as an argument, under any name. Flask views take
    no request argument, so it comes from ``flask.request``.
    """
    for value in (kwargs.get("request"), *args, *kwargs.values()):
        if value is not None and _looks_like_request(value):
            return value
    flask = sys.modules.get("flask")
    if flask is not None and flask.has_request_context():
        return flask.request
    return None


def _sync_body(request: Any) -> bytes:
    """The raw body of a request, from a handler that is not ``async``."""
    if hasattr(request, "get_data"):  # Flask
        return request.get_data()
    body = getattr(request, "body", None)
    if callable(body):  # Starlette: a sync handler runs in a worker thread
        import anyio

        return anyio.from_thread.run(body)
    if isinstance(body, bytes):  # Django
        return body
    return request.data


def _respond(request: Any, status: int, data: dict, headers: dict | None = None) -> Any:
    """A JSON error response in the shape the request's framework expects."""
    kind = type(request).__module__.split(".")[0]
    if kind in ("starlette", "fastapi"):
        from starlette.responses import JSONResponse

        return JSONResponse(data, status_code=status, headers=headers)
    if kind == "django":
        from django.http import JsonResponse

        return JsonResponse(data, status=status, headers=headers)
    return (data, status, headers) if headers else (data, status)


def scan_request(
    client: Any,
    *,
    reject: str | Sequence[str] = ("Block",),
    label: str = "middleware-scan",
    fail_open: bool = True,
    min_size: int = 0,
    on_threat: Callable[..., None] | None = None,
    on_error: Callable[..., None] | None = None,
    source: str | None = None,
) -> Callable:
    """Decorator that scans incoming request bodies before the handler runs.

    Works with both sync and async handlers (FastAPI, Starlette, Flask).

    Args:
        client: SurfaceClient or AsyncSurfaceClient instance.
        reject: Threat levels ("Malicious"/"Suspicious") or recommended actions ("Block"/"Review") to block (default: ["Block"], so whatever Surface recommends blocking is rejected: Malicious, Risky, or a type the profile refuses).
        label: Label for the scan in history.
        fail_open: If True (default), pass requests through when scanner is unavailable.
        min_size: Minimum body size to scan (skip smaller payloads).
        on_threat: Callback when a threat is detected. Receives (request, scan_result).
        on_error: Callback when scanning fails. Receives (request, error).
        source: Who wrote the body: "user_prompt" for a chat or agent endpoint
            your own users type into (a prompt-injection match there is held
            for Review, not blocked, unless the client is strict), "content" for
            text from elsewhere that an agent will read. Omit if unknown.
    """
    reject_levels = {reject.lower()} if isinstance(reject, str) else {r.lower() for r in reject}
    scan_kw = _source_kw(source)

    def _no_request(func: Callable) -> Any:
        logger.warning(
            "scan_request: %s has no request object, so nothing was scanned. "
            "Give the handler a Request parameter.",
            getattr(func, "__name__", "handler"),
        )
        return None if fail_open else (_UNSCANNED, 503)

    def _unavailable(request: Any, error: Exception) -> Any:
        if on_error:
            on_error(request, error)
        return None if fail_open else _respond(request, 503, _UNSCANNED)

    def _verdict(request: Any, result: Any) -> Any:
        if not (hasattr(result, "safety_score") and _rejected(result.safety_score, reject_levels)):
            return None
        if on_threat:
            on_threat(request, result)
        scan_id = getattr(result, "request_id", "") or ""
        return _respond(
            request,
            403,
            {
                "error": "request blocked by security scan",
                "threatLevel": result.safety_score.threat_level,
                "threat": result.safety_score.primary_threat,
            },
            {"X-Surface-Scan-Id": scan_id} if scan_id else None,
        )

    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            request = _find_request(args, kwargs)
            if request is None:
                return _no_request(func) or await func(*args, **kwargs)

            try:
                body = getattr(request, "body", None)
                body = await body() if inspect.iscoroutinefunction(body) else _sync_body(request)
                if len(body) == 0 or len(body) < min_size:
                    return await func(*args, **kwargs)
                result = client.scan_payload(body, label, **scan_kw)
                if inspect.isawaitable(result):
                    result = await result
            except Exception as e:
                return _unavailable(request, e) or await func(*args, **kwargs)

            return _verdict(request, result) or await func(*args, **kwargs)

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            request = _find_request(args, kwargs)
            if request is None:
                return _no_request(func) or func(*args, **kwargs)

            try:
                body = _sync_body(request)
                if len(body) == 0 or len(body) < min_size:
                    return func(*args, **kwargs)
                result = client.scan_payload(body, label, **scan_kw)
                if inspect.isawaitable(result):
                    result.close()
                    raise TypeError("a sync handler needs SurfaceClient, not AsyncSurfaceClient")
            except Exception as e:
                return _unavailable(request, e) or func(*args, **kwargs)

            return _verdict(request, result) or func(*args, **kwargs)

        if inspect.iscoroutinefunction(func):
            return async_wrapper
        return sync_wrapper

    return decorator


class ScanMiddleware:
    """ASGI middleware that scans request bodies for threats.

    Scans all requests matching the configured paths. Threats are blocked
    with a 403 response. Scanner failures pass through by default (fail-open).

    Usage::

        from surface import SurfaceClient
        from surface.middleware import ScanMiddleware

        client = SurfaceClient("your-surface-token")
        app.add_middleware(
            ScanMiddleware,
            client=client,
            reject=["Malicious", "Suspicious"],
            paths=["/api/*", "/agent/*"],
        )
    """

    def __init__(
        self,
        app: Any,
        *,
        client: Any,
        reject: str | Sequence[str] = ("Block",),
        paths: Sequence[str] | None = None,
        label: str = "middleware-scan",
        fail_open: bool = True,
        min_size: int = 0,
        on_threat: Callable[..., None] | None = None,
        on_error: Callable[..., None] | None = None,
        source: str | None = None,
    ):
        self.app = app
        self._scan_kw = _source_kw(source)
        self.client = client
        self.reject_levels = {reject.lower()} if isinstance(reject, str) else {r.lower() for r in reject}
        self.paths = paths
        self.label = label
        self.fail_open = fail_open
        self.min_size = min_size
        self.on_threat = on_threat
        self.on_error = on_error

    def _path_matches(self, path: str) -> bool:
        if not self.paths:
            return True
        for pattern in self.paths:
            if pattern.endswith("*"):
                if path.startswith(pattern[:-1]):
                    return True
            elif path == pattern:
                return True
        return False

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = scope.get("method", "GET")

        # Only scan methods that have bodies
        if method not in ("POST", "PUT", "PATCH") or not self._path_matches(path):
            await self.app(scope, receive, send)
            return

        # Collect the request body
        body_parts: list[bytes] = []
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return  # the client left mid-body; there is no one to answer
            if message["type"] == "http.request":
                body_parts.append(message.get("body", b""))
                if not message.get("more_body", False):
                    break

        body = b"".join(body_parts)

        # Skip small payloads
        if len(body) < self.min_size or len(body) == 0:
            # Replay the body
            body_sent = False

            async def replay_receive() -> dict:
                nonlocal body_sent
                if not body_sent:
                    body_sent = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            await self.app(scope, replay_receive, send)
            return

        # Scan the body
        try:
            if hasattr(self.client, "__aenter__"):
                result = await self.client.scan_payload(body, self.label, **self._scan_kw)
            else:
                result = self.client.scan_payload(body, self.label, **self._scan_kw)
        except Exception as e:
            if self.on_error:
                self.on_error(path, e)
            if not self.fail_open:
                await self._send_json(send, 503, {"error": "security scan unavailable"})
                return
            result = None

        # Check for threats
        if result and hasattr(result, "safety_score"):
            if _rejected(result.safety_score, self.reject_levels):
                if self.on_threat:
                    self.on_threat(path, result)
                await self._send_json(
                    send,
                    403,
                    {
                        "error": "request blocked by security scan",
                        "threatLevel": result.safety_score.threat_level,
                        "threat": result.safety_score.primary_threat,
                    },
                    headers={
                        "x-surface-scan-id": getattr(result, "request_id", "") or ""
                    },
                )
                return

        # Body is clean — replay it to the app
        body_sent = False

        async def replay_receive() -> dict:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay_receive, send)

    @staticmethod
    async def _send_json(
        send: Any,
        status: int,
        data: dict,
        headers: dict[str, str] | None = None,
    ) -> None:
        import json

        body = json.dumps(data).encode()
        response_headers = [
            [b"content-type", b"application/json"],
            [b"content-length", str(len(body)).encode()],
        ]
        if headers:
            for k, v in headers.items():
                if v:
                    response_headers.append([k.encode(), v.encode()])

        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": response_headers,
            }
        )
        await send({"type": "http.response.body", "body": body})
