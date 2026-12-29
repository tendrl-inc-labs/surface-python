"""Every request body the decorator is put in front of gets scanned."""
import asyncio
from types import SimpleNamespace

import pytest

from surface.middleware import ScanMiddleware, scan_request


class Client:
    def __init__(self, action="Block"):
        self.seen, self.action = [], action

    def scan_payload(self, body, label, **kw):
        self.seen.append(body)
        score = SimpleNamespace(threat_level="Malicious", recommended_action=self.action, primary_threat="x")
        return SimpleNamespace(safety_score=score, request_id="r1")


def test_flask_view_is_scanned_and_blocked():
    flask = pytest.importorskip("flask")
    app, client, ran = flask.Flask("t"), Client(), []

    @app.post("/a/<name>")
    @scan_request(client)
    def view(name):
        ran.append(name)
        return "ok"

    res = app.test_client().post("/a/bob", data=b"payload")
    assert (res.status_code, client.seen, ran) == (403, [b"payload"], [])


def test_django_style_request_is_scanned():
    client = Client()
    request = SimpleNamespace(method="POST", headers={}, body=b"payload")

    @scan_request(client)
    def view(request):
        return "ran"

    assert view(request)[1] == 403 and client.seen == [b"payload"]


@pytest.mark.parametrize("asynchronous", [True, False])
def test_fastapi_handler_with_any_request_name(asynchronous):
    fastapi = pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    app, client, ran = fastapi.FastAPI(), Client(), []

    if asynchronous:
        @app.post("/a")
        @scan_request(client)
        async def handler(req: fastapi.Request):
            ran.append(1)
    else:
        @app.post("/a")
        @scan_request(client)
        def handler(req: fastapi.Request):
            ran.append(1)

    res = TestClient(app).post("/a", content=b"payload")
    assert (res.status_code, client.seen, ran) == (403, [b"payload"], [])


def test_no_request_is_refused_when_failing_closed():
    @scan_request(Client(), fail_open=False)
    def handler():
        return "ran"

    assert handler()[1] == 503


async def test_disconnect_mid_body_returns():
    messages = iter([{"type": "http.request", "body": b"part", "more_body": True}, {"type": "http.disconnect"}])
    called = []

    async def receive():
        await asyncio.sleep(0)
        return next(messages, {"type": "http.disconnect"})

    async def app(scope, receive, send):
        called.append(1)

    middleware = ScanMiddleware(app, client=Client())
    scope = {"type": "http", "method": "POST", "path": "/a"}
    await asyncio.wait_for(middleware(scope, receive, None), 2)
    assert called == []
