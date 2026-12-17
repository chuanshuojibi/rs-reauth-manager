"""Single-session requests adapter for the private CPR worker pipe."""
import base64
import io
import json
import sys
from http.client import HTTPMessage
from types import SimpleNamespace
from urllib.parse import urlsplit

import requests
from urllib3 import HTTPResponse
from urllib3._collections import HTTPHeaderDict


def encode(value):
    if isinstance(value, str):
        value = value.encode("latin-1")
    return base64.b64encode(value).decode("ascii")


class HostAdapter(requests.adapters.HTTPAdapter):
    def __init__(self, emit):
        super().__init__(max_retries=0)
        self.emit = emit

    def send(self, request, **kwargs):
        page = urlsplit(request.url)
        if page.scheme != "https" or page.netloc not in {"chatgpt.com", "auth.openai.com", "sentinel.openai.com"}:
            raise ValueError("authorization")
        body = request.body or b""
        if isinstance(body, str):
            body = body.encode("utf-8")
        if not isinstance(body, bytes) or len(body) > 131072:
            raise ValueError("protocol")
        # Only the Rust parent knows the selected proxy ID. The pipe never carries proxy credentials.
        self.emit("proxy_http", request={
            "method": request.method, "url": request.url,
            "headers": [[name, encode(value)] for name, value in request.headers.items()],
            "body": encode(body),
        })
        line = sys.stdin.readline(12 * 1024 * 1024)
        if not line.endswith("\n"):
            raise ConnectionError("proxy")
        reply = json.loads(line)
        headers, message = HTTPHeaderDict(), HTTPMessage()
        for name, encoded in reply["headers"]:
            value = base64.b64decode(encoded, validate=True).decode("latin-1")
            headers.add(name, value)
            message.add_header(name, value)
        raw = HTTPResponse(
            status=reply["status"], headers=headers, preload_content=False,
            body=io.BytesIO(base64.b64decode(reply["body"], validate=True)),
        )
        # requests extracts cookies from the original multi-value HTTP headers, including redirects.
        raw._original_response = SimpleNamespace(msg=message, isclosed=lambda: True)
        return self.build_response(request, raw)


class HostSession(requests.Session):
    def __init__(self, emit):
        super().__init__()
        self.trust_env = False
        self.adapters.clear()
        self.mount("https://", HostAdapter(emit))

    def request(self, method, url, **kwargs):
        # CPR owns the TLS connection. This option belongs to the local curl transport.
        kwargs.pop("impersonate", None)
        return super().request(method, url, **kwargs)


def prepare_session(session, proxy, emit):
    if proxy != "cpr":
        if isinstance(session, requests.Session):
            session.mount("https://", requests.adapters.HTTPAdapter(max_retries=0))
        return session
    try:
        managed = HostSession(emit)
        managed.headers.update(session.headers)
        managed.headers["Accept-Encoding"] = "gzip, deflate"
        managed.cookies.update(getattr(session.cookies, "jar", session.cookies))
        return managed
    finally:
        session.close()
