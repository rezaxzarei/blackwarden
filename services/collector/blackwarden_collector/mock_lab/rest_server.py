"""Reusable ephemeral HTTPS Mock REST / RESTCONF / eAPI Server for multi-domain CI lab."""

from __future__ import annotations

import ssl
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aiohttp import web


@dataclass
class MockRestFixture:
    """Declarative HTTP/HTTPS REST endpoint map for a simulated hardware device."""

    name: str
    login_path: str | None = None
    logout_path: str | None = None
    login_token_header: str | None = None
    login_token_json_key: str | None = None
    hsts_enabled: bool = True
    endpoints: dict[str, Any] = field(default_factory=dict)


class MockRestServer:
    """Ephemeral TLS HTTPS aiohttp mock server verifying read-only vendor REST sweeps."""

    def __init__(
        self,
        *,
        fixture: MockRestFixture,
        cert_pem: str,
        key_pem: str,
    ) -> None:
        self._fixture = fixture
        self._cert_pem = cert_pem
        self._key_pem = key_pem
        self._runner: web.AppRunner | None = None
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self.port: int = 0
        self.logout_called: bool = False

    async def start(self) -> int:
        """Start the ephemeral HTTPS server on 127.0.0.1 with an OS-assigned port."""
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", self._handle)

        self._tmpdir = tempfile.TemporaryDirectory()
        cert_file = Path(self._tmpdir.name) / "leaf.crt"
        key_file = Path(self._tmpdir.name) / "leaf.key"
        cert_file.write_text(self._cert_pem, encoding="utf-8")
        key_file.write_text(self._key_pem, encoding="utf-8")

        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(str(cert_file), str(key_file))

        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0, ssl_context=ssl_ctx)
        await site.start()
        sockets = site._server.sockets  # type: ignore[union-attr]
        assert sockets
        self.port = int(sockets[0].getsockname()[1])
        return self.port

    async def stop(self) -> None:
        """Shut down the mock HTTPS server and clean up temporary PEM files."""
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None

    async def _handle(self, request: web.Request) -> web.Response:
        path = request.path
        headers: dict[str, str] = {}
        if self._fixture.hsts_enabled:
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        if (
            self._fixture.login_path
            and path == self._fixture.login_path
            and request.method == "POST"
        ):
            token = f"mock-session-{self._fixture.name}"
            if self._fixture.login_token_header:
                headers[self._fixture.login_token_header] = token
                return web.json_response({"status": "ok"}, status=200, headers=headers)
            if self._fixture.login_token_json_key:
                return web.json_response(
                    {self._fixture.login_token_json_key: token}, status=200, headers=headers
                )
            return web.json_response({"token": token}, status=200, headers=headers)

        if (
            self._fixture.logout_path
            and path == self._fixture.logout_path
            and request.method in ("POST", "DELETE")
        ):
            self.logout_called = True
            return web.Response(status=204, headers=headers)

        if path in self._fixture.endpoints:
            payload = self._fixture.endpoints[path]
            if callable(payload):
                raw_body = await request.json() if request.can_read_body else {}
                return web.json_response(payload(raw_body), status=200, headers=headers)
            return web.json_response(payload, status=200, headers=headers)

        return web.json_response({"error": f"Not found: {path}"}, status=404, headers=headers)
