"""Async HTTPS Mock Redfish BMC server enforcing session limits and read-only verification."""

from __future__ import annotations

import secrets
import ssl
import tempfile
from pathlib import Path

from aiohttp import web

from blackwarden_collector.mock_lab.fixtures import MockBmcFixture


class MockRedfishServer:
    """Simulates a real HTTPS Redfish BMC on `127.0.0.1:0` with session-cap enforcement."""

    def __init__(
        self,
        *,
        fixture: MockBmcFixture,
        cert_pem: str,
        key_pem: str,
        max_sessions: int = 4,
    ) -> None:
        self._fixture = fixture
        self._cert_pem = cert_pem
        self._key_pem = key_pem
        self._max_sessions = max_sessions
        self._sessions: dict[str, str] = {}  # session_id -> auth_token
        self._write_attempts_blocked: int = 0
        self._temp_dir: tempfile.TemporaryDirectory[str] | None = None
        self._runner: web.AppRunner | None = None
        self._port: int = 0

    @property
    def active_session_count(self) -> int:
        return len(self._sessions)

    @property
    def write_attempts_blocked(self) -> int:
        return self._write_attempts_blocked

    @property
    def port(self) -> int:
        return self._port

    async def start(self) -> int:
        app = web.Application()
        app.router.add_route("*", "/{path:.*}", self._handle_request)

        self._temp_dir = tempfile.TemporaryDirectory(prefix="blackwarden-mock-tls-")
        cert_path = Path(self._temp_dir.name) / "cert.pem"
        key_path = Path(self._temp_dir.name) / "key.pem"
        cert_path.write_text(self._cert_pem, encoding="utf-8")
        key_path.write_text(self._key_pem, encoding="utf-8")

        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))

        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, host="127.0.0.1", port=0, ssl_context=ssl_ctx)
        await site.start()

        assert site._server is not None
        sockets = getattr(site._server, "sockets", None)
        assert sockets is not None
        self._port = int(sockets[0].getsockname()[1])
        return self._port

    async def stop(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
        if self._temp_dir is not None:
            self._temp_dir.cleanup()
            self._temp_dir = None

    def _base_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self._fixture.hsts_enabled:
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return headers

    async def _handle_request(self, request: web.Request) -> web.Response:
        path = request.path.rstrip("/") or "/"
        headers = self._base_headers()

        # Session login (POST /redfish/v1/SessionService/Sessions)
        if request.method == "POST" and path == "/redfish/v1/SessionService/Sessions":
            if len(self._sessions) >= self._max_sessions:
                return web.json_response(
                    {"error": {"message": "Maximum concurrent BMC sessions exceeded"}},
                    status=503,
                    headers=headers,
                )
            body = await request.json()
            if (
                body.get("UserName") == self._fixture.readonly_username
                and body.get("Password") == self._fixture.readonly_password
            ):
                sid = secrets.token_hex(8)
                token = secrets.token_hex(16)
                self._sessions[sid] = token
                location = f"/redfish/v1/SessionService/Sessions/{sid}"
                return web.json_response(
                    {"@odata.id": location, "Id": sid, "UserName": body["UserName"]},
                    status=201,
                    headers={**headers, "X-Auth-Token": token, "Location": location},
                )
            return web.json_response({"error": {"message": "Unauthorized"}}, status=401)

        # Session logout (DELETE /redfish/v1/SessionService/Sessions/{sid})
        if request.method == "DELETE" and path.startswith("/redfish/v1/SessionService/Sessions/"):
            sid = path.rsplit("/", 1)[-1]
            req_token: str | None = request.headers.get("X-Auth-Token")
            if sid in self._sessions and req_token is not None and self._sessions[sid] == req_token:
                del self._sessions[sid]
                return web.Response(status=204, headers=headers)
            return web.Response(status=404, headers=headers)

        # Explicitly reject and count any non-GET configuration write attempts!
        if request.method != "GET":
            self._write_attempts_blocked += 1
            return web.json_response(
                {"error": {"message": "Write operations forbidden in read-only Mock BMC"}},
                status=405,
                headers=headers,
            )

        # ServiceRoot is unauthenticated per DMTF Redfish spec
        if path == "/redfish/v1":
            return web.json_response(self._fixture.resources["/redfish/v1"], headers=headers)

        # All other resources require an active Redfish session token
        auth_token: str | None = request.headers.get("X-Auth-Token")
        if auth_token is None or auth_token not in self._sessions.values():
            return web.json_response(
                {"error": {"message": "Authentication required"}},
                status=401,
                headers=headers,
            )

        resource = self._fixture.resources.get(path)
        if resource is None:
            return web.json_response({"error": {"message": "Not Found"}}, status=404)
        return web.json_response(resource, headers=headers)
