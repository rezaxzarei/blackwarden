"""Reusable read-only HTTPS Vendor REST / XML / JSON-RPC transport driver.

Used across Storage & SAN (NetApp ONTAP, Pure Purity, Brocade FOS, IBM FlashSystem,
Dell PowerStore, HPE Alletra, Huawei OceanStor), Network Fabrics (Arista eAPI,
RESTCONF, Nokia JSON-RPC), and Security Appliances (FortiOS, PAN-OS, Gaia, F5 iControl).

Security invariants:
- Strictly enforces validated IP + Enterprise TLS context (never disables cert verification).
- Never follows HTTP redirects (prevents SSRF redirect pivot).
- Only issues GET requests for telemetry (plus explicit login/logout session lifecycle
  or read-only JSON-RPC queries where mandated by the vendor protocol).
- Guarantees session teardown in `finally:` blocks.
"""

from __future__ import annotations

import base64
import ssl
from dataclasses import dataclass, field
from typing import Any

import httpx

from blackwarden_collector.config import BmcCredential


@dataclass(frozen=True, slots=True)
class RestEndpointSpec:
    """Declarative specification for one read-only REST/JSON-RPC query."""

    key: str
    path: str
    method: str = "GET"
    json_body: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class RestAuthSpec:
    """Declarative authentication and teardown strategy for a vendor REST API."""

    mode: str = "basic"  # "basic" | "session_post" | "bearer_header" | "api_key_header"
    login_path: str | None = None
    logout_path: str | None = None
    auth_header_name: str = "X-Auth-Token"
    response_header_name: str | None = None
    response_json_field: str | None = None
    header_prefix: str = ""
    login_body_style: str = "username_password"  # "username_password" | "empty_basic" | "api_token"


@dataclass
class RawRestCollection:
    """Collected read-only JSON/text payloads from a vendor REST/RESTCONF/eAPI endpoint."""

    endpoints: dict[str, Any] = field(default_factory=dict)
    hsts_header_present: bool = False
    session_properly_closed: bool | None = None
    warnings: list[str] = field(default_factory=list)


class VendorRestTransport:
    """Read-only HTTPS REST client with strict path validation and session cleanup."""

    def __init__(self, *, timeout_seconds: float = 8.0) -> None:
        self._timeout = httpx.Timeout(timeout_seconds, connect=min(timeout_seconds, 4.0))

    @staticmethod
    def _validate_path(path: str) -> str:
        if not path.startswith("/") or "://" in path or ".." in path.split("/"):
            raise ValueError(f"Unsafe REST resource path rejected: {path!r}")
        return path

    async def collect(
        self,
        *,
        host_ip: str,
        port: int,
        ssl_context: ssl.SSLContext,
        endpoints: list[RestEndpointSpec],
        auth: RestAuthSpec | None = None,
        credential: BmcCredential | None = None,
        server_hostname: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> RawRestCollection:
        """Execute a strictly read-only collection plan against a validated HTTPS endpoint."""
        result = RawRestCollection()
        host_part = f"[{host_ip}]" if ":" in host_ip else host_ip
        base_url = f"https://{host_part}:{port}"

        headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": "Blackwarden-EdgeCollector/2.0 (ReadOnly)",
        }
        if server_hostname and server_hostname != host_ip:
            headers["Host"] = server_hostname
        if extra_headers:
            headers.update(extra_headers)

        auth_spec = auth or RestAuthSpec(mode="basic")
        session_token: str | None = None

        async with httpx.AsyncClient(
            base_url=base_url,
            verify=ssl_context,
            timeout=self._timeout,
            follow_redirects=False,
        ) as client:
            try:
                # 1. Authenticate cleanly using the vendor's read-only auth flow
                if credential is not None:
                    if auth_spec.mode == "basic":
                        b64 = base64.b64encode(
                            f"{credential.username}:{credential.password}".encode()
                        ).decode("ascii")
                        headers["Authorization"] = f"Basic {b64}"
                    elif auth_spec.mode == "bearer_header":
                        headers[auth_spec.auth_header_name] = (
                            f"{auth_spec.header_prefix}{credential.password}"
                        )
                    elif auth_spec.mode == "api_key_header":
                        headers[auth_spec.auth_header_name] = credential.password
                    elif auth_spec.mode == "session_post" and auth_spec.login_path:
                        session_token = await self._login_session(
                            client=client,
                            auth_spec=auth_spec,
                            credential=credential,
                            headers=headers,
                            warnings=result.warnings,
                        )
                        if session_token:
                            headers[auth_spec.auth_header_name] = (
                                f"{auth_spec.header_prefix}{session_token}"
                            )

                # 2. Fetch every read-only endpoint in sequence (concurrency=1 per target)
                for ep in endpoints:
                    safe_path = self._validate_path(ep.path)
                    try:
                        if ep.method.upper() == "POST":
                            resp = await client.post(
                                safe_path, json=ep.json_body or {}, headers=headers
                            )
                        else:
                            resp = await client.get(safe_path, headers=headers)
                        if "strict-transport-security" in {k.lower() for k in resp.headers}:
                            result.hsts_header_present = True
                        if resp.status_code == 200:
                            try:
                                result.endpoints[ep.key] = resp.json()
                            except ValueError:
                                result.endpoints[ep.key] = {"raw_text": resp.text[:4096]}
                        else:
                            result.warnings.append(
                                f"REST {ep.method} {safe_path} returned HTTP {resp.status_code}"
                            )
                    except httpx.HTTPError as exc:
                        result.warnings.append(
                            f"REST {ep.method} {safe_path} failed: {type(exc).__name__}"
                        )
            finally:
                # 3. Guaranteed session logout when session_post auth was used
                if session_token and auth_spec.logout_path:
                    try:
                        safe_logout = self._validate_path(auth_spec.logout_path)
                        logout_resp = await client.post(safe_logout, headers=headers)
                        result.session_properly_closed = logout_resp.status_code in (
                            200,
                            202,
                            204,
                        )
                    except httpx.HTTPError:
                        result.session_properly_closed = False
                        result.warnings.append("Failed to cleanly close vendor REST session")

        return result

    async def _login_session(
        self,
        *,
        client: httpx.AsyncClient,
        auth_spec: RestAuthSpec,
        credential: BmcCredential,
        headers: dict[str, str],
        warnings: list[str],
    ) -> str | None:
        assert auth_spec.login_path is not None
        safe_login = self._validate_path(auth_spec.login_path)
        login_headers = dict(headers)
        body: dict[str, Any] | None = None

        if auth_spec.login_body_style == "empty_basic":
            b64 = base64.b64encode(f"{credential.username}:{credential.password}".encode()).decode(
                "ascii"
            )
            login_headers["Authorization"] = f"Basic {b64}"
        elif auth_spec.login_body_style == "api_token":
            login_headers["api-token"] = credential.password
        else:
            body = {"username": credential.username, "password": credential.password}

        try:
            resp = await client.post(safe_login, json=body, headers=login_headers)
            if resp.status_code not in (200, 201, 204):
                warnings.append(f"Vendor REST login {safe_login} returned HTTP {resp.status_code}")
                return None
            if auth_spec.response_header_name:
                tok = resp.headers.get(auth_spec.response_header_name)
                if isinstance(tok, str) and tok:
                    return tok
            if auth_spec.response_json_field:
                data = resp.json()
                if isinstance(data, dict):
                    val = data.get(auth_spec.response_json_field)
                    if isinstance(val, str) and val:
                        return val
            return None
        except (httpx.HTTPError, ValueError) as exc:
            warnings.append(f"Vendor REST login {safe_login} failed: {type(exc).__name__}")
            return None
