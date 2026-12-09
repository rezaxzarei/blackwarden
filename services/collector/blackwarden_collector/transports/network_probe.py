"""Passive HTTP redirect and SSH identification banner probes (strictly read-only)."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

import httpx


@dataclass(frozen=True, slots=True)
class HttpExposureResult:
    """Result of checking plaintext HTTP exposure and HTTPS redirect enforcement."""

    http_enabled: bool
    redirects_to_https: bool | None = None


@dataclass(frozen=True, slots=True)
class SshBannerResult:
    """Result of passive SSH server banner inspection (zero authentication attempts)."""

    ssh_enabled: bool
    banner: str | None = None


class PassiveNetworkProbe:
    """Executes non-intrusive HTTP redirect and SSH banner checks."""

    def __init__(self, *, timeout_seconds: float = 3.0) -> None:
        self._timeout = timeout_seconds

    async def probe_http_redirect(
        self,
        *,
        host_ip: str,
        http_port: int = 80,
    ) -> HttpExposureResult:
        """Check if plaintext HTTP responds and whether it redirects immediately to HTTPS."""
        url = f"http://{host_ip}:{http_port}/"
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(self._timeout),
                follow_redirects=False,
            ) as client:
                resp = await client.get(url)
        except httpx.HTTPError:
            return HttpExposureResult(http_enabled=False, redirects_to_https=None)

        location = resp.headers.get("Location", "")
        redirects_https = resp.status_code in (301, 302, 307, 308) and location.lower().startswith(
            "https://"
        )
        return HttpExposureResult(http_enabled=True, redirects_to_https=redirects_https)

    async def probe_ssh_banner(
        self,
        *,
        host_ip: str,
        ssh_port: int = 22,
    ) -> SshBannerResult:
        """Read only the initial SSH identification string without initiating authentication."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host=host_ip, port=ssh_port),
                timeout=self._timeout,
            )
        except (TimeoutError, OSError):
            return SshBannerResult(ssh_enabled=False, banner=None)

        try:
            raw_line = await asyncio.wait_for(reader.readline(), timeout=self._timeout)
            banner = raw_line.decode("utf-8", errors="replace").strip()
            return SshBannerResult(ssh_enabled=True, banner=banner or None)
        except (TimeoutError, OSError):
            return SshBannerResult(ssh_enabled=True, banner=None)
        finally:
            writer.close()
            await writer.wait_closed()
