"""Phase 2 tests for UDP RMCP+ IPMI probe, HTTP redirect probe, and SSH banner probe."""

from __future__ import annotations

import asyncio

from aiohttp import web
from blackwarden_collector.mock_lab import MockIpmiServer
from blackwarden_collector.transports.ipmi import IpmiProbeTransport
from blackwarden_collector.transports.network_probe import PassiveNetworkProbe


def test_ipmi_udp_probe_distinguishes_cipher_zero_vulnerable_vs_hardened() -> None:
    async def _run() -> None:
        vuln_srv = MockIpmiServer(
            cipher_suite_zero_enabled=True,
            anonymous_login_enabled=True,
        )
        safe_srv = MockIpmiServer(
            cipher_suite_zero_enabled=False,
            anonymous_login_enabled=False,
            ipmi_v15_enabled=False,
        )
        vuln_port = await vuln_srv.start()
        safe_port = await safe_srv.start()
        try:
            probe = IpmiProbeTransport(timeout_seconds=1.5)

            vuln_res = await probe.probe(host_ip="127.0.0.1", port=vuln_port)
            assert vuln_res.responded is True
            assert vuln_res.ipmi_v20_supported is True
            assert vuln_res.cipher_suite_zero_enabled is True
            assert vuln_res.anonymous_login_enabled is True
            assert vuln_res.rakp_hash_disclosure_risk is True

            safe_res = await probe.probe(host_ip="127.0.0.1", port=safe_port)
            assert safe_res.responded is True
            assert safe_res.ipmi_v20_supported is True
            assert safe_res.cipher_suite_zero_enabled is False
            assert safe_res.anonymous_login_enabled is False
            assert safe_res.rakp_hash_disclosure_risk is False
        finally:
            vuln_srv.stop()
            safe_srv.stop()

    asyncio.run(_run())


def test_passive_http_redirect_and_ssh_banner_probes() -> None:
    async def _run() -> None:
        # 1. Start ephemeral HTTP server returning 301 -> https://
        async def _redirect_handler(_req: web.Request) -> web.Response:
            return web.Response(status=301, headers={"Location": "https://127.0.0.1/"})

        app = web.Application()
        app.router.add_get("/", _redirect_handler)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, host="127.0.0.1", port=0)
        await site.start()
        assert site._server is not None
        http_port = int(site._server.sockets[0].getsockname()[1])

        # 2. Start ephemeral TCP SSH banner responder
        async def _ssh_handler(_reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.write(b"SSH-2.0-OpenSSH_9.6-MockBMC\r\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        ssh_server = await asyncio.start_server(_ssh_handler, host="127.0.0.1", port=0)
        ssh_port = int(ssh_server.sockets[0].getsockname()[1])

        try:
            net_probe = PassiveNetworkProbe(timeout_seconds=2.0)
            http_res = await net_probe.probe_http_redirect(host_ip="127.0.0.1", http_port=http_port)
            assert http_res.http_enabled is True
            assert http_res.redirects_to_https is True

            ssh_res = await net_probe.probe_ssh_banner(host_ip="127.0.0.1", ssh_port=ssh_port)
            assert ssh_res.ssh_enabled is True
            assert ssh_res.banner == "SSH-2.0-OpenSSH_9.6-MockBMC"
        finally:
            ssh_server.close()
            await ssh_server.wait_closed()
            await runner.cleanup()

    asyncio.run(_run())
