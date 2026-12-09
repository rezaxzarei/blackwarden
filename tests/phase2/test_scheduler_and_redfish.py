"""Phase 2 tests for SessionSafeScheduler and strictly read-only RedfishTransport."""

from __future__ import annotations

import asyncio

import pytest
from blackwarden_collector.config import BmcCredential
from blackwarden_collector.mock_lab import (
    MockRedfishServer,
    generate_ephemeral_ca_and_leaf,
    hpe_ilo6_hardened_fixture,
)
from blackwarden_collector.scheduler import CircuitBreakerOpenError, SessionSafeScheduler
from blackwarden_collector.tls import EnterpriseTlsManager
from blackwarden_collector.transports.redfish import ReadOnlyGuardError, RedfishTransport

from blackwarden_core.enums import TlsPolicy


def test_scheduler_enforces_per_target_concurrency_one_and_circuit_breaker() -> None:
    async def _run() -> None:
        scheduler = SessionSafeScheduler(
            max_concurrent_targets=4,
            per_target_min_delay_seconds=0.0,
            failure_threshold=2,
            cooldown_seconds=30.0,
        )
        active = 0
        max_observed_overlap = 0

        async def _work() -> int:
            nonlocal active, max_observed_overlap
            active += 1
            max_observed_overlap = max(max_observed_overlap, active)
            await asyncio.sleep(0.02)
            active -= 1
            return 1

        results = await asyncio.gather(
            *(scheduler.run_for_target("10.0.0.1:443", _work) for _ in range(5))
        )
        assert sum(results) == 5
        assert max_observed_overlap == 1

        # Trigger circuit breaker after 2 consecutive failures
        async def _fail() -> None:
            raise OSError("BMC unreachable")

        for _ in range(2):
            with pytest.raises(OSError):
                await scheduler.run_for_target("10.0.0.9:443", _fail)

        assert scheduler.is_circuit_open("10.0.0.9:443") is True
        with pytest.raises(CircuitBreakerOpenError):
            await scheduler.run_for_target("10.0.0.9:443", _work)

    asyncio.run(_run())


def test_redfish_transport_guarantees_session_teardown_and_zero_writes() -> None:
    async def _run() -> None:
        certs = generate_ephemeral_ca_and_leaf(common_name="127.0.0.1")
        fixture = hpe_ilo6_hardened_fixture()
        # Tight session cap of 2 to prove repeated scans never exhaust BMC sessions
        srv = MockRedfishServer(
            fixture=fixture,
            cert_pem=certs.leaf_cert_pem,
            key_pem=certs.leaf_key_pem,
            max_sessions=2,
        )
        port = await srv.start()
        try:
            ssl_ctx = EnterpriseTlsManager(
                custom_ca_bundle_pem=certs.ca_cert_pem
            ).build_client_ssl_context(tls_policy=TlsPolicy.CUSTOM_ORG_CA)
            transport = RedfishTransport(timeout_seconds=5.0)
            cred = BmcCredential(
                username=fixture.readonly_username,
                password=fixture.readonly_password,
            )

            for _ in range(6):
                raw = await transport.collect(
                    host_ip="127.0.0.1",
                    port=port,
                    ssl_context=ssl_ctx,
                    credential=cred,
                )
                assert raw.session_properly_closed is True
                assert raw.hsts_header_present is True
                assert raw.manager.get("Model") == "iLO 6"
                assert srv.active_session_count == 0

            assert srv.write_attempts_blocked == 0
        finally:
            await srv.stop()

    asyncio.run(_run())


def test_redfish_path_guard_blocks_traversal_and_non_redfish_paths() -> None:
    with pytest.raises(ReadOnlyGuardError):
        RedfishTransport._validate_resource_path("/admin/reset")
    with pytest.raises(ReadOnlyGuardError):
        RedfishTransport._validate_resource_path("/redfish/v1/../../etc/passwd")
    with pytest.raises(ReadOnlyGuardError):
        RedfishTransport._validate_resource_path("https://evil.example/redfish/v1")
    assert (
        RedfishTransport._validate_resource_path("/redfish/v1/Managers") == "/redfish/v1/Managers"
    )
