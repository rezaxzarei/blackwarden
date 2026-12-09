"""Phase 4 tests for RFC 5424 Syslog parsing & Behavioral Auth Anomaly Engine."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from blackwarden_control.analytics import (
    AuthTelemetryEventContract,
    BehavioralAuthAnomalyEngine,
    parse_rfc5424_syslog_line,
)

from blackwarden_core.enums import OutlierCategory
from blackwarden_core.redaction import REDACTED_PLACEHOLDER


def test_parse_rfc5424_syslog_lines_and_redact_metadata() -> None:
    srv_id = uuid4()
    fail_line = (
        "<38>1 2026-12-09T02:14:05Z ilo-prod-01 iLO - AUTH01 - "
        "Login failed for user=root from 10.200.99.44"
    )
    ev = parse_rfc5424_syslog_line(fail_line, server_id=srv_id)
    assert ev is not None
    assert ev.event_type == "auth_login_failure"
    assert ev.succeeded is False
    assert ev.username == "root"
    assert ev.source_ip == "10.200.99.44"
    assert ev.occurred_at.hour == 2

    admin_line = (
        "<38>1 2026-12-09T02:16:12Z ilo-prod-01 iLO - ADM02 - "
        "User created account=backdoor_ops from 10.200.99.44"
    )
    admin_ev = parse_rfc5424_syslog_line(admin_line, server_id=srv_id)
    assert admin_ev is not None
    assert admin_ev.event_type == "user_created"
    assert admin_ev.username == "backdoor_ops"

    # Metadata secret redaction check
    sanitized_ev = AuthTelemetryEventContract(
        server_id=srv_id,
        source_protocol="redfish_event_service",
        event_type="auth_login_success",
        succeeded=True,
        raw_metadata={"x-auth-token": "secret-tok-123", "channel": "HTTPS"},
    )
    assert sanitized_ev.raw_metadata["x-auth-token"] == REDACTED_PLACEHOLDER
    assert sanitized_ev.raw_metadata["channel"] == "HTTPS"


def test_behavioral_engine_detects_auth_failure_burst_and_off_hours_admin_activity() -> None:
    engine = BehavioralAuthAnomalyEngine(failure_burst_threshold=10)
    normal_servers = [uuid4() for _ in range(4)]
    targeted_server = uuid4()
    events: list[AuthTelemetryEventContract] = []

    # Normal business-hours activity across 4 peer servers
    business_ts = datetime(2026, 12, 9, 14, 0, 0, tzinfo=UTC)
    for srv_id in normal_servers:
        for _ in range(3):
            events.append(
                AuthTelemetryEventContract(
                    server_id=srv_id,
                    source_protocol="syslog_rfc5424",
                    event_type="auth_login_success",
                    username="blackwarden-ro",
                    source_ip="10.200.0.50",
                    succeeded=True,
                    occurred_at=business_ts,
                )
            )

    # Targeted server: 18 failed logins + off-hours user creation + audit log clear
    off_hours_ts = datetime(2026, 12, 9, 2, 30, 0, tzinfo=UTC)
    for idx in range(18):
        events.append(
            AuthTelemetryEventContract(
                server_id=targeted_server,
                source_protocol="syslog_rfc5424",
                event_type="auth_login_failure",
                username="ADMIN",
                source_ip=f"10.200.88.{10 + (idx % 3)}",
                succeeded=False,
                occurred_at=off_hours_ts,
            )
        )
    events.append(
        AuthTelemetryEventContract(
            server_id=targeted_server,
            source_protocol="syslog_rfc5424",
            event_type="user_created",
            username="ADMIN",
            source_ip="10.200.88.10",
            succeeded=True,
            occurred_at=off_hours_ts,
        )
    )
    events.append(
        AuthTelemetryEventContract(
            server_id=targeted_server,
            source_protocol="syslog_rfc5424",
            event_type="audit_log_cleared",
            username="ADMIN",
            source_ip="10.200.88.10",
            succeeded=True,
            occurred_at=off_hours_ts,
        )
    )

    reports = engine.analyze(events)
    assert len(reports) == 5
    by_id = {r.device_id: r for r in reports}

    target_report = by_id[targeted_server]
    assert target_report.category == OutlierCategory.BEHAVIORAL_AUTH_OUTLIER
    assert target_report.is_outlier is True
    assert target_report.anomaly_score >= 0.80
    assert "NOT represent a confirmed compromise" in target_report.advisory_disclaimer
    attr_names = {a.feature_name for a in target_report.feature_attributions}
    assert "failed_logins" in attr_names

    for srv_id in normal_servers:
        assert by_id[srv_id].is_outlier is False
