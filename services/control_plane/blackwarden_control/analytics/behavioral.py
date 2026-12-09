"""Syslog (RFC 5424) / Redfish EventService / SEL Auth Ingestion & Behavioral Anomaly Engine.

Design invariant: Behavioral authentication anomalies are computed strictly from
ingested authentication and administrative audit telemetry—never fabricated from
periodic static configuration polls.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import numpy as np
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from blackwarden_core.enums import OutlierCategory
from blackwarden_core.findings import MlOutlierReportContract, OutlierFeatureAttribution
from blackwarden_core.redaction import redact_mapping

BEHAVIORAL_MODEL_NAME = "behavioral_auth_telemetry_detector"
BEHAVIORAL_MODEL_VERSION = "0.4.0"

# RFC 5424 header: <PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD] MSG
_RFC5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<ver>\d)\s+"
    r"(?P<ts>\S+)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<app>\S+)\s+"
    r"(?P<proc>\S+)\s+"
    r"(?P<msgid>\S+)\s+"
    r"(?:(?P<sd>-|\[.*?\])\s+)?(?P<msg>.*)$"
)
_USER_KV_RE = re.compile(r"(?i)\b(?:user|username|account)[=:]\s*['\"]?([A-Za-z0-9._@-]+)['\"]?")
_USER_PHRASE_RE = re.compile(r"(?i)\b(?:for\s+user|user\s+name)\s+['\"]?([A-Za-z0-9._@-]+)['\"]?")
_SRC_IP_RE = re.compile(
    r"(?i)\b(?:from|src|source_ip|client)[=:\s]+([0-9]{1,3}(?:\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)"
)

SENSITIVE_ADMIN_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "user_created",
        "user_privilege_changed",
        "virtual_media_mounted",
        "firmware_flash_initiated",
        "config_security_changed",
        "audit_log_cleared",
    }
)


class AuthTelemetryEventContract(BaseModel):
    """Normalized authentication / admin audit event ingested from Syslog, Redfish, or SEL."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    event_id: UUID = Field(default_factory=uuid4)
    server_id: UUID
    source_protocol: str = Field(..., min_length=2, max_length=32)
    event_type: str = Field(..., min_length=2, max_length=64)
    username: str | None = Field(default=None, max_length=128)
    source_ip: str | None = Field(default=None, max_length=64)
    succeeded: bool
    raw_metadata: dict[str, Any] = Field(default_factory=dict)
    occurred_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("raw_metadata", mode="before")
    @classmethod
    def sanitize_metadata(cls, value: Any) -> dict[str, Any]:
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError("raw_metadata must be a dictionary")
        return redact_mapping(value)


def parse_rfc5424_syslog_line(
    line: str,
    *,
    server_id: UUID,
) -> AuthTelemetryEventContract | None:
    """Parse an RFC 5424 BMC syslog line into a normalized `AuthTelemetryEventContract`."""
    match = _RFC5424_RE.match(line.strip())
    if not match:
        return None

    msg = match.group("msg")
    msg_lower = msg.lower()
    ts_raw = match.group("ts")
    try:
        occurred_at = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
        if occurred_at.tzinfo is None:
            occurred_at = occurred_at.replace(tzinfo=UTC)
    except ValueError:
        occurred_at = datetime.now(UTC)

    user_m = _USER_KV_RE.search(msg) or _USER_PHRASE_RE.search(msg)
    ip_m = _SRC_IP_RE.search(msg)
    username = user_m.group(1) if user_m else None
    source_ip = ip_m.group(1) if ip_m else None

    if any(
        tok in msg_lower
        for tok in ("login failed", "authentication failed", "invalid password", "auth fail")
    ):
        event_type = "auth_login_failure"
        succeeded = False
    elif any(
        tok in msg_lower
        for tok in ("login succeeded", "logged in", "session opened", "authentication succeeded")
    ):
        event_type = "auth_login_success"
        succeeded = True
    elif any(tok in msg_lower for tok in ("user created", "account added", "new user")):
        event_type = "user_created"
        succeeded = True
    elif any(tok in msg_lower for tok in ("virtual media", "iso mounted", "vmedia")):
        event_type = "virtual_media_mounted"
        succeeded = True
    elif any(tok in msg_lower for tok in ("firmware", "flash")):
        event_type = "firmware_flash_initiated"
        succeeded = True
    elif any(tok in msg_lower for tok in ("log cleared", "sel cleared", "audit cleared")):
        event_type = "audit_log_cleared"
        succeeded = True
    else:
        return None

    return AuthTelemetryEventContract(
        server_id=server_id,
        source_protocol="syslog_rfc5424",
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        succeeded=succeeded,
        raw_metadata={
            "syslog_host": match.group("host"),
            "syslog_app": match.group("app"),
            "msgid": match.group("msgid"),
        },
        occurred_at=occurred_at,
    )


@dataclass(frozen=True, slots=True)
class DeviceBehaviorAggregate:
    """Windowed behavioral feature summary computed from ingested auth events."""

    server_id: UUID
    total_events: int
    failed_logins: int
    failure_ratio: float
    unique_source_ips: int
    off_hours_events: int
    sensitive_admin_actions: int

    def to_vector(self) -> np.ndarray:
        return np.asarray(
            [
                float(self.failed_logins),
                float(self.failure_ratio),
                float(self.unique_source_ips),
                float(self.off_hours_events),
                float(self.sensitive_admin_actions),
                float(self.total_events),
            ],
            dtype=np.float64,
        )


_BEHAVIOR_FEATURE_META: tuple[tuple[str, str], ...] = (
    ("failed_logins", "Failed BMC authentication attempts"),
    ("failure_ratio", "Ratio of failed to total auth events"),
    ("unique_source_ips", "Distinct source IPs accessing BMC"),
    ("off_hours_events", "Authentication/admin events outside business hours (00:00-05:59 UTC)"),
    (
        "sensitive_admin_actions",
        "High-impact admin actions (user creation, vMedia, firmware, log clear)",
    ),
    ("total_events", "Total BMC authentication/audit events in window"),
)


class BehavioralAuthAnomalyEngine:
    """Detects anomalous BMC authentication & admin activity from ingested event streams."""

    def __init__(
        self,
        *,
        off_hours_utc: tuple[int, int] = (0, 6),
        failure_burst_threshold: int = 10,
        outlier_score_threshold: float = 0.65,
        random_state: int = 42,
    ) -> None:
        self._off_start, self._off_end = off_hours_utc
        self._failure_burst_threshold = failure_burst_threshold
        self._threshold = outlier_score_threshold
        self._random_state = random_state

    def aggregate_events(
        self, events: list[AuthTelemetryEventContract]
    ) -> list[DeviceBehaviorAggregate]:
        """Group normalized telemetry events per server and extract behavioral counts."""
        by_server: dict[UUID, list[AuthTelemetryEventContract]] = {}
        for ev in events:
            by_server.setdefault(ev.server_id, []).append(ev)

        aggregates: list[DeviceBehaviorAggregate] = []
        for server_id, items in by_server.items():
            total = len(items)
            failed = sum(1 for e in items if not e.succeeded)
            ips = {e.source_ip for e in items if e.source_ip}
            off_hours = sum(
                1
                for e in items
                if self._off_start <= e.occurred_at.astimezone(UTC).hour < self._off_end
            )
            sensitive = sum(1 for e in items if e.event_type in SENSITIVE_ADMIN_EVENT_TYPES)
            aggregates.append(
                DeviceBehaviorAggregate(
                    server_id=server_id,
                    total_events=total,
                    failed_logins=failed,
                    failure_ratio=round(failed / total, 4) if total else 0.0,
                    unique_source_ips=len(ips),
                    off_hours_events=off_hours,
                    sensitive_admin_actions=sensitive,
                )
            )
        return aggregates

    def analyze(self, events: list[AuthTelemetryEventContract]) -> list[MlOutlierReportContract]:
        """Score behavioral anomalies across all servers that have ingested auth telemetry."""
        aggregates = self.aggregate_events(events)
        if not aggregates:
            return []

        matrix = np.vstack([agg.to_vector() for agg in aggregates])
        n = len(aggregates)

        if n >= 4 and float(np.max(np.ptp(matrix, axis=0))) > 1e-9:
            scaled = np.nan_to_num(StandardScaler().fit_transform(matrix), nan=0.0)
            iforest = IsolationForest(
                n_estimators=100,
                contamination="auto",
                random_state=self._random_state,
            )
            iforest.fit(scaled)
            raw_if = -iforest.score_samples(scaled)
            lo, hi = float(np.min(raw_if)), float(np.max(raw_if))
            ml_scores = (
                np.clip((raw_if - lo) / (hi - lo), 0.0, 1.0)
                if hi - lo > 1e-9
                else np.zeros(n, dtype=np.float64)
            )
        else:
            ml_scores = np.zeros(n, dtype=np.float64)

        reports: list[MlOutlierReportContract] = []
        for idx, agg in enumerate(aggregates):
            attributions: list[OutlierFeatureAttribution] = []
            heuristic_boost = 0.0

            # Peer-relative statistical deviations when fleet has >= 3 active servers
            if n >= 3:
                for f_idx, (fname, desc) in enumerate(_BEHAVIOR_FEATURE_META):
                    col = matrix[:, f_idx]
                    val = float(matrix[idx, f_idx])
                    med = float(np.median(col))
                    mad = float(np.median(np.abs(col - med)))
                    denom = max(mad * 1.4826, float(np.std(col)), 1.0)
                    z = (val - med) / denom
                    if z >= 2.0 and val > med:
                        contrib = round(min(1.0, z / 5.0), 4)
                        attributions.append(
                            OutlierFeatureAttribution(
                                feature_name=fname,
                                device_value=round(val, 2),
                                peer_group_baseline=round(med, 2),
                                contribution_score=contrib,
                                explanation=(
                                    f"{desc}: observed {val:.1f} vs fleet median {med:.1f} "
                                    f"(+{z:.1f} sigma above peers)."
                                ),
                            )
                        )

            # Explicit threshold signals for single/small-fleet safety
            if agg.failed_logins >= self._failure_burst_threshold:
                heuristic_boost = max(heuristic_boost, 0.85)
                if not any(a.feature_name == "failed_logins" for a in attributions):
                    attributions.append(
                        OutlierFeatureAttribution(
                            feature_name="failed_logins",
                            device_value=agg.failed_logins,
                            peer_group_baseline=f"<{self._failure_burst_threshold}",
                            contribution_score=0.85,
                            explanation=(
                                f"Authentication failure burst: {agg.failed_logins} failed logins "
                                f"(ratio {agg.failure_ratio:.0%}) across {agg.unique_source_ips} source IP(s)."
                            ),
                        )
                    )
            if agg.sensitive_admin_actions > 0 and agg.off_hours_events > 0:
                heuristic_boost = max(heuristic_boost, 0.78)
                if not any(a.feature_name == "sensitive_admin_actions" for a in attributions):
                    attributions.append(
                        OutlierFeatureAttribution(
                            feature_name="sensitive_admin_actions",
                            device_value=agg.sensitive_admin_actions,
                            peer_group_baseline=0,
                            contribution_score=0.78,
                            explanation=(
                                f"{agg.sensitive_admin_actions} high-impact admin action(s) "
                                f"occurred alongside {agg.off_hours_events} off-hours event(s)."
                            ),
                        )
                    )

            attributions.sort(key=lambda a: a.contribution_score, reverse=True)
            final_score = round(
                float(np.clip(max(float(ml_scores[idx]), heuristic_boost), 0.0, 1.0)),
                4,
            )
            is_outlier = bool(final_score >= self._threshold and len(attributions) > 0)

            reports.append(
                MlOutlierReportContract(
                    device_id=agg.server_id,
                    category=OutlierCategory.BEHAVIORAL_AUTH_OUTLIER,
                    model_name=BEHAVIORAL_MODEL_NAME,
                    model_version=BEHAVIORAL_MODEL_VERSION,
                    peer_group_label="fleet_auth_telemetry",
                    peer_group_size=n,
                    anomaly_score=final_score,
                    is_outlier=is_outlier,
                    feature_attributions=attributions[:5],
                )
            )

        return reports
