"""Canonical contracts for findings, risk attribution, drift, and signed collector bundles."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from blackwarden_core.enums import (
    DetectionMethod,
    FindingStatus,
    OutlierCategory,
    Severity,
)
from blackwarden_core.posture import CanonicalBmcPosture
from blackwarden_core.redaction import redact_mapping


class StrictContract(BaseModel):
    """Base contract enforcing strict schema boundaries."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class SecurityFindingContract(StrictContract):
    """Structured deterministic security finding produced by rules, CVE sync, or probes."""

    finding_id: UUID = Field(default_factory=uuid4)
    rule_id: str = Field(..., min_length=3, max_length=128)
    title: str = Field(..., min_length=3, max_length=255)
    severity: Severity
    status: FindingStatus = FindingStatus.OPEN
    affected_device_id: UUID
    affected_address: str = Field(..., min_length=1, max_length=255)
    detection_method: DetectionMethod
    evidence: dict[str, Any] = Field(default_factory=dict)
    security_impact: str = Field(..., min_length=10, max_length=2000)
    remediation_recommendation: str = Field(..., min_length=10, max_length=4000)
    references: list[str] = Field(default_factory=list)
    compliance_mappings: list[str] = Field(default_factory=list)
    cve_id: str | None = Field(default=None, max_length=32)
    in_cisa_kev: bool = False
    confidence_score: float = Field(..., ge=0.0, le=1.0)
    detected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("evidence", mode="before")
    @classmethod
    def sanitize_evidence(cls, value: Any) -> dict[str, Any]:
        """Never allow unredacted secrets inside finding evidence."""
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise ValueError("evidence must be a dictionary")
        return redact_mapping(value)


class RiskFactorContribution(StrictContract):
    """Transparent contribution of a single risk category to a device's overall score."""

    category: str = Field(..., min_length=1, max_length=64)
    score: float = Field(..., ge=0.0, le=100.0)
    weight: float = Field(..., ge=0.0, le=1.0)
    weighted_contribution: float = Field(..., ge=0.0, le=100.0)
    top_drivers: list[str] = Field(default_factory=list)


class DeterministicRiskBreakdown(StrictContract):
    """Auditable, deterministic risk score breakdown (strictly separate from ML scores)."""

    overall_score: float = Field(..., ge=0.0, le=100.0)
    firmware_risk: RiskFactorContribution
    authentication_risk: RiskFactorContribution
    cryptography_risk: RiskFactorContribution
    ring_minus_3_risk: RiskFactorContribution
    network_exposure_risk: RiskFactorContribution
    computed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class DriftFieldChange(StrictContract):
    """Single deterministic field deviation between baseline/prior state and current posture."""

    field_path: str = Field(..., min_length=1, max_length=255)
    expected_value: Any
    observed_value: Any
    severity: Severity
    rationale: str = Field(..., min_length=3, max_length=512)


class ConfigurationDriftReport(StrictContract):
    """Deterministic configuration drift comparison result."""

    drift_id: UUID = Field(default_factory=uuid4)
    device_id: UUID
    baseline_id: UUID | None = None
    previous_snapshot_id: UUID | None = None
    current_snapshot_id: UUID
    changes: list[DriftFieldChange] = Field(default_factory=list)
    detected_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class OutlierFeatureAttribution(StrictContract):
    """Explainable indicator showing why a device diverged from its peer group or history."""

    feature_name: str = Field(..., min_length=1, max_length=128)
    device_value: Any
    peer_group_baseline: Any
    contribution_score: float
    explanation: str = Field(..., min_length=5, max_length=512)


class MlOutlierReportContract(StrictContract):
    """Statistical / unsupervised ML outlier report (explicitly NOT a confirmed compromise)."""

    report_id: UUID = Field(default_factory=uuid4)
    device_id: UUID
    category: OutlierCategory
    model_name: str = Field(..., min_length=1, max_length=128)
    model_version: str = Field(..., min_length=1, max_length=64)
    peer_group_label: str | None = Field(default=None, max_length=128)
    peer_group_size: int | None = Field(default=None, ge=1)
    anomaly_score: float = Field(..., ge=0.0, le=1.0)
    is_outlier: bool
    advisory_disclaimer: str = Field(
        default=(
            "Statistical outlier relative to peer group or historical telemetry; "
            "requires analyst triage and does NOT represent a confirmed compromise."
        )
    )
    feature_attributions: list[OutlierFeatureAttribution] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class SignedSnapshotBundle(StrictContract):
    """Tamper-evident telemetry envelope sent from OOB Edge Collector or air-gapped export."""

    bundle_id: UUID = Field(default_factory=uuid4)
    organization_id: UUID
    collector_id: UUID
    enclave_name: str = Field(..., min_length=1, max_length=128)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    nonce: str = Field(..., min_length=16, max_length=128)
    snapshots: list[CanonicalBmcPosture] = Field(..., min_length=1)
    payload_sha256: str = Field(..., min_length=64, max_length=64)
    signature_algorithm: str = Field(default="hmac-sha256", max_length=32)
    signature: str = Field(..., min_length=64, max_length=256)

    @staticmethod
    def compute_payload_digest(snapshots: list[CanonicalBmcPosture]) -> str:
        """Compute canonical SHA-256 digest over the serialized snapshots list."""
        serialized = json.dumps(
            [snap.model_dump(mode="json") for snap in snapshots],
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    @classmethod
    def build_signed(
        cls,
        *,
        organization_id: UUID,
        collector_id: UUID,
        enclave_name: str,
        nonce: str,
        snapshots: list[CanonicalBmcPosture],
        signing_secret: str,
    ) -> SignedSnapshotBundle:
        """Create a signed snapshot bundle bound to org, collector, nonce, and payload digest."""
        created_at = datetime.now(UTC)
        payload_sha256 = cls.compute_payload_digest(snapshots)
        signing_input = (
            f"{organization_id}|{collector_id}|{enclave_name}|"
            f"{created_at.isoformat()}|{nonce}|{payload_sha256}"
        )
        signature = hmac.new(
            signing_secret.encode("utf-8"),
            signing_input.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return cls(
            organization_id=organization_id,
            collector_id=collector_id,
            enclave_name=enclave_name,
            created_at=created_at,
            nonce=nonce,
            snapshots=snapshots,
            payload_sha256=payload_sha256,
            signature_algorithm="hmac-sha256",
            signature=signature,
        )

    def verify_integrity(self, signing_secret: str) -> bool:
        """Verify both payload SHA-256 digest and HMAC signature in constant time."""
        expected_digest = self.compute_payload_digest(self.snapshots)
        if not hmac.compare_digest(expected_digest, self.payload_sha256):
            return False
        signing_input = (
            f"{self.organization_id}|{self.collector_id}|{self.enclave_name}|"
            f"{self.created_at.isoformat()}|{self.nonce}|{self.payload_sha256}"
        )
        expected_sig = hmac.new(
            signing_secret.encode("utf-8"),
            signing_input.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(expected_sig, self.signature)
