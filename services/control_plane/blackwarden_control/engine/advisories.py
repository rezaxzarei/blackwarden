"""Advisory Feed Sync & CPE/Firmware Version Matcher (NVD / CISA KEV / Vendor CSAF).

Honesty invariant: No CVEs are hardcoded or fabricated. Operators sync authoritative
NVD/KEV/vendor feeds or import verified offline advisory JSON bundles for air-gapped
deployments.
"""

from __future__ import annotations

import json
from pathlib import Path
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from blackwarden_core.enums import DetectionMethod, Severity, VendorType
from blackwarden_core.findings import SecurityFindingContract
from blackwarden_core.posture import CanonicalBmcPosture
from blackwarden_core.registry import _version_matches_range


class AdvisoryRecord(BaseModel):
    """Normalized vulnerability advisory record imported from NVD / CISA KEV / CSAF."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    cve_id: str = Field(..., min_length=9, max_length=32)
    source: str = Field(..., min_length=1, max_length=64)
    vendor: VendorType
    hardware_generation: str = Field(..., min_length=1, max_length=64)
    affected_firmware_range: str = Field(..., min_length=1, max_length=64)
    fixed_in_version: str | None = Field(default=None, max_length=64)
    severity: Severity
    cvss_v3_score: float | None = Field(default=None, ge=0.0, le=10.0)
    in_cisa_kev: bool = False
    title: str = Field(..., min_length=5, max_length=255)
    description: str = Field(..., min_length=10, max_length=4000)
    references: list[str] = Field(default_factory=list)


class AdvisoryCatalog:
    """In-memory / syncable advisory store supporting offline air-gapped JSON bundles."""

    def __init__(self, records: list[AdvisoryRecord] | None = None) -> None:
        self._records: dict[str, AdvisoryRecord] = {}
        if records:
            self.ingest_records(records)

    def ingest_records(self, records: list[AdvisoryRecord]) -> int:
        """Upsert validated advisory records keyed by (cve_id, vendor, hardware_generation)."""
        count = 0
        for rec in records:
            key = f"{rec.cve_id.upper()}|{rec.vendor.value}|{rec.hardware_generation.lower()}"
            self._records[key] = rec
            count += 1
        return count

    def import_offline_bundle(self, bundle_path: Path) -> int:
        """Import a JSON array of normalized `AdvisoryRecord` entries for air-gapped sites."""
        raw = json.loads(bundle_path.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise ValueError("Advisory bundle JSON must be a list of advisory objects")
        validated = [AdvisoryRecord.model_validate(item) for item in raw]
        return self.ingest_records(validated)

    @property
    def records(self) -> list[AdvisoryRecord]:
        return list(self._records.values())

    def match_posture(
        self,
        *,
        posture: CanonicalBmcPosture,
        device_id: UUID,
    ) -> list[SecurityFindingContract]:
        """Match a device's vendor, hardware generation, and firmware version against catalog."""
        findings: list[SecurityFindingContract] = []
        gen_lower = posture.identity.hardware_generation.strip().lower()
        fw = posture.identity.firmware_version.strip()
        if not fw or fw.lower() == "unknown":
            return findings

        for adv in self._records.values():
            if adv.vendor != posture.identity.vendor:
                continue
            if adv.hardware_generation.strip().lower() != gen_lower:
                continue
            if not _version_matches_range(fw, adv.affected_firmware_range):
                continue

            fix_hint = (
                f"Upgrade {adv.hardware_generation} firmware to version {adv.fixed_in_version} or later "
                "through verified signed vendor packages."
                if adv.fixed_in_version
                else "Apply the vendor-recommended security firmware update via signed packages."
            )
            findings.append(
                SecurityFindingContract(
                    rule_id=f"BMC-CVE-{adv.cve_id.upper()}",
                    title=f"{adv.cve_id.upper()}: {adv.title}",
                    severity=Severity.CRITICAL if adv.in_cisa_kev else adv.severity,
                    affected_device_id=device_id,
                    affected_address=posture.identity.management_address,
                    detection_method=DetectionMethod.CVE_MATCH,
                    evidence={
                        "cve_id": adv.cve_id.upper(),
                        "source": adv.source,
                        "observed_firmware": fw,
                        "affected_range": adv.affected_firmware_range,
                        "fixed_in_version": adv.fixed_in_version,
                        "cvss_v3_score": adv.cvss_v3_score,
                        "in_cisa_kev": adv.in_cisa_kev,
                    },
                    security_impact=adv.description,
                    remediation_recommendation=fix_hint,
                    references=adv.references,
                    compliance_mappings=["NIST-800-53:SI-2", "CIS-Controls:7.4"],
                    cve_id=adv.cve_id.upper(),
                    in_cisa_kev=adv.in_cisa_kev,
                    confidence_score=0.90,
                )
            )
        return findings
