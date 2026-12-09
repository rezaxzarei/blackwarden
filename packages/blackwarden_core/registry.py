"""Hardware & Firmware Compatibility Registry loader and matcher.

Profiles are stored as Git-managed YAML documents under `registry/vendors/`.
Static capability profiles are intentionally decoupled from dynamic CVE feeds
so compatibility tiers remain honest and advisories are never fabricated.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from blackwarden_core.enums import (
    AssetDomain,
    CompatibilityTier,
    TransportProtocol,
    VendorType,
    VerificationStatus,
)


class AdvisoryFeedSource(BaseModel):
    """Authoritative external advisory feed reference (never fabricated inline CVEs)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=128)
    feed_type: str = Field(..., min_length=1, max_length=64)
    reference_url: str = Field(..., min_length=8, max_length=512)
    cpe_prefix: str | None = Field(default=None, max_length=255)


class FirmwareBranchProfile(BaseModel):
    """Capabilities and lifecycle metadata for a specific firmware/OS train."""

    model_config = ConfigDict(extra="forbid")

    firmware_range: str = Field(..., min_length=1, max_length=64)
    release_date: str | None = Field(default=None, max_length=32)
    end_of_life: bool = False
    end_of_life_date: str | None = Field(default=None, max_length=32)
    compatibility_tier: CompatibilityTier
    verification_status: VerificationStatus = VerificationStatus.DOCUMENTED_UNVERIFIED
    supported_protocols: list[TransportProtocol] = Field(..., min_length=1)
    available_security_features: list[str] = Field(default_factory=list)
    known_limitations: list[str] = Field(default_factory=list)
    supported_assessment_checks: list[str] = Field(default_factory=list)


class VendorHardwareProfile(BaseModel):
    """Registry entry for a vendor product family and hardware generation."""

    model_config = ConfigDict(extra="forbid")

    profile_id: str = Field(..., min_length=3, max_length=128)
    manufacturer: str = Field(..., min_length=1, max_length=128)
    vendor: VendorType
    asset_domain: AssetDomain = AssetDomain.COMPUTE_BMC
    product_family: str = Field(..., min_length=1, max_length=128)
    hardware_generation: str = Field(..., min_length=1, max_length=64)
    default_compatibility_tier: CompatibilityTier
    advisory_sources: list[AdvisoryFeedSource] = Field(default_factory=list)
    firmware_branches: list[FirmwareBranchProfile] = Field(..., min_length=1)


class VendorRegistryDocument(BaseModel):
    """Top-level schema for each YAML file in `registry/vendors/`."""

    model_config = ConfigDict(extra="forbid")

    registry_schema_version: str = Field(default="2.0.0")
    profiles: list[VendorHardwareProfile] = Field(..., min_length=1)


def _parse_version_tuple(version: str) -> tuple[int, ...]:
    """Parse dotted numeric prefix (e.g. '2.78.01' or '5.10.00.00') into integer tuple."""
    cleaned = version.strip().lstrip("vV")
    parts: list[int] = []
    for segment in cleaned.split("."):
        digits = "".join(ch for ch in segment if ch.isdigit())
        if not digits:
            break
        parts.append(int(digits))
    return tuple(parts) if parts else (0,)


def _version_matches_range(version: str, range_expr: str) -> bool:
    """Evaluate simple version expressions: '*', '>=2.0,<3.0', '2.x', or exact match."""
    expr = range_expr.strip()
    if expr == "*":
        return True
    parsed = _parse_version_tuple(version)
    if expr.endswith(".x"):
        prefix = _parse_version_tuple(expr[:-2])
        return parsed[: len(prefix)] == prefix

    clauses = [clause.strip() for clause in expr.split(",") if clause.strip()]
    for clause in clauses:
        if clause.startswith(">="):
            if parsed < _parse_version_tuple(clause[2:]):
                return False
        elif clause.startswith("<="):
            if parsed > _parse_version_tuple(clause[2:]):
                return False
        elif clause.startswith(">"):
            if parsed <= _parse_version_tuple(clause[1:]):
                return False
        elif clause.startswith("<"):
            if parsed >= _parse_version_tuple(clause[1:]):
                return False
        elif clause.startswith("=="):
            if parsed != _parse_version_tuple(clause[2:]):
                return False
        else:
            if parsed != _parse_version_tuple(clause):
                return False
    return True


class CompatibilityRegistry:
    """In-memory index over validated YAML vendor capability profiles."""

    def __init__(self, profiles: list[VendorHardwareProfile]) -> None:
        self._profiles: dict[str, VendorHardwareProfile] = {}
        for profile in profiles:
            if profile.profile_id in self._profiles:
                raise ValueError(f"Duplicate compatibility profile_id: {profile.profile_id}")
            self._profiles[profile.profile_id] = profile

    @classmethod
    def from_directory(cls, directory: Path) -> CompatibilityRegistry:
        """Load and strictly validate all `*.yaml` files under `directory`."""
        if not directory.is_dir():
            raise FileNotFoundError(f"Registry directory does not exist: {directory}")
        profiles: list[VendorHardwareProfile] = []
        for yaml_file in sorted(directory.glob("*.yaml")):
            raw = yaml.safe_load(yaml_file.read_text(encoding="utf-8"))
            doc = VendorRegistryDocument.model_validate(raw)
            profiles.extend(doc.profiles)
        if not profiles:
            raise ValueError(f"No compatibility profiles found in {directory}")
        return cls(profiles)

    @property
    def profiles(self) -> list[VendorHardwareProfile]:
        """Return all loaded vendor hardware profiles."""
        return list(self._profiles.values())

    def get(self, profile_id: str) -> VendorHardwareProfile | None:
        """Look up a hardware profile by unique profile_id."""
        return self._profiles.get(profile_id)

    def list_by_domain(self, domain: AssetDomain) -> list[VendorHardwareProfile]:
        """Return all hardware profiles belonging to a specific infrastructure domain."""
        return [p for p in self._profiles.values() if p.asset_domain == domain]

    def list_manufacturers(self) -> list[str]:
        """Return sorted unique manufacturer names represented in the registry."""
        return sorted({p.manufacturer for p in self._profiles.values()})

    def match(
        self,
        *,
        vendor: VendorType,
        hardware_generation: str,
        firmware_version: str,
    ) -> tuple[VendorHardwareProfile, FirmwareBranchProfile] | None:
        """Match a device's vendor, generation, and firmware version to a capability branch."""
        gen_norm = hardware_generation.strip().lower()
        for profile in self._profiles.values():
            if profile.vendor != vendor:
                continue
            if profile.hardware_generation.strip().lower() != gen_norm:
                continue
            for branch in profile.firmware_branches:
                if _version_matches_range(firmware_version, branch.firmware_range):
                    return profile, branch
        return None
