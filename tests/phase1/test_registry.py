"""Phase 1 tests for the Git-managed Hardware & Firmware Compatibility Registry."""

from __future__ import annotations

from pathlib import Path

import pytest

from blackwarden_core import (
    CompatibilityRegistry,
    CompatibilityTier,
    TransportProtocol,
    VendorType,
    VerificationStatus,
)

REGISTRY_VENDORS_DIR = Path(__file__).resolve().parents[2] / "registry" / "vendors"


def test_load_all_vendor_registry_files() -> None:
    registry = CompatibilityRegistry.from_directory(REGISTRY_VENDORS_DIR)
    profile_ids = {p.profile_id for p in registry.profiles}
    assert {
        "hpe-ilo-6",
        "hpe-ilo-5",
        "hpe-ilo-4",
        "dell-idrac-9",
        "dell-idrac-8",
        "dell-idrac-7",
        "supermicro-x12-x13-bmc",
        "supermicro-x10-x11-bmc",
        "openbmc-redfish",
    }.issubset(profile_ids)


def test_registry_does_not_claim_unverified_hardware_testing() -> None:
    """Phase 1 honesty check: no profile claims hardware verification before real testing."""
    registry = CompatibilityRegistry.from_directory(REGISTRY_VENDORS_DIR)
    for profile in registry.profiles:
        for branch in profile.firmware_branches:
            assert branch.verification_status == VerificationStatus.DOCUMENTED_UNVERIFIED
            assert branch.compatibility_tier != CompatibilityTier.FULLY_TESTED


def test_registry_matches_modern_and_eol_generations() -> None:
    registry = CompatibilityRegistry.from_directory(REGISTRY_VENDORS_DIR)

    ilo6 = registry.match(
        vendor=VendorType.HPE_ILO,
        hardware_generation="iLO 6",
        firmware_version="1.58",
    )
    assert ilo6 is not None
    assert ilo6[0].profile_id == "hpe-ilo-6"
    assert ilo6[1].end_of_life is False
    assert TransportProtocol.REDFISH in ilo6[1].supported_protocols

    idrac7 = registry.match(
        vendor=VendorType.DELL_IDRAC,
        hardware_generation="iDRAC 7",
        firmware_version="2.65.65.65",
    )
    assert idrac7 is not None
    assert idrac7[1].end_of_life is True
    assert idrac7[1].compatibility_tier == CompatibilityTier.END_OF_LIFE
    assert TransportProtocol.REDFISH not in idrac7[1].supported_protocols

    sm = registry.match(
        vendor=VendorType.SUPERMICRO_BMC,
        hardware_generation="X12/X13",
        firmware_version="01.04.12",
    )
    assert sm is not None
    assert sm[0].profile_id == "supermicro-x12-x13-bmc"

    missing = registry.match(
        vendor=VendorType.HPE_ILO,
        hardware_generation="iLO 99",
        firmware_version="9.9.9",
    )
    assert missing is None


def test_duplicate_profile_id_raises_value_error() -> None:
    registry = CompatibilityRegistry.from_directory(REGISTRY_VENDORS_DIR)
    first = registry.profiles[0]
    with pytest.raises(ValueError, match="Duplicate compatibility profile_id"):
        CompatibilityRegistry([first, first])
