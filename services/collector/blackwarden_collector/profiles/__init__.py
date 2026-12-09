"""Vendor OEM Redfish normalization profiles."""

from blackwarden_collector.profiles.base import BaseOemProfile
from blackwarden_collector.profiles.vendors import (
    DellIdracProfile,
    GenericRedfishProfile,
    HpeIloProfile,
    OpenBmcProfile,
    SupermicroProfile,
    resolve_oem_profile,
)

__all__ = [
    "BaseOemProfile",
    "DellIdracProfile",
    "GenericRedfishProfile",
    "HpeIloProfile",
    "OpenBmcProfile",
    "SupermicroProfile",
    "resolve_oem_profile",
]
