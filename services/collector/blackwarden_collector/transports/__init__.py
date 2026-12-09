"""Read-only transport drivers for the Edge Collector."""

from blackwarden_collector.transports.ipmi import IpmiProbeResult, IpmiProbeTransport
from blackwarden_collector.transports.network_probe import (
    HttpExposureResult,
    PassiveNetworkProbe,
    SshBannerResult,
)
from blackwarden_collector.transports.redfish import (
    RawRedfishCollection,
    ReadOnlyGuardError,
    RedfishTransport,
)
from blackwarden_collector.transports.vendor_rest import (
    RawRestCollection,
    RestAuthSpec,
    RestEndpointSpec,
    VendorRestTransport,
)

__all__ = [
    "HttpExposureResult",
    "IpmiProbeResult",
    "IpmiProbeTransport",
    "PassiveNetworkProbe",
    "RawRedfishCollection",
    "RawRestCollection",
    "ReadOnlyGuardError",
    "RedfishTransport",
    "RestAuthSpec",
    "RestEndpointSpec",
    "SshBannerResult",
    "VendorRestTransport",
]
