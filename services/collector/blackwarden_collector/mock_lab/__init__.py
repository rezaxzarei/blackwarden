"""Local Mock BMC Lab simulator for offline/CI integration testing without physical servers."""

from blackwarden_collector.mock_lab.certs import (
    EphemeralCertBundle,
    generate_ephemeral_ca_and_leaf,
    generate_ephemeral_self_signed,
)
from blackwarden_collector.mock_lab.fixtures import (
    MockBmcFixture,
    dell_idrac9_misconfigured_fixture,
    get_mock_device_fixtures,
    hpe_ilo6_hardened_fixture,
    openbmc_fixture,
    supermicro_x13_cipher_zero_fixture,
)
from blackwarden_collector.mock_lab.ipmi_server import MockIpmiServer
from blackwarden_collector.mock_lab.redfish_server import MockRedfishServer

__all__ = [
    "EphemeralCertBundle",
    "MockBmcFixture",
    "MockIpmiServer",
    "MockRedfishServer",
    "dell_idrac9_misconfigured_fixture",
    "generate_ephemeral_ca_and_leaf",
    "generate_ephemeral_self_signed",
    "get_mock_device_fixtures",
    "hpe_ilo6_hardened_fixture",
    "openbmc_fixture",
    "supermicro_x13_cipher_zero_fixture",
]
