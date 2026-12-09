"""Synthetic Redfish & IPMI fixtures representing hardened and misconfigured enterprise BMCs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class MockBmcFixture:
    """Complete Redfish URI map + IPMI behavior for a simulated BMC device."""

    name: str
    readonly_username: str = "blackwarden-ro"
    readonly_password: str = "mock-readonly-pass-only"
    hsts_enabled: bool = True
    ipmi_cipher_zero_enabled: bool = False
    ipmi_anonymous_login_enabled: bool = False
    resources: dict[str, dict[str, Any]] = field(default_factory=dict)


def hpe_ilo6_hardened_fixture() -> MockBmcFixture:
    """Simulated hardened HPE iLO 6 (Gen11) with Silicon RoT, MFA, LDAPS, and read-only user."""
    return MockBmcFixture(
        name="hpe-ilo6-hardened",
        hsts_enabled=True,
        ipmi_cipher_zero_enabled=False,
        resources={
            "/redfish/v1": {
                "@odata.id": "/redfish/v1",
                "RedfishVersion": "1.15.0",
                "Vendor": "HPE",
                "Oem": {"Hpe": {"Manager": [{"ManagerType": "iLO 6"}]}},
                "Managers": {"@odata.id": "/redfish/v1/Managers"},
                "Systems": {"@odata.id": "/redfish/v1/Systems"},
                "AccountService": {"@odata.id": "/redfish/v1/AccountService"},
                "SessionService": {"@odata.id": "/redfish/v1/SessionService"},
            },
            "/redfish/v1/SessionService": {
                "@odata.id": "/redfish/v1/SessionService",
                "ServiceEnabled": True,
                "SessionTimeout": 900,
            },
            "/redfish/v1/AccountService": {
                "@odata.id": "/redfish/v1/AccountService",
                "MinPasswordLength": 14,
                "AccountLockoutThreshold": 5,
                "AccountLockoutDuration": 300,
                "LocalAccountAuth": "Enabled",
                "MultiFactorAuth": {"ClientCertificate": {"Enabled": True}},
                "ActiveDirectory": {
                    "ServiceEnabled": True,
                    "ServiceAddresses": ["ldaps://ad01.corp.internal:636"],
                },
                "Accounts": {"@odata.id": "/redfish/v1/AccountService/Accounts"},
            },
            "/redfish/v1/AccountService/Accounts": {
                "Members": [
                    {"@odata.id": "/redfish/v1/AccountService/Accounts/1"},
                    {"@odata.id": "/redfish/v1/AccountService/Accounts/2"},
                ]
            },
            "/redfish/v1/AccountService/Accounts/1": {
                "Id": "1",
                "UserName": "blackwarden-ro",
                "RoleId": "ReadOnly",
                "Enabled": True,
                "Locked": False,
            },
            "/redfish/v1/AccountService/Accounts/2": {
                "Id": "2",
                "UserName": "breakglass-ops",
                "RoleId": "Administrator",
                "Enabled": True,
                "Locked": False,
            },
            "/redfish/v1/Managers": {"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]},
            "/redfish/v1/Managers/1": {
                "@odata.id": "/redfish/v1/Managers/1",
                "Model": "iLO 6",
                "FirmwareVersion": "1.58",
                "NetworkProtocol": {"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol"},
                "EthernetInterfaces": {"@odata.id": "/redfish/v1/Managers/1/EthernetInterfaces"},
                "HostInterfaces": {"@odata.id": "/redfish/v1/Managers/1/HostInterfaces"},
                "VirtualMedia": {"@odata.id": "/redfish/v1/Managers/1/VirtualMedia"},
                "LogServices": {"@odata.id": "/redfish/v1/Managers/1/LogServices"},
                "GraphicalConsole": {"ServiceEnabled": True},
                "SerialConsole": {"ServiceEnabled": False},
                "Oem": {
                    "Hpe": {
                        "SecurityState": "HighSecurity",
                        "Links": {
                            "SecurityService": {
                                "@odata.id": "/redfish/v1/Managers/1/SecurityService"
                            }
                        },
                    }
                },
            },
            "/redfish/v1/Managers/1/SecurityService": {
                "SiliconRootOfTrustEnabled": True,
                "SignedFirmwareEnforcement": True,
                "SecurityOverrideSwitchState": "Disengaged",
                "RequireHostAuthentication": True,
                "VirtualNICEnabled": False,
                "RemoteSyslogEnabled": True,
                "RemoteSyslogTLS": True,
            },
            "/redfish/v1/Managers/1/NetworkProtocol": {
                "HostName": "ilo-prod-01.oob.internal",
                "HTTP": {"ProtocolEnabled": False},
                "SSH": {"ProtocolEnabled": False, "Port": 22},
                "IPMI": {"ProtocolEnabled": False},
                "SNMP": {"ProtocolEnabled": False},
                "Telnet": {"ProtocolEnabled": False},
                "SSDP": {"ProtocolEnabled": False},
                "KVMIP": {"ProtocolEnabled": True},
                "VirtualMedia": {"ProtocolEnabled": False},
                "NTP": {"ProtocolEnabled": True, "NTPServers": ["10.200.0.10"]},
                "Syslog": {"ProtocolEnabled": True},
            },
            "/redfish/v1/Managers/1/EthernetInterfaces": {
                "Members": [{"@odata.id": "/redfish/v1/Managers/1/EthernetInterfaces/1"}]
            },
            "/redfish/v1/Managers/1/EthernetInterfaces/1": {
                "VLAN": {"VLANEnable": True, "VLANId": 40}
            },
            "/redfish/v1/Managers/1/HostInterfaces": {
                "Members": [{"@odata.id": "/redfish/v1/Managers/1/HostInterfaces/1"}]
            },
            "/redfish/v1/Managers/1/HostInterfaces/1": {
                "InterfaceEnabled": False,
                "AuthenticationModes": ["RedfishSessionAuth"],
            },
            "/redfish/v1/Managers/1/VirtualMedia": {"Members": []},
            "/redfish/v1/Managers/1/LogServices": {
                "Members": [{"@odata.id": "/redfish/v1/Managers/1/LogServices/IEL"}]
            },
            "/redfish/v1/Managers/1/LogServices/IEL": {"ServiceEnabled": True},
            "/redfish/v1/Systems": {"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]},
            "/redfish/v1/Systems/1": {
                "Manufacturer": "HPE",
                "Model": "ProLiant DL380 Gen11",
                "SerialNumber": "SYNTH-HPE-0001",
                "TrustedModules": [{"Status": {"State": "Enabled"}}],
                "SecureBoot": {"@odata.id": "/redfish/v1/Systems/1/SecureBoot"},
            },
            "/redfish/v1/Systems/1/SecureBoot": {"SecureBootEnable": True},
        },
    )


def dell_idrac9_misconfigured_fixture() -> MockBmcFixture:
    """Simulated misconfigured Dell iDRAC 9 (Lockdown off, OS-BMC USB pass-through open)."""
    return MockBmcFixture(
        name="dell-idrac9-misconfigured",
        hsts_enabled=False,
        ipmi_cipher_zero_enabled=False,
        resources={
            "/redfish/v1": {
                "@odata.id": "/redfish/v1",
                "RedfishVersion": "1.13.0",
                "Vendor": "Dell",
                "Oem": {"Dell": {}},
                "Managers": {"@odata.id": "/redfish/v1/Managers"},
                "Systems": {"@odata.id": "/redfish/v1/Systems"},
                "AccountService": {"@odata.id": "/redfish/v1/AccountService"},
                "SessionService": {"@odata.id": "/redfish/v1/SessionService"},
            },
            "/redfish/v1/SessionService": {"SessionTimeout": 7200},
            "/redfish/v1/AccountService": {
                "MinPasswordLength": 8,
                "AccountLockoutThreshold": 0,
                "LDAP": {
                    "ServiceEnabled": True,
                    "ServiceAddresses": ["ldap://legacy-ldap.corp.internal:389"],
                },
                "Accounts": {"@odata.id": "/redfish/v1/AccountService/Accounts"},
            },
            "/redfish/v1/AccountService/Accounts": {
                "Members": [
                    {"@odata.id": "/redfish/v1/AccountService/Accounts/1"},
                    {"@odata.id": "/redfish/v1/AccountService/Accounts/2"},
                ]
            },
            "/redfish/v1/AccountService/Accounts/1": {
                "Id": "1",
                "UserName": "root",
                "RoleId": "Administrator",
                "Enabled": True,
            },
            "/redfish/v1/AccountService/Accounts/2": {
                "Id": "2",
                "UserName": "blackwarden-ro",
                "RoleId": "ReadOnly",
                "Enabled": True,
            },
            "/redfish/v1/Managers": {
                "Members": [{"@odata.id": "/redfish/v1/Managers/iDRAC.Embedded.1"}]
            },
            "/redfish/v1/Managers/iDRAC.Embedded.1": {
                "Model": "15G Monolithic iDRAC 9",
                "FirmwareVersion": "6.10.30.00",
                "NetworkProtocol": {
                    "@odata.id": "/redfish/v1/Managers/iDRAC.Embedded.1/NetworkProtocol"
                },
                "EthernetInterfaces": {"@odata.id": "/redfish/v1/Managers/iDRAC.Embedded.1/Eth"},
                "HostInterfaces": {"@odata.id": "/redfish/v1/Managers/iDRAC.Embedded.1/HI"},
                "VirtualMedia": {"@odata.id": "/redfish/v1/Managers/iDRAC.Embedded.1/VM"},
                "LogServices": {"@odata.id": "/redfish/v1/Managers/iDRAC.Embedded.1/Logs"},
                "Oem": {
                    "Dell": {
                        "Links": {
                            "DellAttributes": {
                                "@odata.id": "/redfish/v1/Managers/iDRAC.Embedded.1/Oem/Dell/DellAttributes/iDRAC.Embedded.1"
                            }
                        }
                    }
                },
            },
            "/redfish/v1/Managers/iDRAC.Embedded.1/Oem/Dell/DellAttributes/iDRAC.Embedded.1": {
                "Attributes": {
                    "Lockdown.1.SystemLockdown": "Disabled",
                    "OS-BMC.1.AdminState": "Enabled",
                    "Security.1.SignedFirmwareUpdate": "Enabled",
                    "SysLog.1.SysLogEnable": "Disabled",
                    "IPBlocking.1.RangeEnable": "Disabled",
                    "VirtualConsole.1.EncryptEnable": "Disabled",
                }
            },
            "/redfish/v1/Managers/iDRAC.Embedded.1/NetworkProtocol": {
                "HostName": "idrac-app-07.oob.internal",
                "HTTP": {"ProtocolEnabled": True},
                "SSH": {"ProtocolEnabled": True, "Port": 22},
                "IPMI": {"ProtocolEnabled": True},
                "SNMP": {"ProtocolEnabled": True, "EnableSNMPv2c": True},
                "Telnet": {"ProtocolEnabled": False},
                "SSDP": {"ProtocolEnabled": True},
                "KVMIP": {"ProtocolEnabled": True},
                "VirtualMedia": {"ProtocolEnabled": True},
                "NTP": {"ProtocolEnabled": False, "NTPServers": []},
            },
            "/redfish/v1/Managers/iDRAC.Embedded.1/Eth": {"Members": []},
            "/redfish/v1/Managers/iDRAC.Embedded.1/HI": {"Members": []},
            "/redfish/v1/Managers/iDRAC.Embedded.1/VM": {
                "Members": [{"@odata.id": "/redfish/v1/Managers/iDRAC.Embedded.1/VM/CD"}]
            },
            "/redfish/v1/Managers/iDRAC.Embedded.1/VM/CD": {"Inserted": True},
            "/redfish/v1/Managers/iDRAC.Embedded.1/Logs": {"Members": []},
            "/redfish/v1/Systems": {
                "Members": [{"@odata.id": "/redfish/v1/Systems/System.Embedded.1"}]
            },
            "/redfish/v1/Systems/System.Embedded.1": {
                "Manufacturer": "Dell Inc.",
                "Model": "PowerEdge R750",
                "SerialNumber": "SYNTH-DELL-0007",
                "SecureBoot": {"@odata.id": "/redfish/v1/Systems/System.Embedded.1/SecureBoot"},
            },
            "/redfish/v1/Systems/System.Embedded.1/SecureBoot": {"SecureBootEnable": False},
        },
    )


def supermicro_x13_cipher_zero_fixture() -> MockBmcFixture:
    """Simulated Supermicro X13 BMC with IPMI Cipher Suite 0 & unrestricted KCS."""
    return MockBmcFixture(
        name="supermicro-x13-cipher-zero",
        hsts_enabled=False,
        ipmi_cipher_zero_enabled=True,
        ipmi_anonymous_login_enabled=True,
        resources={
            "/redfish/v1": {
                "@odata.id": "/redfish/v1",
                "RedfishVersion": "1.14.0",
                "Vendor": "Supermicro",
                "Oem": {"Supermicro": {}},
                "Managers": {"@odata.id": "/redfish/v1/Managers"},
                "Systems": {"@odata.id": "/redfish/v1/Systems"},
                "AccountService": {"@odata.id": "/redfish/v1/AccountService"},
                "SessionService": {"@odata.id": "/redfish/v1/SessionService"},
            },
            "/redfish/v1/SessionService": {"SessionTimeout": 1800},
            "/redfish/v1/AccountService": {
                "MinPasswordLength": 10,
                "AccountLockoutThreshold": 5,
                "Accounts": {"@odata.id": "/redfish/v1/AccountService/Accounts"},
            },
            "/redfish/v1/AccountService/Accounts": {
                "Members": [
                    {"@odata.id": "/redfish/v1/AccountService/Accounts/1"},
                    {"@odata.id": "/redfish/v1/AccountService/Accounts/2"},
                ]
            },
            "/redfish/v1/AccountService/Accounts/1": {
                "Id": "1",
                "UserName": "ADMIN",
                "RoleId": "Administrator",
                "Enabled": True,
            },
            "/redfish/v1/AccountService/Accounts/2": {
                "Id": "2",
                "UserName": "blackwarden-ro",
                "RoleId": "ReadOnly",
                "Enabled": True,
            },
            "/redfish/v1/Managers": {"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]},
            "/redfish/v1/Managers/1": {
                "Model": "Supermicro X13 AST2600 BMC",
                "FirmwareVersion": "01.04.12",
                "NetworkProtocol": {"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol"},
                "EthernetInterfaces": {"@odata.id": "/redfish/v1/Managers/1/Eth"},
                "HostInterfaces": {"@odata.id": "/redfish/v1/Managers/1/HI"},
                "VirtualMedia": {"@odata.id": "/redfish/v1/Managers/1/VM"},
                "LogServices": {"@odata.id": "/redfish/v1/Managers/1/Logs"},
                "Oem": {
                    "Supermicro": {
                        "HardwareRootOfTrust": True,
                        "SignedFirmwareEnforcement": True,
                        "KCSAccessControl": "AllowAll",
                        "Links": {
                            "IPAccessControl": {
                                "@odata.id": "/redfish/v1/Managers/1/Oem/Supermicro/IPAccessControl"
                            },
                            "Syslog": {"@odata.id": "/redfish/v1/Managers/1/Oem/Supermicro/Syslog"},
                        },
                    }
                },
            },
            "/redfish/v1/Managers/1/Oem/Supermicro/IPAccessControl": {"ServiceEnabled": False},
            "/redfish/v1/Managers/1/Oem/Supermicro/Syslog": {"EnableSyslog": False},
            "/redfish/v1/Managers/1/NetworkProtocol": {
                "HostName": "bmc-gpu-12.oob.internal",
                "HTTP": {"ProtocolEnabled": True},
                "SSH": {"ProtocolEnabled": True, "Port": 22},
                "IPMI": {"ProtocolEnabled": True},
                "SNMP": {"ProtocolEnabled": True, "EnableSNMPv1": True},
                "Telnet": {"ProtocolEnabled": True},
                "NTP": {"ProtocolEnabled": True, "NTPServers": ["10.200.0.10"]},
            },
            "/redfish/v1/Managers/1/Eth": {"Members": []},
            "/redfish/v1/Managers/1/HI": {"Members": []},
            "/redfish/v1/Managers/1/VM": {"Members": []},
            "/redfish/v1/Managers/1/Logs": {"Members": []},
            "/redfish/v1/Systems": {"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]},
            "/redfish/v1/Systems/1": {
                "Manufacturer": "Supermicro",
                "Model": "SYS-421GE-TNRT (X13)",
                "SerialNumber": "SYNTH-SM-0012",
            },
        },
    )


def openbmc_fixture() -> MockBmcFixture:
    """Simulated OpenBMC (`bmcweb`) controller with mTLS enabled."""
    return MockBmcFixture(
        name="openbmc-standard",
        hsts_enabled=True,
        ipmi_cipher_zero_enabled=False,
        resources={
            "/redfish/v1": {
                "@odata.id": "/redfish/v1",
                "RedfishVersion": "1.16.0",
                "Vendor": "OpenBMC",
                "Oem": {"OpenBMC": {}},
                "Managers": {"@odata.id": "/redfish/v1/Managers"},
                "Systems": {"@odata.id": "/redfish/v1/Systems"},
                "AccountService": {"@odata.id": "/redfish/v1/AccountService"},
                "SessionService": {"@odata.id": "/redfish/v1/SessionService"},
            },
            "/redfish/v1/SessionService": {"SessionTimeout": 600},
            "/redfish/v1/AccountService": {
                "MinPasswordLength": 12,
                "AccountLockoutThreshold": 3,
                "Oem": {"OpenBMC": {"AuthMethods": {"TLS": True}}},
                "Accounts": {"@odata.id": "/redfish/v1/AccountService/Accounts"},
            },
            "/redfish/v1/AccountService/Accounts": {
                "Members": [{"@odata.id": "/redfish/v1/AccountService/Accounts/1"}]
            },
            "/redfish/v1/AccountService/Accounts/1": {
                "Id": "1",
                "UserName": "blackwarden-ro",
                "RoleId": "ReadOnly",
                "Enabled": True,
            },
            "/redfish/v1/Managers": {"Members": [{"@odata.id": "/redfish/v1/Managers/bmc"}]},
            "/redfish/v1/Managers/bmc": {
                "Model": "OpenBMC bmcweb",
                "FirmwareVersion": "2.15.0",
                "NetworkProtocol": {"@odata.id": "/redfish/v1/Managers/bmc/NetworkProtocol"},
                "EthernetInterfaces": {"@odata.id": "/redfish/v1/Managers/bmc/Eth"},
                "HostInterfaces": {"@odata.id": "/redfish/v1/Managers/bmc/HI"},
                "VirtualMedia": {"@odata.id": "/redfish/v1/Managers/bmc/VM"},
                "LogServices": {"@odata.id": "/redfish/v1/Managers/bmc/Logs"},
            },
            "/redfish/v1/Managers/bmc/NetworkProtocol": {
                "HostName": "openbmc-rack3-04.oob.internal",
                "HTTP": {"ProtocolEnabled": False},
                "SSH": {"ProtocolEnabled": False},
                "IPMI": {"ProtocolEnabled": False},
                "NTP": {"ProtocolEnabled": True, "NTPServers": ["10.200.0.10"]},
            },
            "/redfish/v1/Managers/bmc/Eth": {"Members": []},
            "/redfish/v1/Managers/bmc/HI": {"Members": []},
            "/redfish/v1/Managers/bmc/VM": {"Members": []},
            "/redfish/v1/Managers/bmc/Logs": {"Members": []},
            "/redfish/v1/Systems": {"Members": [{"@odata.id": "/redfish/v1/Systems/system"}]},
            "/redfish/v1/Systems/system": {
                "Manufacturer": "OpenCompute",
                "Model": "Yosemite V3",
                "SerialNumber": "SYNTH-OBMC-0004",
            },
        },
    )


def lenovo_xcc2_fixture() -> MockBmcFixture:
    """Simulated Lenovo ThinkSystem XCC2 with USB-over-Ethernet open, KCS AllowAll, and IPMI on."""
    return MockBmcFixture(
        name="lenovo-xcc2-misconfigured",
        hsts_enabled=False,
        ipmi_cipher_zero_enabled=False,
        resources={
            "/redfish/v1": {
                "@odata.id": "/redfish/v1",
                "RedfishVersion": "1.15.0",
                "Vendor": "Lenovo",
                "Oem": {"Lenovo": {}},
                "Managers": {"@odata.id": "/redfish/v1/Managers"},
                "Systems": {"@odata.id": "/redfish/v1/Systems"},
                "AccountService": {"@odata.id": "/redfish/v1/AccountService"},
                "SessionService": {"@odata.id": "/redfish/v1/SessionService"},
            },
            "/redfish/v1/SessionService": {"SessionTimeout": 3600},
            "/redfish/v1/AccountService": {
                "MinPasswordLength": 8,
                "AccountLockoutThreshold": 0,
                "Accounts": {"@odata.id": "/redfish/v1/AccountService/Accounts"},
            },
            "/redfish/v1/AccountService/Accounts": {
                "Members": [{"@odata.id": "/redfish/v1/AccountService/Accounts/1"}]
            },
            "/redfish/v1/AccountService/Accounts/1": {
                "Id": "1",
                "UserName": "blackwarden-ro",
                "RoleId": "ReadOnly",
                "Enabled": True,
            },
            "/redfish/v1/Managers": {"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]},
            "/redfish/v1/Managers/1": {
                "Model": "Lenovo XClarity Controller 2 (XCC2)",
                "FirmwareVersion": "4.20",
                "NetworkProtocol": {"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol"},
                "EthernetInterfaces": {"@odata.id": "/redfish/v1/Managers/1/Eth"},
                "HostInterfaces": {"@odata.id": "/redfish/v1/Managers/1/HI"},
                "VirtualMedia": {"@odata.id": "/redfish/v1/Managers/1/VM"},
                "LogServices": {"@odata.id": "/redfish/v1/Managers/1/Logs"},
                "Oem": {
                    "Lenovo": {
                        "Links": {
                            "LenovoSecurity": {
                                "@odata.id": "/redfish/v1/Managers/1/Oem/Lenovo/Security"
                            }
                        }
                    }
                },
            },
            "/redfish/v1/Managers/1/Oem/Lenovo/Security": {
                "SignedFirmwareEnforcement": True,
                "HardwareRootOfTrust": True,
                "KCSPolicy": "AllowAll",
                "USBOverEthernetEnabled": True,
                "ExtendedAuditLogging": True,
                "ChassisIntrusionEnabled": False,
                "SEDEncryptionEnabled": True,
            },
            "/redfish/v1/Managers/1/NetworkProtocol": {
                "HostName": "xcc-compute-09.oob.internal",
                "HTTP": {"ProtocolEnabled": True},
                "SSH": {"ProtocolEnabled": True, "Port": 22},
                "IPMI": {"ProtocolEnabled": True},
                "NTP": {"ProtocolEnabled": True, "NTPServers": ["10.200.0.10"]},
                "Syslog": {"ProtocolEnabled": False},
            },
            "/redfish/v1/Managers/1/Eth": {"Members": []},
            "/redfish/v1/Managers/1/HI": {"Members": []},
            "/redfish/v1/Managers/1/VM": {"Members": []},
            "/redfish/v1/Managers/1/Logs": {"Members": []},
            "/redfish/v1/Systems": {"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]},
            "/redfish/v1/Systems/1": {
                "Manufacturer": "Lenovo",
                "Model": "ThinkSystem SR650 V3",
                "SerialNumber": "SYNTH-LNV-0009",
            },
        },
    )


def cisco_ucs_cimc_fixture() -> MockBmcFixture:
    """Simulated Cisco UCS C240 M7 (CIMC) with IPMI enabled, KVM encryption off, IP blocking off."""
    return MockBmcFixture(
        name="cisco-ucs-cimc",
        hsts_enabled=True,
        ipmi_cipher_zero_enabled=False,
        resources={
            "/redfish/v1": {
                "@odata.id": "/redfish/v1",
                "RedfishVersion": "1.14.0",
                "Vendor": "Cisco",
                "Oem": {"Cisco": {}},
                "Managers": {"@odata.id": "/redfish/v1/Managers"},
                "Systems": {"@odata.id": "/redfish/v1/Systems"},
                "AccountService": {"@odata.id": "/redfish/v1/AccountService"},
                "SessionService": {"@odata.id": "/redfish/v1/SessionService"},
            },
            "/redfish/v1/SessionService": {"SessionTimeout": 900},
            "/redfish/v1/AccountService": {
                "MinPasswordLength": 14,
                "AccountLockoutThreshold": 5,
                "Accounts": {"@odata.id": "/redfish/v1/AccountService/Accounts"},
            },
            "/redfish/v1/AccountService/Accounts": {
                "Members": [{"@odata.id": "/redfish/v1/AccountService/Accounts/1"}]
            },
            "/redfish/v1/AccountService/Accounts/1": {
                "Id": "1",
                "UserName": "blackwarden-ro",
                "RoleId": "ReadOnly",
                "Enabled": True,
            },
            "/redfish/v1/Managers": {"Members": [{"@odata.id": "/redfish/v1/Managers/CIMC"}]},
            "/redfish/v1/Managers/CIMC": {
                "Model": "Cisco UCS CIMC M7",
                "FirmwareVersion": "4.3.2",
                "NetworkProtocol": {"@odata.id": "/redfish/v1/Managers/CIMC/NetworkProtocol"},
                "EthernetInterfaces": {"@odata.id": "/redfish/v1/Managers/CIMC/Eth"},
                "HostInterfaces": {"@odata.id": "/redfish/v1/Managers/CIMC/HI"},
                "VirtualMedia": {"@odata.id": "/redfish/v1/Managers/CIMC/VM"},
                "LogServices": {"@odata.id": "/redfish/v1/Managers/CIMC/Logs"},
                "Oem": {
                    "Cisco": {
                        "Links": {
                            "CiscoSecurity": {
                                "@odata.id": "/redfish/v1/Managers/CIMC/Oem/Cisco/Security"
                            }
                        }
                    }
                },
            },
            "/redfish/v1/Managers/CIMC/Oem/Cisco/Security": {
                "TrustAnchorModuleVerified": True,
                "SignedFirmwareEnforcement": True,
                "IPBlockingEnabled": False,
                "KVMEncryptionEnabled": False,
                "HostKCSAccess": "Restricted",
            },
            "/redfish/v1/Managers/CIMC/NetworkProtocol": {
                "HostName": "ucs-c240-03.oob.internal",
                "HTTP": {"ProtocolEnabled": False},
                "IPMI": {"ProtocolEnabled": True},
                "KVMIP": {"ProtocolEnabled": True},
                "NTP": {"ProtocolEnabled": True, "NTPServers": ["10.200.0.10"]},
                "Syslog": {"ProtocolEnabled": True},
            },
            "/redfish/v1/Managers/CIMC/Eth": {"Members": []},
            "/redfish/v1/Managers/CIMC/HI": {"Members": []},
            "/redfish/v1/Managers/CIMC/VM": {"Members": []},
            "/redfish/v1/Managers/CIMC/Logs": {"Members": []},
            "/redfish/v1/Systems": {"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]},
            "/redfish/v1/Systems/1": {
                "Manufacturer": "Cisco Systems Inc",
                "Model": "UCSC-C240-M7SX",
                "SerialNumber": "SYNTH-CISCO-0003",
            },
        },
    )


def nvidia_bluefield3_dpu_fixture() -> MockBmcFixture:
    """Simulated NVIDIA BlueField-3 DPU BMC with Zero-Trust Restricted Mode disabled."""
    return MockBmcFixture(
        name="nvidia-bluefield3-dpu",
        hsts_enabled=True,
        ipmi_cipher_zero_enabled=False,
        resources={
            "/redfish/v1": {
                "@odata.id": "/redfish/v1",
                "RedfishVersion": "1.17.0",
                "Vendor": "NVIDIA",
                "Oem": {"Nvidia": {}},
                "Managers": {"@odata.id": "/redfish/v1/Managers"},
                "Systems": {"@odata.id": "/redfish/v1/Systems"},
                "AccountService": {"@odata.id": "/redfish/v1/AccountService"},
                "SessionService": {"@odata.id": "/redfish/v1/SessionService"},
            },
            "/redfish/v1/SessionService": {"SessionTimeout": 600},
            "/redfish/v1/AccountService": {
                "MinPasswordLength": 14,
                "AccountLockoutThreshold": 5,
                "Accounts": {"@odata.id": "/redfish/v1/AccountService/Accounts"},
            },
            "/redfish/v1/AccountService/Accounts": {
                "Members": [{"@odata.id": "/redfish/v1/AccountService/Accounts/1"}]
            },
            "/redfish/v1/AccountService/Accounts/1": {
                "Id": "1",
                "UserName": "blackwarden-ro",
                "RoleId": "ReadOnly",
                "Enabled": True,
            },
            "/redfish/v1/Managers": {
                "Members": [{"@odata.id": "/redfish/v1/Managers/Bluefield_BMC"}]
            },
            "/redfish/v1/Managers/Bluefield_BMC": {
                "Model": "NVIDIA BlueField-3 DPU BMC",
                "FirmwareVersion": "24.07.1",
                "NetworkProtocol": {
                    "@odata.id": "/redfish/v1/Managers/Bluefield_BMC/NetworkProtocol"
                },
                "EthernetInterfaces": {"@odata.id": "/redfish/v1/Managers/Bluefield_BMC/Eth"},
                "HostInterfaces": {"@odata.id": "/redfish/v1/Managers/Bluefield_BMC/HI"},
                "VirtualMedia": {"@odata.id": "/redfish/v1/Managers/Bluefield_BMC/VM"},
                "LogServices": {"@odata.id": "/redfish/v1/Managers/Bluefield_BMC/Logs"},
                "Oem": {
                    "Nvidia": {
                        "Links": {
                            "BlueFieldSecurity": {
                                "@odata.id": "/redfish/v1/Managers/Bluefield_BMC/Oem/Nvidia/BlueFieldSecurity"
                            }
                        }
                    }
                },
            },
            "/redfish/v1/Managers/Bluefield_BMC/Oem/Nvidia/BlueFieldSecurity": {
                "HardwareRootOfTrustEnabled": True,
                "SignedFirmwareEnforcement": True,
                "ZeroTrustRestrictedMode": False,
                "NicHostRestrictionEnabled": False,
                "SignedKernelModulesEnforced": False,
            },
            "/redfish/v1/Managers/Bluefield_BMC/NetworkProtocol": {
                "HostName": "bf3-ai-node01.oob.internal",
                "HTTP": {"ProtocolEnabled": False},
                "IPMI": {"ProtocolEnabled": False},
                "NTP": {"ProtocolEnabled": True, "NTPServers": ["10.200.0.10"]},
                "Syslog": {"ProtocolEnabled": True},
            },
            "/redfish/v1/Managers/Bluefield_BMC/Eth": {"Members": []},
            "/redfish/v1/Managers/Bluefield_BMC/HI": {"Members": []},
            "/redfish/v1/Managers/Bluefield_BMC/VM": {"Members": []},
            "/redfish/v1/Managers/Bluefield_BMC/Logs": {"Members": []},
            "/redfish/v1/Systems": {"Members": [{"@odata.id": "/redfish/v1/Systems/Bluefield"}]},
            "/redfish/v1/Systems/Bluefield": {
                "Manufacturer": "NVIDIA",
                "Model": "BlueField-3 B3220 DPU",
                "SerialNumber": "SYNTH-NVDA-0001",
            },
        },
    )


def huawei_ibmc_fixture() -> MockBmcFixture:
    """Simulated Huawei FusionServer iBMC V3 with IPMI enabled and plaintext syslog."""
    return MockBmcFixture(
        name="huawei-ibmc-v3",
        hsts_enabled=True,
        ipmi_cipher_zero_enabled=False,
        resources={
            "/redfish/v1": {
                "@odata.id": "/redfish/v1",
                "RedfishVersion": "1.14.0",
                "Vendor": "Huawei",
                "Oem": {"Huawei": {}},
                "Managers": {"@odata.id": "/redfish/v1/Managers"},
                "Systems": {"@odata.id": "/redfish/v1/Systems"},
                "AccountService": {"@odata.id": "/redfish/v1/AccountService"},
                "SessionService": {"@odata.id": "/redfish/v1/SessionService"},
            },
            "/redfish/v1/SessionService": {"SessionTimeout": 900},
            "/redfish/v1/AccountService": {
                "MinPasswordLength": 12,
                "AccountLockoutThreshold": 5,
                "Accounts": {"@odata.id": "/redfish/v1/AccountService/Accounts"},
            },
            "/redfish/v1/AccountService/Accounts": {
                "Members": [{"@odata.id": "/redfish/v1/AccountService/Accounts/1"}]
            },
            "/redfish/v1/AccountService/Accounts/1": {
                "Id": "1",
                "UserName": "blackwarden-ro",
                "RoleId": "ReadOnly",
                "Enabled": True,
            },
            "/redfish/v1/Managers": {"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]},
            "/redfish/v1/Managers/1": {
                "Model": "Huawei iBMC V3",
                "FirmwareVersion": "3.18.00",
                "NetworkProtocol": {"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol"},
                "EthernetInterfaces": {"@odata.id": "/redfish/v1/Managers/1/Eth"},
                "HostInterfaces": {"@odata.id": "/redfish/v1/Managers/1/HI"},
                "VirtualMedia": {"@odata.id": "/redfish/v1/Managers/1/VM"},
                "LogServices": {"@odata.id": "/redfish/v1/Managers/1/Logs"},
                "Oem": {
                    "Huawei": {
                        "Links": {
                            "HuaweiSecurity": {
                                "@odata.id": "/redfish/v1/Managers/1/Oem/Huawei/Security"
                            }
                        }
                    }
                },
            },
            "/redfish/v1/Managers/1/Oem/Huawei/Security": {
                "HardwareRootOfTrust": True,
                "SignedFirmwareEnforcement": True,
                "IPAccessControlEnabled": False,
                "KCSAccessControl": "Restricted",
                "SyslogTLS": False,
            },
            "/redfish/v1/Managers/1/NetworkProtocol": {
                "HostName": "ibmc-fusion-05.oob.internal",
                "HTTP": {"ProtocolEnabled": False},
                "IPMI": {"ProtocolEnabled": True},
                "NTP": {"ProtocolEnabled": True, "NTPServers": ["10.200.0.10"]},
                "Syslog": {"ProtocolEnabled": True},
            },
            "/redfish/v1/Managers/1/Eth": {"Members": []},
            "/redfish/v1/Managers/1/HI": {"Members": []},
            "/redfish/v1/Managers/1/VM": {"Members": []},
            "/redfish/v1/Managers/1/Logs": {"Members": []},
            "/redfish/v1/Systems": {"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]},
            "/redfish/v1/Systems/1": {
                "Manufacturer": "Huawei",
                "Model": "FusionServer 2288H V7",
                "SerialNumber": "SYNTH-HWEI-0005",
            },
        },
    )


def ibm_power10_ebmc_fixture() -> MockBmcFixture:
    """Simulated hardened IBM Power10 eBMC with NIST SP 800-131A mode and IPMI disabled."""
    return MockBmcFixture(
        name="ibm-power10-ebmc",
        hsts_enabled=True,
        ipmi_cipher_zero_enabled=False,
        resources={
            "/redfish/v1": {
                "@odata.id": "/redfish/v1",
                "RedfishVersion": "1.15.0",
                "Vendor": "IBM",
                "Oem": {"IBM": {}},
                "Managers": {"@odata.id": "/redfish/v1/Managers"},
                "Systems": {"@odata.id": "/redfish/v1/Systems"},
                "AccountService": {"@odata.id": "/redfish/v1/AccountService"},
                "SessionService": {"@odata.id": "/redfish/v1/SessionService"},
            },
            "/redfish/v1/SessionService": {"SessionTimeout": 600},
            "/redfish/v1/AccountService": {
                "MinPasswordLength": 14,
                "AccountLockoutThreshold": 5,
                "MultiFactorAuth": {"ClientCertificate": {"Enabled": True}},
                "Accounts": {"@odata.id": "/redfish/v1/AccountService/Accounts"},
            },
            "/redfish/v1/AccountService/Accounts": {
                "Members": [{"@odata.id": "/redfish/v1/AccountService/Accounts/1"}]
            },
            "/redfish/v1/AccountService/Accounts/1": {
                "Id": "1",
                "UserName": "blackwarden-ro",
                "RoleId": "ReadOnly",
                "Enabled": True,
            },
            "/redfish/v1/Managers": {"Members": [{"@odata.id": "/redfish/v1/Managers/bmc"}]},
            "/redfish/v1/Managers/bmc": {
                "Model": "IBM Power10 eBMC",
                "FirmwareVersion": "1060.10",
                "NetworkProtocol": {"@odata.id": "/redfish/v1/Managers/bmc/NetworkProtocol"},
                "EthernetInterfaces": {"@odata.id": "/redfish/v1/Managers/bmc/Eth"},
                "HostInterfaces": {"@odata.id": "/redfish/v1/Managers/bmc/HI"},
                "VirtualMedia": {"@odata.id": "/redfish/v1/Managers/bmc/VM"},
                "LogServices": {"@odata.id": "/redfish/v1/Managers/bmc/Logs"},
                "Oem": {
                    "IBM": {
                        "Links": {
                            "IbmSecurity": {
                                "@odata.id": "/redfish/v1/Managers/bmc/Oem/IBM/Security"
                            }
                        }
                    }
                },
            },
            "/redfish/v1/Managers/bmc/Oem/IBM/Security": {
                "HardwareRootOfTrust": True,
                "SignedFirmwareEnforcement": True,
                "Nist800131aMode": True,
                "IpmiPolicyDisabled": True,
            },
            "/redfish/v1/Managers/bmc/NetworkProtocol": {
                "HostName": "power10-ebmc-01.oob.internal",
                "HTTP": {"ProtocolEnabled": False},
                "IPMI": {"ProtocolEnabled": False},
                "NTP": {"ProtocolEnabled": True, "NTPServers": ["10.200.0.10"]},
                "Syslog": {"ProtocolEnabled": True},
            },
            "/redfish/v1/Managers/bmc/Eth": {"Members": []},
            "/redfish/v1/Managers/bmc/HI": {"Members": []},
            "/redfish/v1/Managers/bmc/VM": {"Members": []},
            "/redfish/v1/Managers/bmc/Logs": {"Members": []},
            "/redfish/v1/Systems": {"Members": [{"@odata.id": "/redfish/v1/Systems/system"}]},
            "/redfish/v1/Systems/system": {
                "Manufacturer": "IBM",
                "Model": "Power S1022",
                "SerialNumber": "SYNTH-IBM-0001",
            },
        },
    )


def get_mock_device_fixtures() -> list[MockBmcFixture]:
    """Return the standard 4-vendor synthetic Mock BMC Lab fleet."""
    return [
        hpe_ilo6_hardened_fixture(),
        dell_idrac9_misconfigured_fixture(),
        supermicro_x13_cipher_zero_fixture(),
        openbmc_fixture(),
    ]


def get_phase_b_compute_fixtures() -> list[MockBmcFixture]:
    """Return the 5 additional Phase B Compute/Ring -3 mock devices (Lenovo, Cisco, NVIDIA, Huawei, IBM)."""
    return [
        lenovo_xcc2_fixture(),
        cisco_ucs_cimc_fixture(),
        nvidia_bluefield3_dpu_fixture(),
        huawei_ibmc_fixture(),
        ibm_power10_ebmc_fixture(),
    ]
