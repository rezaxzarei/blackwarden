"""Mock Storage & Fibre Channel SAN fixtures for Phase C integration tests."""

from __future__ import annotations

from blackwarden_collector.mock_lab.fixtures import MockBmcFixture
from blackwarden_collector.mock_lab.rest_server import MockRestFixture


def netapp_ontap_misconfigured_fixture() -> MockRestFixture:
    """Simulated NetApp ONTAP cluster with MAV off, SnapLock off, no external KMIP, SP exposed."""
    return MockRestFixture(
        name="netapp-ontap-01",
        hsts_enabled=True,
        endpoints={
            "/api/cluster": {
                "name": "ontap-prod-cl01",
                "version": {"full": "9.14.1P2"},
                "model": "AFF A400",
            },
            "/api/security": {
                "snaplock_enabled": False,
                "encryption_at_rest_enabled": True,
                "fips_enabled": True,
            },
            "/api/security/multi-admin-verify": {"enabled": False},
            "/api/security/key-managers/external": {"records": []},
            "/api/security/audit/destinations": {
                "records": [{"destination": "10.200.0.50", "transport": "tls"}]
            },
            "/api/cluster/ntp/servers": {"records": [{"server": "10.200.0.10"}]},
            "/api/cluster/nodes": {
                "records": [{"name": "node-01", "service_processor": {"isolated_oob_vlan": False}}]
            },
        },
    )


def pure_flasharray_fixture() -> MockRestFixture:
    """Simulated Pure Storage FlashArray with SafeMode off, Four-Eyes off, and no KMIP."""
    return MockRestFixture(
        name="pure-fa-01",
        login_path="/api/2.26/login",
        logout_path="/api/2.26/logout",
        login_token_header="x-auth-token",
        hsts_enabled=True,
        endpoints={
            "/api/2.26/arrays": {
                "items": [
                    {
                        "name": "pure-fa-x70-01",
                        "version": "6.5.2",
                        "model": "FA-X70R4",
                        "safemode_enabled": False,
                        "four_eyes_approval_enabled": False,
                        "ntp_servers": ["10.200.0.10"],
                    }
                ]
            },
            "/api/2.26/admins/settings": {
                "items": [{"max_login_attempts": 5, "min_password_length": 14}]
            },
            "/api/2.26/kmip": {"items": []},
            "/api/2.26/syslog-servers": {"items": [{"uri": "udp://10.200.0.50:514"}]},
        },
    )


def brocade_fos_san_fixture() -> MockRestFixture:
    """Simulated Broadcom Brocade Gen 7 SAN switch with permissive default zone, DH-CHAP off, SNMPv2c."""
    return MockRestFixture(
        name="brocade-g720-01",
        login_path="/rest/login",
        logout_path="/rest/logout",
        login_token_header="Authorization",
        hsts_enabled=True,
        endpoints={
            "/rest/running/brocade-fibrechannel-switch/fibrechannel-switch": {
                "Response": {
                    "fibrechannel-switch": [
                        {
                            "user-friendly-name": "san-fabric-a-g720",
                            "firmware-version": "v9.2.1",
                            "model": "Brocade G720",
                        }
                    ]
                }
            },
            "/rest/running/brocade-zone/effective-configuration": {
                "Response": {"default-zone-access": "all-access"}
            },
            "/rest/running/brocade-security/auth-spec": {
                "Response": {"dh-chap-enabled": False, "authentication-mode": "off"}
            },
            "/rest/running/brocade-security/ipfilter-policy": {"active_ipv4_policy_enabled": False},
            "/rest/running/brocade-snmp/system": {
                "snmp_enabled": True,
                "snmpv1_enabled": False,
                "snmpv2c_enabled": True,
            },
            "/rest/running/brocade-logging/syslog-server": {
                "servers": ["10.200.0.50"],
                "secure_mode_enabled": True,
            },
        },
    )


def seagate_corvault_redfish_fixture() -> MockBmcFixture:
    """Simulated Seagate Exos CORVAULT over Redfish/Swordfish with SED off & USB service port exposed."""
    return MockBmcFixture(
        name="seagate-corvault-01",
        hsts_enabled=True,
        ipmi_cipher_zero_enabled=False,
        resources={
            "/redfish/v1": {
                "@odata.id": "/redfish/v1",
                "RedfishVersion": "1.15.0",
                "Vendor": "Seagate",
                "Oem": {"Seagate": {}},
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
            "/redfish/v1/Managers": {"Members": [{"@odata.id": "/redfish/v1/Managers/1"}]},
            "/redfish/v1/Managers/1": {
                "Model": "Seagate Exos CORVAULT 4U106",
                "FirmwareVersion": "2.10.0",
                "NetworkProtocol": {"@odata.id": "/redfish/v1/Managers/1/NetworkProtocol"},
                "EthernetInterfaces": {"@odata.id": "/redfish/v1/Managers/1/Eth"},
                "HostInterfaces": {"@odata.id": "/redfish/v1/Managers/1/HI"},
                "VirtualMedia": {"@odata.id": "/redfish/v1/Managers/1/VM"},
                "LogServices": {"@odata.id": "/redfish/v1/Managers/1/Logs"},
                "Oem": {
                    "Seagate": {
                        "Links": {
                            "SeagateSecurity": {
                                "@odata.id": "/redfish/v1/Managers/1/Oem/Seagate/Security"
                            }
                        }
                    }
                },
            },
            "/redfish/v1/Managers/1/Oem/Seagate/Security": {
                "SEDEncryptionEnabled": False,
                "ExternalKMIPEnabled": False,
                "OobManagementIsolated": True,
                "ManufacturingPortDisabled": False,
                "USBServicePortDisabled": False,
            },
            "/redfish/v1/Managers/1/NetworkProtocol": {
                "HostName": "corvault-vault-01.oob.internal",
                "HTTP": {"ProtocolEnabled": False},
                "IPMI": {"ProtocolEnabled": False},
                "NTP": {"ProtocolEnabled": True, "NTPServers": ["10.200.0.10"]},
                "Syslog": {"ProtocolEnabled": True},
            },
            "/redfish/v1/Managers/1/Eth": {"Members": []},
            "/redfish/v1/Managers/1/HI": {"Members": []},
            "/redfish/v1/Managers/1/VM": {"Members": []},
            "/redfish/v1/Managers/1/Logs": {"Members": []},
            "/redfish/v1/Systems": {"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]},
            "/redfish/v1/Systems/1": {
                "Manufacturer": "Seagate",
                "Model": "Exos CORVAULT 4U106",
                "SerialNumber": "SYNTH-SGT-0001",
            },
        },
    )


def ibm_flashsystem_fixture() -> MockRestFixture:
    """Simulated IBM FlashSystem 7300 with Safeguarded Copy active but dual-custody off."""
    return MockRestFixture(
        name="ibm-flash-7300",
        login_path="/rest/v1/auth",
        logout_path="/rest/v1/logout",
        login_token_json_key="token",
        endpoints={
            "/rest/v1/lssystem": {
                "name": "ibm-fs7300-01",
                "code_level": "8.6.2.1",
                "product_name": "IBM FlashSystem 7300",
            },
            "/rest/v1/lssecurity": {
                "dual_custody_enabled": False,
                "encryption_enabled": True,
                "kmip_configured": True,
            },
            "/rest/v1/lssafeguardedpolicy": {"safeguarded_copy_active": True},
        },
    )


def dell_powerstore_fixture() -> MockRestFixture:
    """Simulated Dell PowerStore 5000T with Secure Snapshots disabled."""
    return MockRestFixture(
        name="dell-powerstore-01",
        endpoints={
            "/api/rest/cluster": [
                {"name": "pstore-dc1-01", "software_version": "3.6.1", "model": "PowerStore 5000T"}
            ],
            "/api/rest/security_config": [
                {
                    "secure_snapshots_enabled": False,
                    "is_encryption_enabled": True,
                    "external_kmip_enabled": True,
                }
            ],
        },
    )


def hpe_alletra_fixture() -> MockRestFixture:
    """Simulated HPE Alletra 9000 with Virtual Lock disabled."""
    return MockRestFixture(
        name="hpe-alletra-01",
        endpoints={
            "/api/v1/system": {
                "name": "alletra-9000-01",
                "systemVersion": "9.5.2",
                "model": "HPE Alletra 9000",
            },
            "/api/v1/security": {
                "virtual_lock_enabled": False,
                "fips_encryption_enabled": True,
                "external_kmip_enabled": True,
            },
        },
    )


def huawei_oceanstor_fixture() -> MockRestFixture:
    """Simulated Huawei OceanStor Dorado V6 with HyperLock WORM disabled."""
    return MockRestFixture(
        name="huawei-oceanstor-01",
        endpoints={
            "/deviceManager/rest/system": {
                "data": {
                    "NAME": "dorado-v6-01",
                    "PRODUCTVERSION": "6.1.7",
                    "PRODUCTMODE": "OceanStor Dorado 5000 V6",
                }
            },
            "/deviceManager/rest/security_policy": {
                "data": {
                    "hyperlock_worm_enabled": False,
                    "multi_admin_approval_enabled": False,
                    "data_at_rest_encryption": True,
                }
            },
        },
    )
