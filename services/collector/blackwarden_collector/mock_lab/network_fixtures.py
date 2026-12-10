"""Mock Core Network Switching & Routing fixtures for Phase D integration tests."""

from __future__ import annotations

from blackwarden_collector.mock_lab.rest_server import MockRestFixture


def cisco_iosxe_switch_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="cisco-cat9300-01",
        endpoints={
            "/restconf/data/Cisco-IOS-XE-native:native": {
                "hostname": "cat9300-core-01",
                "version": "17.9.4a",
                "model": "C9300-48P",
            },
            "/restconf/data/Cisco-IOS-XE-native:native/security-posture": {
                "copp_enabled": False,
                "mgmt_vrf_enabled": False,
                "bgp_auth_enabled": False,
                "ospf_auth_enabled": True,
                "netconf_nacm_enabled": False,
                "gnmi_mtls_enabled": False,
                "ntp_auth_enabled": False,
                "cdp_exposed": True,
                "telnet_enabled": True,
                "snmp_enabled": True,
                "snmp_v1_v2c_enabled": True,
                "syslog_enabled": True,
                "ntp_enabled": True,
            },
        },
    )


def arista_eos_spine_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="arista-7050sx3-01",
        endpoints={
            "/command-api": {
                "jsonrpc": "2.0",
                "id": "blackwarden-readonly-1",
                "result": [
                    {
                        "hostname": "spine01-dc1",
                        "version": "4.31.2F",
                        "modelName": "DCS-7050SX3-48YC8",
                    },
                    {
                        "mgmt_vrf_isolated": True,
                        "bgp_auth_enabled": False,
                        "ospf_auth_enabled": True,
                        "ntp_auth_enabled": False,
                        "lldp_exposed_untrusted": False,
                        "telnet_enabled": False,
                        "snmp_enabled": False,
                        "snmp_v1_v2c_enabled": False,
                        "syslog_enabled": True,
                        "ntp_enabled": True,
                    },
                    {"mtls_enforced": False},
                    {"copp_policy_active": False},
                ],
            }
        },
    )


def juniper_junos_router_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="juniper-qfx5120-01",
        endpoints={
            "/rpc/get-software-information": {
                "host-name": "qfx-border-01",
                "junos-version": "23.4R1.9",
                "product-model": "QFX5120-48Y",
            },
            "/rpc/get-configuration": {
                "lo0_filter_applied": False,
                "mgmt_junos_enabled": False,
                "bgp_auth_enabled": False,
                "ospf_auth_enabled": True,
                "netconf_ssh_strict": True,
                "ntp_auth_enabled": False,
                "lldp_exposed_untrusted": True,
                "root_ssh_login_allowed": True,
                "telnet_enabled": False,
                "syslog_enabled": True,
                "ntp_enabled": True,
            },
        },
    )


def nokia_srlinux_leaf_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="nokia-srl-7220-01",
        endpoints={
            "/jsonrpc": {
                "jsonrpc": "2.0",
                "id": 1,
                "result": [
                    {
                        "hostname": "leaf01-ixr",
                        "version": "24.3.1",
                        "platform": "7220 IXR-D3",
                        "bgp_auth_enabled": True,
                        "ntp_auth_enabled": True,
                        "syslog_enabled": True,
                        "ntp_enabled": True,
                    },
                    {"cpm_filter_enabled": False},
                    {"mgmt_network_instance_bound": True, "mtls_enforced": False},
                    {"default_admin_or_linuxadmin_unchanged": True},
                ],
            }
        },
    )


def extreme_exos_switch_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="extreme-5520-01",
        endpoints={
            "/restconf/data/openconfig-system:system": {
                "hostname": "ext-edge-01",
                "software_version": "32.6.1.5",
                "model": "Extreme 5520-48W",
            },
            "/restconf/data/extreme-security:security": {
                "cpu_dos_rate_limiting_enabled": False,
                "mgmt_vrf_enabled": False,
                "restconf_https_only": True,
                "telnet_enabled": True,
                "snmp_enabled": True,
                "snmp_v1_v2c_enabled": True,
                "syslog_enabled": True,
                "ntp_enabled": True,
            },
        },
    )


def huawei_cloudengine_vrp_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="huawei-ce8850-01",
        endpoints={
            "/restconf/data/huawei-system:system": {
                "sysname": "ce8850-spine-01",
                "vrp_version": "8.220",
                "model": "CloudEngine 8850",
            },
            "/restconf/data/huawei-security:security": {
                "cpu_defense_enabled": False,
                "mgmt_vpn_instance_enabled": True,
                "bgp_keychain_enabled": False,
                "ospf_keychain_enabled": True,
                "netconf_nacm_enabled": False,
                "telnet_enabled": False,
            },
        },
    )


def dell_os10_switch_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="dell-os10-s5248-01",
        endpoints={
            "/restconf/data/dell-system:system": {
                "hostname": "os10-leaf-01",
                "os_version": "10.5.6.2",
                "model": "PowerSwitch S5248F-ON",
            },
            "/restconf/data/dell-security:security": {
                "copp_enabled": False,
                "mgmt_vrf_enabled": True,
                "bgp_auth_enabled": False,
            },
        },
    )


def hpe_aruba_aoscx_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="aruba-cx8325-01",
        endpoints={
            "/rest/v10.10/system": {
                "hostname": "aruba-cx-core-01",
                "software_version": "10.13.1000",
                "platform_name": "Aruba CX 8325",
            },
            "/rest/v10.10/system/security": {
                "copp_enabled": False,
                "mgmt_vrf_enabled": False,
                "ntp_auth_enabled": False,
            },
        },
    )


def nvidia_cumulus_nvue_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="nvidia-sn5600-01",
        endpoints={
            "/nvue_v1/system": {
                "hostname": "spectrum-ai-spine01",
                "build": "5.9.0",
                "product_name": "Spectrum SN5600",
            },
            "/nvue_v1/system/security": {
                "copp_enabled": True,
                "mgmt_vrf_enabled": False,
                "gnmi_mtls_enabled": False,
                "bgp_auth_enabled": True,
            },
        },
    )
