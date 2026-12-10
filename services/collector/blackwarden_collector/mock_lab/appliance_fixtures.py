"""Mock Security Appliances & Hardware ADC fixtures for Phase E integration tests."""

from __future__ import annotations

from blackwarden_collector.mock_lab.rest_server import MockRestFixture


def fortinet_fortigate_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="fortigate-200f-01",
        endpoints={
            "/api/v2/monitor/system/status": {
                "results": {
                    "hostname": "fg-edge-01",
                    "version": "7.4.5",
                    "model": "FortiGate-200F",
                }
            },
            "/api/v2/cmdb/system/global": {
                "results": {
                    "hostname": "fg-edge-01",
                    "strong-crypto": "disable",
                    "fips-cc": "disable",
                }
            },
            "/api/v2/cmdb/system/admin": {
                "results": [
                    {"name": "admin", "trusthost1": "0.0.0.0 0.0.0.0", "two-factor": "disable"}
                ]
            },
            "/api/v2/cmdb/system/interface": {
                "results": [
                    {"name": "wan1", "role": "wan", "allowaccess": "https ssh ping"},
                    {"name": "mgmt", "role": "lan", "allowaccess": "https ssh"},
                ]
            },
            "/api/v2/cmdb/system/ha": {"results": {"encryption": "disable"}},
            "/api/v2/cmdb/log.syslogd/setting": {
                "results": {"status": "enable", "enc-algorithm": "disable"}
            },
        },
    )


def palo_alto_panos_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="panos-pa3420-01",
        endpoints={
            "/restapi/v10.2/Device/System": {
                "hostname": "pa-dc1-edge01",
                "sw-version": "11.1.4",
                "model": "PA-3420",
            },
            "/restapi/v10.2/Device/ManagementSecurity": {
                "dataplane_mgmt_disabled": False,
                "permitted-ip": [],
                "ha_encrypted": False,
                "fips_cc_mode": False,
                "telnet_enabled": False,
                "http_enabled": True,
                "admin_mfa_enforced": False,
                "syslog_enabled": True,
                "syslog_tls": False,
                "ntp_enabled": True,
            },
        },
    )


def checkpoint_gaia_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="checkpoint-6900-01",
        login_path="/gaia_api/login",
        logout_path="/gaia_api/logout",
        login_token_json_key="sid",
        endpoints={
            "/gaia_api/show-version": {
                "hostname": "cp-gw-01",
                "os-version": "R81.20",
                "product-model": "Quantum 6900",
            },
            "/gaia_api/show-security-posture": {
                "external_portal_disabled": False,
                "trusted_clients_configured": False,
                "clusterxl_sync_encrypted": False,
                "fips_mode": False,
                "syslog_enabled": True,
                "ntp_enabled": True,
            },
        },
    )


def f5_bigip_tmos_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="f5-bigip-i5800-01",
        login_path="/mgmt/shared/authn/login",
        logout_path="/mgmt/shared/authz/tokens/logout",
        login_token_json_key="token",
        endpoints={
            "/mgmt/tm/sys/version": {
                "hostname": "bigip-adc-01",
                "version": "17.1.1",
                "platform": "BIG-IP i5800",
            },
            "/mgmt/tm/net/self": {
                "items": [
                    {"name": "ext-self-ip", "allowService": "default"},
                    {"name": "int-self-ip", "allowService": "none"},
                ]
            },
            "/mgmt/tm/sys/httpd": {"allow": ["ALL"]},
            "/mgmt/tm/sys/security-posture": {
                "is_f5os": False,
                "config_sync_encrypted": False,
                "fips_enabled": False,
                "appliance_mode_enabled": False,
                "secure_lcd_enabled": False,
                "syslog_enabled": True,
                "ntp_enabled": True,
            },
        },
    )


def cisco_ftd_firewall_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="cisco-ftd-3120-01",
        endpoints={
            "/api/fdm/latest/operational/systeminfo": {
                "hostname": "ftd-3120-edge01",
                "softwareVersion": "7.4.2",
                "platformModel": "Secure Firewall 3120",
            },
            "/api/fdm/latest/devicesettings/securityposture": {
                "mgmt_dataplane_isolated": False,
                "mgmt_access_list_configured": False,
                "ha_failover_encrypted": False,
                "fips_cc_mode": False,
            },
        },
    )


def juniper_srx_firewall_fixture() -> MockRestFixture:
    return MockRestFixture(
        name="juniper-srx4100-01",
        endpoints={
            "/rpc/get-software-information": {
                "host-name": "srx-dc1-01",
                "junos-version": "23.4R1",
                "product-model": "SRX4100",
            },
            "/rpc/get-srx-security-posture": {
                "host_inbound_untrusted_blocked": False,
                "mgmt_prefix_acl_configured": False,
                "ha_control_encrypted": False,
                "fips_mode": False,
            },
        },
    )
