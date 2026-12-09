"""Phase 4 tests for Explainable Fleet Peer-Group ML Outliers & leakage-free evaluation."""

from __future__ import annotations

from uuid import uuid4

from blackwarden_control.analytics import (
    FleetPeerGroupOutlierEngine,
    PeerDeviceSample,
    export_anonymized_feature_dataset,
)

from blackwarden_core.enums import HostInterfacePolicy, OutlierCategory, VendorType
from blackwarden_core.posture import (
    AuthenticationPosture,
    CanonicalBmcPosture,
    DeviceIdentity,
    HardwareSecurityPosture,
    IpmiPosture,
    LocalAccountSummary,
    NetworkServicesPosture,
    OperationalHygienePosture,
    TlsCertificatePosture,
)


def _baseline_r750(idx: int) -> CanonicalBmcPosture:
    return CanonicalBmcPosture(
        collector_id="coll-dc1",
        is_synthetic_demo=True,
        identity=DeviceIdentity(
            vendor=VendorType.DELL_IDRAC,
            product_family="iDRAC",
            hardware_generation="iDRAC 9",
            server_model="PowerEdge R750",
            serial_number=f"SYNTH-R750-{idx:04d}",
            hostname=f"idrac-r750-{idx:02d}.oob.internal",
            management_address=f"10.200.20.{idx}",
            enclave_name="dc1-prod",
            firmware_version="6.10.30.00",
        ),
        authentication=AuthenticationPosture(
            accounts=[
                LocalAccountSummary(
                    username="blackwarden-ro",
                    role_id="ReadOnly",
                    enabled=True,
                    has_admin_privileges=False,
                ),
                LocalAccountSummary(
                    username="breakglass",
                    role_id="Administrator",
                    enabled=True,
                    has_admin_privileges=True,
                ),
            ],
            mfa_supported=True,
            mfa_enforced=True,
            account_lockout_threshold=5,
            session_timeout_seconds=900,
        ),
        tls=TlsCertificatePosture(
            is_self_signed=False,
            supported_tls_versions=["TLSv1.2", "TLSv1.3"],
            http_enabled=False,
        ),
        ipmi=IpmiPosture(ipmi_over_lan_enabled=False, cipher_suite_zero_enabled=False),
        network_services=NetworkServicesPosture(telnet_enabled=False, snmp_v1_or_v2c_enabled=False),
        hardware_security=HardwareSecurityPosture(
            kcs_interface_policy=HostInterfacePolicy.DISABLED,
            usb_virtual_nic_policy=HostInterfacePolicy.DISABLED,
            system_lockdown_mode_enabled=True,
            signed_firmware_enforcement=True,
        ),
        operational_hygiene=OperationalHygienePosture(
            remote_syslog_enabled=True,
            ntp_enabled=True,
        ),
    )


def test_peer_group_outlier_engine_flags_single_drifted_node_with_explanations() -> None:
    engine = FleetPeerGroupOutlierEngine(min_peer_group_size=4, outlier_threshold=0.70)
    samples: list[PeerDeviceSample] = []

    # 10 homogeneous hardened Dell R750 nodes
    for i in range(1, 11):
        samples.append(
            PeerDeviceSample(
                device_id=uuid4(),
                posture=_baseline_r750(i),
                peer_group_label="dell_idrac:iDRAC 9:dc1-prod",
            )
        )

    # 1 rogue/drifted node in the same peer group
    rogue_id = uuid4()
    rogue = _baseline_r750(99)
    rogue.ipmi.ipmi_over_lan_enabled = True
    rogue.ipmi.cipher_suite_zero_enabled = True
    rogue.network_services.telnet_enabled = True
    rogue.hardware_security.usb_virtual_nic_policy = HostInterfacePolicy.UNRESTRICTED_OPEN
    rogue.operational_hygiene.remote_syslog_enabled = False
    samples.append(
        PeerDeviceSample(
            device_id=rogue_id,
            posture=rogue,
            peer_group_label="dell_idrac:iDRAC 9:dc1-prod",
        )
    )

    reports = engine.analyze_fleet(samples)
    assert len(reports) == 11

    by_id = {r.device_id: r for r in reports}
    rogue_report = by_id[rogue_id]
    assert rogue_report.category == OutlierCategory.PEER_GROUP_CONFIG_OUTLIER
    assert rogue_report.is_outlier is True
    assert rogue_report.anomaly_score >= 0.70
    assert "NOT represent a confirmed compromise" in rogue_report.advisory_disclaimer

    explained_features = {a.feature_name for a in rogue_report.feature_attributions}
    assert {
        "ipmi_cipher_suite_zero",
        "telnet_enabled",
        "host_interface_unrestricted",
    }.issubset(explained_features)

    # None of the 10 identical baseline peers should be flagged as outliers
    normal_outliers = [r for r in reports if r.device_id != rogue_id and r.is_outlier]
    assert normal_outliers == []


def test_identical_peer_group_produces_zero_outliers() -> None:
    engine = FleetPeerGroupOutlierEngine(min_peer_group_size=4)
    samples = [
        PeerDeviceSample(
            device_id=uuid4(),
            posture=_baseline_r750(i),
            peer_group_label="uniform-cluster",
        )
        for i in range(1, 7)
    ]
    reports = engine.analyze_fleet(samples)
    assert len(reports) == 6
    assert all(r.is_outlier is False and r.anomaly_score == 0.0 for r in reports)


def test_leakage_free_novelty_evaluation_and_anonymized_export() -> None:
    engine = FleetPeerGroupOutlierEngine()
    train_normal = [_baseline_r750(i) for i in range(1, 26)]
    # Add tiny realistic variance in session timeout on training set
    for idx, p in enumerate(train_normal):
        p.authentication.session_timeout_seconds = 900 + (idx % 3) * 60

    test_normal = [_baseline_r750(100 + i) for i in range(5)]
    test_anomalies: list[CanonicalBmcPosture] = []
    for i in range(5):
        bad = _baseline_r750(200 + i)
        bad.ipmi.ipmi_over_lan_enabled = True
        bad.ipmi.cipher_suite_zero_enabled = True
        bad.network_services.telnet_enabled = True
        bad.hardware_security.kcs_interface_policy = HostInterfacePolicy.UNRESTRICTED_OPEN
        test_anomalies.append(bad)

    metrics = engine.evaluate_without_leakage(
        train_normal_postures=train_normal,
        test_postures=[*test_normal, *test_anomalies],
        test_labels=[0] * 5 + [1] * 5,
    )
    assert metrics.train_size == 25
    assert metrics.test_size == 10
    assert metrics.roc_auc >= 0.90
    assert metrics.f1 >= 0.80

    # Verify anonymized dataset export strips all hostnames, IPs, and serial numbers
    exported = export_anonymized_feature_dataset(test_normal[:2])
    assert len(exported) == 2
    serialized = str(exported)
    assert "10.200.20." not in serialized
    assert "SYNTH-R750-" not in serialized
    assert "oob.internal" not in serialized
