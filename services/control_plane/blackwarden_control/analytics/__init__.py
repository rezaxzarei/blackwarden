"""Explainable fleet peer-group ML and log-backed behavioral auth analytics."""

from blackwarden_control.analytics.behavioral import (
    AuthTelemetryEventContract,
    BehavioralAuthAnomalyEngine,
    DeviceBehaviorAggregate,
    parse_rfc5424_syslog_line,
)
from blackwarden_control.analytics.features import (
    FEATURE_NAMES,
    POSTURE_FEATURE_SPECS,
    extract_posture_features,
)
from blackwarden_control.analytics.peer_outliers import (
    EvaluationMetrics,
    FleetPeerGroupOutlierEngine,
    PeerDeviceSample,
    export_anonymized_feature_dataset,
)

__all__ = [
    "FEATURE_NAMES",
    "POSTURE_FEATURE_SPECS",
    "AuthTelemetryEventContract",
    "BehavioralAuthAnomalyEngine",
    "DeviceBehaviorAggregate",
    "EvaluationMetrics",
    "FleetPeerGroupOutlierEngine",
    "PeerDeviceSample",
    "export_anonymized_feature_dataset",
    "extract_posture_features",
    "parse_rfc5424_syslog_line",
]
