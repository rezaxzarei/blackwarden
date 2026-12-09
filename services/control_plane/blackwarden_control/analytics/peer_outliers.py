"""Explainable Fleet Peer-Group Outlier Engine (IsolationForest + LOF Ensemble).

Architectural discipline:
1. Fits unsupervised models directly on homogeneous fleet peer groups (same vendor,
   hardware generation, and enclave/peer label) — zero dependence on synthetic
   training priors in production.
2. Computes exact per-feature attribution (robust peer deviation + rarity) showing
   *which* controls caused a device to diverge from its peers.
3. Explicitly labels every report as a statistical outlier (NOT a confirmed compromise).
4. Provides a strict leakage-free train/test evaluation harness (`evaluate_without_leakage`)
   where scalers and models fit ONLY on the training split.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from uuid import UUID

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler

from blackwarden_control.analytics.features import (
    FEATURE_NAMES,
    POSTURE_FEATURE_SPECS,
    extract_posture_features,
)
from blackwarden_core.enums import OutlierCategory
from blackwarden_core.findings import MlOutlierReportContract, OutlierFeatureAttribution
from blackwarden_core.posture import CanonicalBmcPosture

MODEL_NAME = "peer_group_iforest_lof_ensemble"
MODEL_VERSION = "0.4.0"


@dataclass(frozen=True, slots=True)
class PeerDeviceSample:
    """Device ID + latest CanonicalBmcPosture + peer-group assignment."""

    device_id: UUID
    posture: CanonicalBmcPosture
    peer_group_label: str


@dataclass(frozen=True, slots=True)
class EvaluationMetrics:
    """Leakage-free holdout evaluation metrics for the outlier detection pipeline."""

    train_size: int
    test_size: int
    roc_auc: float
    precision: float
    recall: float
    f1: float


def _safe_scale_matrix(
    matrix: np.ndarray, *, scaler: StandardScaler | None = None
) -> tuple[np.ndarray, StandardScaler]:
    """Scale numeric features while gracefully handling zero-variance peer columns."""
    if scaler is None:
        scaler = StandardScaler()
        scaled = scaler.fit_transform(matrix)
    else:
        scaled = scaler.transform(matrix)
    return np.nan_to_num(scaled, nan=0.0, posinf=0.0, neginf=0.0), scaler


def _normalize_scores_to_unit(raw_scores: np.ndarray) -> np.ndarray:
    """Normalize higher-is-more-anomalous scores cleanly into [0.0, 1.0]."""
    lo = float(np.min(raw_scores))
    hi = float(np.max(raw_scores))
    if hi - lo < 1e-9:
        return np.zeros_like(raw_scores, dtype=np.float64)
    return np.clip((raw_scores - lo) / (hi - lo), 0.0, 1.0)


def _explain_device_vs_peers(
    device_vec: np.ndarray,
    group_matrix: np.ndarray,
    *,
    top_k: int = 5,
) -> list[OutlierFeatureAttribution]:
    """Compute transparent per-feature attributions comparing one server against its peer group."""
    attributions: list[OutlierFeatureAttribution] = []
    n_peers = group_matrix.shape[0]
    if n_peers < 2:
        return attributions

    for idx, spec in enumerate(POSTURE_FEATURE_SPECS):
        col = group_matrix[:, idx]
        val = float(device_vec[idx])
        median = float(np.median(col))
        mean = float(np.mean(col))
        std = float(np.std(col))

        if abs(val - median) < 1e-9 and (std < 1e-9 or abs(val - mean) < 1e-9):
            continue

        if spec.is_binary:
            # Peer rarity: fraction of peers sharing the opposite value
            peers_matching = int(np.sum(np.abs(col - val) < 1e-9))
            rarity = 1.0 - (peers_matching / n_peers)
            if rarity <= 0.5:
                continue
            contribution = round(rarity, 4)
            peer_majority = 1 if median >= 0.5 else 0
            attributions.append(
                OutlierFeatureAttribution(
                    feature_name=spec.name,
                    device_value=bool(val >= 0.5),
                    peer_group_baseline=bool(peer_majority == 1),
                    contribution_score=contribution,
                    explanation=(
                        f"{spec.description}: device={bool(val >= 0.5)} while "
                        f"{n_peers - peers_matching}/{n_peers} peers in group have "
                        f"{bool(peer_majority == 1)}."
                    ),
                )
            )
        else:
            mad = float(np.median(np.abs(col - median)))
            denom = max(mad * 1.4826, std, 1.0)
            z = abs(val - median) / denom
            if z < 1.5:
                continue
            contribution = round(min(1.0, z / 5.0), 4)
            attributions.append(
                OutlierFeatureAttribution(
                    feature_name=spec.name,
                    device_value=round(val, 2),
                    peer_group_baseline=round(median, 2),
                    contribution_score=contribution,
                    explanation=(
                        f"{spec.description}: device={val:.1f} vs peer median={median:.1f} "
                        f"(robust deviation {z:.2f} sigma)."
                    ),
                )
            )

    attributions.sort(key=lambda a: a.contribution_score, reverse=True)
    return attributions[:top_k]


class FleetPeerGroupOutlierEngine:
    """Unsupervised IsolationForest + LOF peer-group anomaly engine with feature explanations."""

    def __init__(
        self,
        *,
        min_peer_group_size: int = 4,
        outlier_threshold: float = 0.70,
        random_state: int = 42,
    ) -> None:
        self._min_group_size = min_peer_group_size
        self._threshold = outlier_threshold
        self._random_state = random_state

    @staticmethod
    def derive_peer_group_label(
        posture: CanonicalBmcPosture, explicit_label: str | None = None
    ) -> str:
        """Assign homogeneous peer group from explicit label or (vendor + generation + enclave)."""
        if explicit_label and explicit_label.strip():
            return explicit_label.strip()
        return (
            f"{posture.identity.vendor.value}:"
            f"{posture.identity.hardware_generation}:"
            f"{posture.identity.enclave_name}"
        )

    def analyze_fleet(self, samples: list[PeerDeviceSample]) -> list[MlOutlierReportContract]:
        """Group servers by peer group and score statistical configuration outliers."""
        groups: dict[str, list[PeerDeviceSample]] = {}
        for sample in samples:
            groups.setdefault(sample.peer_group_label, []).append(sample)

        reports: list[MlOutlierReportContract] = []
        for group_label, members in sorted(groups.items()):
            n = len(members)
            if n < self._min_group_size:
                continue

            matrix = np.vstack([extract_posture_features(m.posture) for m in members])

            # If every server in the peer group is 100% identical, zero outliers exist.
            if float(np.max(np.ptp(matrix, axis=0))) < 1e-9:
                for member in members:
                    reports.append(
                        MlOutlierReportContract(
                            device_id=member.device_id,
                            category=OutlierCategory.PEER_GROUP_CONFIG_OUTLIER,
                            model_name=MODEL_NAME,
                            model_version=MODEL_VERSION,
                            peer_group_label=group_label,
                            peer_group_size=n,
                            anomaly_score=0.0,
                            is_outlier=False,
                            feature_attributions=[],
                        )
                    )
                continue

            scaled, _ = _safe_scale_matrix(matrix)

            # 1. Isolation Forest (negated decision_function -> higher = more anomalous)
            iforest = IsolationForest(
                n_estimators=100,
                contamination="auto",
                random_state=self._random_state,
            )
            iforest.fit(scaled)
            if_raw = -iforest.score_samples(scaled)

            # 2. Local Outlier Factor (negated negative_outlier_factor_)
            n_neighbors = max(2, min(10, n - 1))
            lof = LocalOutlierFactor(n_neighbors=n_neighbors, novelty=False)
            lof.fit(scaled)
            lof_raw = -lof.negative_outlier_factor_

            # 3. Distance from peer-group median in standardized space (stabilizes small groups)
            median_vec = np.median(scaled, axis=0)
            l2_raw = np.linalg.norm(scaled - median_vec, axis=1)

            if_norm = _normalize_scores_to_unit(if_raw)
            l2_norm = _normalize_scores_to_unit(l2_raw)
            if float(np.ptp(lof_raw)) < 1e-9:
                # Identical discrete peer clusters collapse LOF k-distance to 0;
                # redistribute LOF weight to IsolationForest + standardized median distance.
                combined = 0.65 * if_norm + 0.35 * l2_norm
            else:
                lof_norm = _normalize_scores_to_unit(lof_raw)
                combined = 0.45 * if_norm + 0.35 * lof_norm + 0.20 * l2_norm

            for idx, member in enumerate(members):
                score = round(float(np.clip(combined[idx], 0.0, 1.0)), 4)
                attributions = _explain_device_vs_peers(matrix[idx], matrix)
                # Require at least one concrete feature divergence to flag as outlier
                is_outlier = bool(score >= self._threshold and len(attributions) > 0)
                reports.append(
                    MlOutlierReportContract(
                        device_id=member.device_id,
                        category=OutlierCategory.PEER_GROUP_CONFIG_OUTLIER,
                        model_name=MODEL_NAME,
                        model_version=MODEL_VERSION,
                        peer_group_label=group_label,
                        peer_group_size=n,
                        anomaly_score=score,
                        is_outlier=is_outlier,
                        feature_attributions=attributions,
                    )
                )

        return reports

    def evaluate_without_leakage(
        self,
        *,
        train_normal_postures: list[CanonicalBmcPosture],
        test_postures: list[CanonicalBmcPosture],
        test_labels: list[int],
    ) -> EvaluationMetrics:
        """Strictly leakage-free evaluation: scaler & novelty detectors fit ONLY on train split.

        `test_labels`: 0 = normal peer configuration, 1 = injected/known anomalous config.
        """
        if len(test_postures) != len(test_labels) or not test_postures:
            raise ValueError("test_postures and test_labels must be non-empty and equal length")
        if len(train_normal_postures) < 5:
            raise ValueError("Need at least 5 normal training samples for novelty evaluation")

        x_train = np.vstack([extract_posture_features(p) for p in train_normal_postures])
        x_test = np.vstack([extract_posture_features(p) for p in test_postures])
        y_true = np.asarray(test_labels, dtype=np.int64)

        # Fit scaler strictly on x_train (ZERO leakage from x_test!)
        x_train_scaled, scaler = _safe_scale_matrix(x_train)
        x_test_scaled, _ = _safe_scale_matrix(x_test, scaler=scaler)

        iforest = IsolationForest(
            n_estimators=100,
            contamination="auto",
            random_state=self._random_state,
        )
        iforest.fit(x_train_scaled)

        n_neighbors = max(2, min(10, len(train_normal_postures) - 1))
        lof = LocalOutlierFactor(n_neighbors=n_neighbors, novelty=True)
        lof.fit(x_train_scaled)

        # Calibrate anomaly score scale strictly from training distribution
        train_if = -iforest.score_samples(x_train_scaled)
        train_lof = -lof.score_samples(x_train_scaled)
        test_if = -iforest.score_samples(x_test_scaled)
        test_lof = -lof.score_samples(x_test_scaled)

        train_combo = 0.5 * train_if + 0.5 * train_lof
        test_combo = 0.5 * test_if + 0.5 * test_lof

        # Threshold set strictly from training 95th percentile (zero test-set peeking)
        threshold = float(np.quantile(train_combo, 0.95))
        y_pred = (test_combo > threshold).astype(np.int64)

        auc = float(roc_auc_score(y_true, test_combo)) if len(set(test_labels)) > 1 else 1.0
        return EvaluationMetrics(
            train_size=len(train_normal_postures),
            test_size=len(test_postures),
            roc_auc=round(auc, 4),
            precision=round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
            recall=round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
            f1=round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        )


def export_anonymized_feature_dataset(
    postures: list[CanonicalBmcPosture],
) -> list[dict[str, Any]]:
    """Export anonymized numeric feature rows (stripping IPs, hostnames, serials) for ML ops."""
    rows: list[dict[str, Any]] = []
    for p in postures:
        vec = extract_posture_features(p)
        row: dict[str, Any] = {
            "vendor": p.identity.vendor.value,
            "hardware_generation": p.identity.hardware_generation,
            "is_synthetic_demo": p.is_synthetic_demo,
        }
        for name, value in zip(FEATURE_NAMES, vec, strict=True):
            row[name] = float(value)
        rows.append(row)
    return rows
