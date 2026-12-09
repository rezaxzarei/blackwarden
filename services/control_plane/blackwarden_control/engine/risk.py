"""Transparent, deterministic weighted risk scoring engine.

Produces auditable 0-100 device risk scores strictly from deterministic policy
findings and CVE/CISA KEV matches—completely separate from unsupervised ML outliers.
"""

from __future__ import annotations

from blackwarden_core.enums import DetectionMethod, Severity
from blackwarden_core.findings import (
    DeterministicRiskBreakdown,
    RiskFactorContribution,
    SecurityFindingContract,
)

# Weights strictly sum to 1.00
CATEGORY_WEIGHTS: dict[str, float] = {
    "firmware": 0.25,
    "authentication": 0.25,
    "cryptography": 0.15,
    "ring_minus_3": 0.20,
    "network_exposure": 0.15,
}

SEVERITY_POINTS: dict[Severity, float] = {
    Severity.CRITICAL: 45.0,
    Severity.HIGH: 25.0,
    Severity.MEDIUM: 12.0,
    Severity.LOW: 5.0,
    Severity.INFORMATIONAL: 1.0,
}

CISA_KEV_BONUS: float = 30.0


def _classify_finding_category(finding: SecurityFindingContract) -> str:
    if finding.detection_method == DetectionMethod.CVE_MATCH:
        return "firmware"
    rule = finding.rule_id.upper()
    if rule.startswith(("BMC-FW-", "BMC-CVE-")) or rule == "BMC-OPS-002":
        return "firmware"
    if rule.startswith(("BMC-AUTH-", "BMC-DIR-")) or rule in (
        "BMC-OPS-001",
        "STOR-002",
        "SEC-002",
    ):
        return "authentication"
    if rule.startswith(("BMC-TLS-", "BMC-SSH-")) or rule in (
        "STOR-003",
        "NET-003",
        "NET-004",
        "SEC-003",
    ):
        return "cryptography"
    if rule.startswith("BMC-HW-") or rule in (
        "BMC-REM-002",
        "STOR-001",
        "STOR-005",
        "SEC-004",
        "SEC-005",
    ):
        return "ring_minus_3"
    return "network_exposure"


class DeterministicRiskEngine:
    """Computes transparent, reproducible device risk breakdowns."""

    def __init__(self, weights: dict[str, float] | None = None) -> None:
        self._weights = weights or CATEGORY_WEIGHTS
        total = sum(self._weights.values())
        if abs(total - 1.0) > 1e-6:
            raise ValueError(f"Risk category weights must sum to 1.0 (got {total})")

    def score(self, findings: list[SecurityFindingContract]) -> DeterministicRiskBreakdown:
        """Aggregate findings into weighted category contributions and overall 0-100 score."""
        grouped: dict[str, list[SecurityFindingContract]] = {cat: [] for cat in CATEGORY_WEIGHTS}
        for item in findings:
            cat = _classify_finding_category(item)
            grouped[cat].append(item)

        contributions: dict[str, RiskFactorContribution] = {}
        overall = 0.0

        for cat, weight in self._weights.items():
            cat_findings = grouped[cat]
            raw_points = 0.0
            scored_drivers: list[tuple[float, str]] = []
            for f in cat_findings:
                pts = SEVERITY_POINTS[f.severity] + (CISA_KEV_BONUS if f.in_cisa_kev else 0.0)
                raw_points += pts
                label = f"{f.rule_id}: {f.title}" + (" [CISA KEV]" if f.in_cisa_kev else "")
                scored_drivers.append((pts, label))

            clamped = round(min(100.0, raw_points), 2)
            weighted = round(clamped * weight, 2)
            overall += weighted
            scored_drivers.sort(key=lambda pair: pair[0], reverse=True)
            contributions[cat] = RiskFactorContribution(
                category=cat,
                score=clamped,
                weight=weight,
                weighted_contribution=weighted,
                top_drivers=[label for _pts, label in scored_drivers[:5]],
            )

        return DeterministicRiskBreakdown(
            overall_score=round(min(100.0, overall), 2),
            firmware_risk=contributions["firmware"],
            authentication_risk=contributions["authentication"],
            cryptography_risk=contributions["cryptography"],
            ring_minus_3_risk=contributions["ring_minus_3"],
            network_exposure_risk=contributions["network_exposure"],
        )
