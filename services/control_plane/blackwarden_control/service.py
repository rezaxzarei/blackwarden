"""Core Control Plane application service orchestrating auth, ingestion, and evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from blackwarden_control.analytics import (
    AuthTelemetryEventContract,
    BehavioralAuthAnomalyEngine,
    FleetPeerGroupOutlierEngine,
    PeerDeviceSample,
    parse_rfc5424_syslog_line,
)
from blackwarden_control.config import ControlPlaneSettings
from blackwarden_control.engine import (
    ENGINE_VERSION,
    AdvisoryCatalog,
    AdvisoryRecord,
    ConfigurationDriftEngine,
    DeterministicRiskEngine,
    PolicyAssessmentEngine,
)
from blackwarden_control.hardening import (
    ComplianceCenterEngine,
    FrameworkComplianceReport,
    RemediationAsCodeGenerator,
    RemediationPlanContract,
)
from blackwarden_control.security import (
    ROLE_PERMISSIONS,
    AuthenticationError,
    AuthPrincipal,
    PasswordHasher,
    PermissionCode,
    SignedTokenService,
    authorize,
)
from blackwarden_control.store import (
    AssessmentRecord,
    AuditEventRecord,
    BaselineRecord,
    CollectorRecord,
    InMemoryControlPlaneStore,
    OrganizationRecord,
    ServerRecord,
    SnapshotRecord,
    UserRecord,
)
from blackwarden_core.enums import OutlierCategory, RemediationFormat, Severity, VendorType
from blackwarden_core.findings import (
    ConfigurationDriftReport,
    MlOutlierReportContract,
    SecurityFindingContract,
    SignedSnapshotBundle,
)


class BundleVerificationError(PermissionError):
    """Raised when a SignedSnapshotBundle fails signature, collector, or replay checks."""


@dataclass(frozen=True, slots=True)
class IngestionSummary:
    """Result returned after verifying and evaluating an ingested SignedSnapshotBundle."""

    bundle_id: UUID
    organization_id: UUID
    collector_id: UUID
    devices_processed: int
    total_findings: int
    critical_findings: int
    drift_events_detected: int
    server_risk_scores: dict[str, float]


class ControlPlaneService:
    """Hexagonal application core decoupled from HTTP transport for testability."""

    def __init__(
        self,
        *,
        settings: ControlPlaneSettings,
        store: InMemoryControlPlaneStore | None = None,
        policy_engine: PolicyAssessmentEngine | None = None,
        risk_engine: DeterministicRiskEngine | None = None,
        drift_engine: ConfigurationDriftEngine | None = None,
        advisory_catalog: AdvisoryCatalog | None = None,
        peer_outlier_engine: FleetPeerGroupOutlierEngine | None = None,
        behavioral_engine: BehavioralAuthAnomalyEngine | None = None,
        compliance_engine: ComplianceCenterEngine | None = None,
        remediation_generator: RemediationAsCodeGenerator | None = None,
    ) -> None:
        self.settings = settings
        self.store = store or InMemoryControlPlaneStore()
        self.policy_engine = policy_engine or PolicyAssessmentEngine()
        self.risk_engine = risk_engine or DeterministicRiskEngine()
        self.drift_engine = drift_engine or ConfigurationDriftEngine()
        self.advisory_catalog = advisory_catalog or AdvisoryCatalog()
        self.peer_outlier_engine = peer_outlier_engine or FleetPeerGroupOutlierEngine()
        self.behavioral_engine = behavioral_engine or BehavioralAuthAnomalyEngine()
        self.compliance_engine = compliance_engine or ComplianceCenterEngine()
        self.remediation_generator = remediation_generator or RemediationAsCodeGenerator()
        self.password_hasher = PasswordHasher()
        jwt_secret = settings.jwt_signing_secret or "dev-only-jwt-secret-change-me-32chars"
        self.token_service = SignedTokenService(
            signing_secret=jwt_secret,
            issuer=settings.jwt_issuer,
            ttl_seconds=settings.access_token_ttl_seconds,
        )

    # ------------------------------------------------------------------
    # Organization, User & Authentication
    # ------------------------------------------------------------------

    def bootstrap_organization(
        self,
        *,
        name: str,
        slug: str,
        admin_email: str,
        admin_full_name: str,
        admin_password: str,
        demo_mode_enabled: bool = False,
    ) -> tuple[OrganizationRecord, UserRecord]:
        """Initialize an organization and its first admin account."""
        org = OrganizationRecord(
            id=uuid4(),
            name=name,
            slug=slug,
            demo_mode_enabled=demo_mode_enabled,
        )
        admin = UserRecord(
            id=uuid4(),
            organization_id=org.id,
            email=admin_email.strip().lower(),
            full_name=admin_full_name,
            role="admin",
            password_hash=self.password_hasher.hash_password(admin_password),
        )
        self.store.organizations[org.id] = org
        self.store.users[admin.id] = admin
        self.store.append_audit(
            organization_id=org.id,
            actor_user_id=admin.id,
            actor_type="system",
            action="organization.bootstrap",
            resource_type="organization",
            resource_id=str(org.id),
            details={"slug": slug, "admin_email": admin.email},
        )
        return org, admin

    def create_user(
        self,
        principal: AuthPrincipal,
        *,
        email: str,
        full_name: str,
        role: str,
        password: str,
    ) -> UserRecord:
        """Create an additional user inside the caller's organization (admin-only)."""
        authorize(principal, PermissionCode.USERS_MANAGE)
        if role not in ROLE_PERMISSIONS:
            raise ValueError(f"Unsupported role: {role!r}")
        if self.store.find_user_by_email(principal.organization_id, email) is not None:
            raise ValueError("User with this email already exists in organization")
        user = UserRecord(
            id=uuid4(),
            organization_id=principal.organization_id,
            email=email.strip().lower(),
            full_name=full_name,
            role=role,
            password_hash=self.password_hasher.hash_password(password),
        )
        self.store.users[user.id] = user
        self.store.append_audit(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_type="user",
            action="user.create",
            resource_type="user",
            resource_id=str(user.id),
            details={"email": user.email, "role": role},
        )
        return user

    def login(
        self,
        *,
        email: str,
        password: str,
        organization_id: UUID | None = None,
    ) -> str:
        """Authenticate an operator and return a signed HS256 JWT access token."""
        email_norm = email.strip().lower()
        user: UserRecord | None = None
        if organization_id is not None:
            user = self.store.find_user_by_email(organization_id, email_norm)
        else:
            matches = [u for u in self.store.users.values() if u.email.lower() == email_norm]
            if len(matches) == 1:
                user = matches[0]
            elif len(matches) > 1:
                raise AuthenticationError(
                    "Multiple organizations found for this email; specify organization_id"
                )
        if user is None or not user.is_active:
            raise AuthenticationError("Invalid email or password")
        if not self.password_hasher.verify_password(password, user.password_hash):
            raise AuthenticationError("Invalid email or password")
        token = self.token_service.issue_access_token(
            user_id=user.id,
            organization_id=user.organization_id,
            email=user.email,
            role=user.role,
        )
        self.store.append_audit(
            organization_id=user.organization_id,
            actor_user_id=user.id,
            actor_type="user",
            action="auth.login",
            resource_type="user",
            resource_id=str(user.id),
            details={"email": user.email},
        )
        return token

    def logout(self, principal: AuthPrincipal) -> None:
        """Revoke the caller's current JWT access token immediately."""
        self.token_service.revoke_token_jti(principal.token_jti)
        self.store.append_audit(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_type="user",
            action="auth.logout",
            resource_type="user",
            resource_id=str(principal.user_id),
            details={"email": principal.email},
        )

    def get_current_user(self, principal: AuthPrincipal) -> UserRecord:
        """Return the authenticated caller's UserRecord."""
        user = self.store.users.get(principal.user_id)
        if user is None or user.organization_id != principal.organization_id:
            raise AuthenticationError("Authenticated user account no longer exists")
        return user

    def list_users(self, principal: AuthPrincipal) -> list[UserRecord]:
        """List all operators inside the caller's organization (admin-only)."""
        authorize(principal, PermissionCode.USERS_MANAGE)
        return sorted(
            (
                u
                for u in self.store.users.values()
                if u.organization_id == principal.organization_id
            ),
            key=lambda u: u.created_at,
        )

    def update_user(
        self,
        principal: AuthPrincipal,
        *,
        user_id: UUID,
        role: str | None = None,
        is_active: bool | None = None,
        full_name: str | None = None,
    ) -> UserRecord:
        """Update role, display name, or active status of a tenant operator (admin-only)."""
        authorize(principal, PermissionCode.USERS_MANAGE)
        user = self.store.users.get(user_id)
        if user is None:
            raise KeyError("User not found")
        authorize(
            principal,
            PermissionCode.USERS_MANAGE,
            target_organization_id=user.organization_id,
        )
        if user.id == principal.user_id:
            if is_active is False:
                raise ValueError("Administrators cannot deactivate their own account")
            if role is not None and role != "admin":
                raise ValueError("Administrators cannot demote their own role")

        changes: dict[str, Any] = {}
        if role is not None:
            if role not in ROLE_PERMISSIONS:
                raise ValueError(f"Unsupported role: {role!r}")
            user.role = role
            changes["role"] = role
        if is_active is not None:
            user.is_active = is_active
            changes["is_active"] = is_active
        if full_name is not None and full_name.strip():
            user.full_name = full_name.strip()
            changes["full_name"] = user.full_name

        self.store.append_audit(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_type="user",
            action="user.update",
            resource_type="user",
            resource_id=str(user.id),
            details={"email": user.email, "changes": changes},
        )
        return user

    def delete_user(self, principal: AuthPrincipal, *, user_id: UUID) -> None:
        """Remove an operator from the caller's organization (admin-only, non-self)."""
        authorize(principal, PermissionCode.USERS_MANAGE)
        user = self.store.users.get(user_id)
        if user is None:
            raise KeyError("User not found")
        authorize(
            principal,
            PermissionCode.USERS_MANAGE,
            target_organization_id=user.organization_id,
        )
        if user.id == principal.user_id:
            raise ValueError("Administrators cannot delete their own account")
        del self.store.users[user.id]
        self.store.append_audit(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_type="user",
            action="user.delete",
            resource_type="user",
            resource_id=str(user.id),
            details={"email": user.email},
        )

    def list_collectors(self, principal: AuthPrincipal) -> list[CollectorRecord]:
        """List registered OOB Edge Collectors for the caller's organization."""
        authorize(principal, PermissionCode.SERVERS_READ)
        return [
            c
            for c in self.store.collectors.values()
            if c.organization_id == principal.organization_id
        ]

    # ------------------------------------------------------------------
    # Collector Registration, Baselines & Advisory Sync
    # ------------------------------------------------------------------

    def register_collector(
        self,
        principal: AuthPrincipal,
        *,
        name: str,
        enclave_name: str,
        signing_secret: str,
        collector_id: UUID | None = None,
    ) -> CollectorRecord:
        """Register an OOB Edge Collector for the caller's organization."""
        authorize(principal, PermissionCode.COLLECTOR_REGISTER)
        if len(signing_secret) < 16:
            raise ValueError("Collector signing_secret must be at least 16 characters")
        rec = CollectorRecord(
            id=collector_id or uuid4(),
            organization_id=principal.organization_id,
            name=name,
            enclave_name=enclave_name,
            signing_secret=signing_secret,
        )
        self.store.collectors[rec.id] = rec
        self.store.append_audit(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_type="user",
            action="collector.register",
            resource_type="edge_collector",
            resource_id=str(rec.id),
            details={"name": name, "enclave_name": enclave_name},
        )
        return rec

    def create_baseline(
        self,
        principal: AuthPrincipal,
        *,
        name: str,
        version: str,
        expected_controls: dict[str, Any],
        vendor_scope: str | None = None,
    ) -> BaselineRecord:
        """Register an approved configuration baseline for deterministic drift evaluation."""
        authorize(principal, PermissionCode.BASELINES_WRITE)
        baseline = BaselineRecord(
            id=uuid4(),
            organization_id=principal.organization_id,
            name=name,
            version=version,
            vendor_scope=vendor_scope,
            expected_controls=dict(expected_controls),
        )
        self.store.baselines.setdefault(principal.organization_id, []).append(baseline)
        self.store.append_audit(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_type="user",
            action="baseline.create",
            resource_type="configuration_baseline",
            resource_id=str(baseline.id),
            details={"name": name, "version": version, "vendor_scope": vendor_scope},
        )
        return baseline

    def sync_advisories(
        self,
        principal: AuthPrincipal,
        records: list[AdvisoryRecord],
    ) -> int:
        """Upsert verified vulnerability advisory records (NVD / CISA KEV / CSAF)."""
        authorize(principal, PermissionCode.ADVISORIES_WRITE)
        count = self.advisory_catalog.ingest_records(records)
        self.store.append_audit(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_type="user",
            action="advisories.sync",
            resource_type="advisory_catalog",
            resource_id=None,
            details={"records_synced": count},
        )
        return count

    # ------------------------------------------------------------------
    # Signed Snapshot Bundle Ingestion & Assessment Pipeline
    # ------------------------------------------------------------------

    def ingest_signed_bundle(
        self,
        bundle: SignedSnapshotBundle,
        *,
        actor_principal: AuthPrincipal | None = None,
    ) -> IngestionSummary:
        """Verify collector signature + replay nonce, then run policy, advisory, risk & drift."""
        if actor_principal is not None:
            authorize(
                actor_principal,
                PermissionCode.SNAPSHOT_INGEST,
                target_organization_id=bundle.organization_id,
            )

        collector = self.store.collectors.get(bundle.collector_id)
        if collector is None or not collector.is_active:
            raise BundleVerificationError("Unknown or inactive Edge Collector")
        if collector.organization_id != bundle.organization_id:
            raise BundleVerificationError("Collector does not belong to bundle organization")

        # 1. Replay window check
        age_seconds = abs((datetime.now(UTC) - bundle.created_at).total_seconds())
        if age_seconds > self.settings.bundle_replay_window_seconds:
            raise BundleVerificationError(
                f"Snapshot bundle timestamp outside replay window ({age_seconds:.1f}s)"
            )

        # 2. Cryptographic integrity check (SHA-256 payload digest + HMAC signature)
        if not bundle.verify_integrity(collector.signing_secret):
            raise BundleVerificationError("Snapshot bundle signature or payload digest invalid")

        # 3. Replay nonce deduplication (only burned after signature passes)
        if not self.store.record_nonce_once(bundle.collector_id, bundle.nonce):
            raise BundleVerificationError("Replay detected: bundle nonce already processed")

        collector.last_heartbeat_at = datetime.now(UTC)

        org_findings = self.store.findings.setdefault(bundle.organization_id, [])
        org_drifts = self.store.drift_events.setdefault(bundle.organization_id, [])
        org_baselines = self.store.baselines.get(bundle.organization_id, [])

        total_new_findings = 0
        critical_new_findings = 0
        drift_count = 0
        risk_scores: dict[str, float] = {}

        for posture in bundle.snapshots:
            server = self.store.upsert_server_from_posture(
                organization_id=bundle.organization_id,
                collector_id=bundle.collector_id,
                posture=posture,
            )
            server_snaps = self.store.snapshots.setdefault(server.id, [])
            previous_snap = server_snaps[-1] if server_snaps else None

            snap_rec = SnapshotRecord(
                id=uuid4(),
                organization_id=bundle.organization_id,
                server_id=server.id,
                collector_id=bundle.collector_id,
                payload_sha256=posture.canonical_digest_sha256(),
                posture=posture,
                collected_at=posture.collected_at,
            )
            server_snaps.append(snap_rec)

            # Policy-as-Code rules + CVE/KEV advisory matching
            policy_findings = self.policy_engine.evaluate(posture=posture, device_id=server.id)
            cve_findings = self.advisory_catalog.match_posture(posture=posture, device_id=server.id)
            all_findings = [*policy_findings, *cve_findings]

            # Deterministic weighted risk scoring
            risk_breakdown = self.risk_engine.score(all_findings)
            server.latest_risk_score = risk_breakdown.overall_score
            server.last_assessed_at = datetime.now(UTC)
            risk_scores[server.management_address] = risk_breakdown.overall_score

            assessment = AssessmentRecord(
                id=uuid4(),
                organization_id=bundle.organization_id,
                server_id=server.id,
                snapshot_id=snap_rec.id,
                engine_version=ENGINE_VERSION,
                risk_breakdown=risk_breakdown,
                checks_executed=self.policy_engine.rule_count,
                findings=all_findings,
            )
            self.store.assessments.setdefault(server.id, []).append(assessment)

            # Replace active findings for this server with latest deterministic evaluation
            org_findings[:] = [
                f for f in org_findings if f.affected_device_id != server.id
            ] + all_findings
            total_new_findings += len(all_findings)
            critical_new_findings += sum(1 for f in all_findings if f.severity == Severity.CRITICAL)

            # Snapshot-to-snapshot drift detection
            if previous_snap is not None:
                snap_drift = self.drift_engine.compare_snapshots(
                    device_id=server.id,
                    previous_snapshot_id=previous_snap.id,
                    current_snapshot_id=snap_rec.id,
                    previous_posture=previous_snap.posture,
                    current_posture=posture,
                )
                if snap_drift.changes:
                    org_drifts.append(snap_drift)
                    drift_count += 1

            # Approved organizational baseline drift detection
            for baseline in org_baselines:
                if not baseline.is_active:
                    continue
                if baseline.vendor_scope and baseline.vendor_scope != server.vendor:
                    continue
                base_drift = self.drift_engine.compare_against_baseline(
                    device_id=server.id,
                    baseline_id=baseline.id,
                    current_snapshot_id=snap_rec.id,
                    expected_controls=baseline.expected_controls,
                    current_posture=posture,
                )
                if base_drift.changes:
                    org_drifts.append(base_drift)
                    drift_count += 1

        self.store.append_audit(
            organization_id=bundle.organization_id,
            actor_user_id=actor_principal.user_id if actor_principal else None,
            actor_type="user" if actor_principal else "collector",
            action="snapshot_bundle.ingest",
            resource_type="signed_snapshot_bundle",
            resource_id=str(bundle.bundle_id),
            details={
                "collector_id": str(bundle.collector_id),
                "devices_processed": len(bundle.snapshots),
                "total_findings": total_new_findings,
                "critical_findings": critical_new_findings,
                "drift_events": drift_count,
            },
        )

        return IngestionSummary(
            bundle_id=bundle.bundle_id,
            organization_id=bundle.organization_id,
            collector_id=bundle.collector_id,
            devices_processed=len(bundle.snapshots),
            total_findings=total_new_findings,
            critical_findings=critical_new_findings,
            drift_events_detected=drift_count,
            server_risk_scores=risk_scores,
        )

    # ------------------------------------------------------------------
    # Tenant-Scoped Read Queries
    # ------------------------------------------------------------------

    def list_servers(self, principal: AuthPrincipal) -> list[ServerRecord]:
        authorize(principal, PermissionCode.SERVERS_READ)
        return [
            s for s in self.store.servers.values() if s.organization_id == principal.organization_id
        ]

    def get_server(self, principal: AuthPrincipal, server_id: UUID) -> ServerRecord:
        authorize(principal, PermissionCode.SERVERS_READ)
        server = self.store.servers.get(server_id)
        if server is None:
            raise KeyError("Server not found")
        authorize(
            principal,
            PermissionCode.SERVERS_READ,
            target_organization_id=server.organization_id,
        )
        return server

    def list_findings(
        self,
        principal: AuthPrincipal,
        *,
        severity: Severity | None = None,
    ) -> list[SecurityFindingContract]:
        authorize(principal, PermissionCode.FINDINGS_READ)
        items = list(self.store.findings.get(principal.organization_id, []))
        if severity is not None:
            items = [f for f in items if f.severity == severity]
        return items

    def list_drift_events(self, principal: AuthPrincipal) -> list[ConfigurationDriftReport]:
        authorize(principal, PermissionCode.FINDINGS_READ)
        return list(self.store.drift_events.get(principal.organization_id, []))

    def list_audit_logs(self, principal: AuthPrincipal) -> list[AuditEventRecord]:
        authorize(principal, PermissionCode.AUDIT_READ)
        return list(self.store.audit_logs.get(principal.organization_id, []))

    # ------------------------------------------------------------------
    # Phase 4: Explainable Fleet ML, Behavioral Telemetry, Compliance & Hardening
    # ------------------------------------------------------------------

    def run_peer_group_outlier_analysis(
        self, principal: AuthPrincipal
    ) -> list[MlOutlierReportContract]:
        """Run unsupervised peer-group outlier detection across the org's latest snapshots."""
        authorize(principal, PermissionCode.FINDINGS_READ)
        samples: list[PeerDeviceSample] = []
        for server in self.list_servers(principal):
            snaps = self.store.snapshots.get(server.id, [])
            if not snaps:
                continue
            latest = snaps[-1].posture
            label = self.peer_outlier_engine.derive_peer_group_label(latest)
            samples.append(
                PeerDeviceSample(
                    device_id=server.id,
                    posture=latest,
                    peer_group_label=label,
                )
            )
        reports = self.peer_outlier_engine.analyze_fleet(samples)
        org_reports = self.store.ml_outliers.setdefault(principal.organization_id, [])
        org_reports[:] = [
            r for r in org_reports if r.category != OutlierCategory.PEER_GROUP_CONFIG_OUTLIER
        ] + reports
        return reports

    def ingest_auth_telemetry(
        self,
        principal: AuthPrincipal,
        events: list[AuthTelemetryEventContract],
    ) -> int:
        """Ingest normalized authentication/SEL events (tenant-validated per server_id)."""
        authorize(principal, PermissionCode.SNAPSHOT_INGEST)
        valid_events: list[AuthTelemetryEventContract] = []
        for ev in events:
            # Verify server belongs to caller's organization (prevents cross-tenant injection)
            self.get_server(principal, ev.server_id)
            valid_events.append(ev)
        self.store.auth_telemetry.setdefault(principal.organization_id, []).extend(valid_events)
        self.store.append_audit(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_type="user",
            action="telemetry.auth_ingest",
            resource_type="auth_telemetry",
            resource_id=None,
            details={"events_ingested": len(valid_events)},
        )
        return len(valid_events)

    def ingest_syslog_lines(
        self,
        principal: AuthPrincipal,
        *,
        server_id: UUID,
        lines: list[str],
    ) -> int:
        """Parse and ingest RFC 5424 syslog auth/admin lines for a tenant-owned server."""
        authorize(principal, PermissionCode.SNAPSHOT_INGEST)
        self.get_server(principal, server_id)
        parsed = [
            ev
            for line in lines
            if (ev := parse_rfc5424_syslog_line(line, server_id=server_id)) is not None
        ]
        if parsed:
            self.store.auth_telemetry.setdefault(principal.organization_id, []).extend(parsed)
        return len(parsed)

    def run_behavioral_auth_analysis(
        self, principal: AuthPrincipal
    ) -> list[MlOutlierReportContract]:
        """Run behavioral anomaly detection over ingested auth/SEL telemetry."""
        authorize(principal, PermissionCode.FINDINGS_READ)
        events = list(self.store.auth_telemetry.get(principal.organization_id, []))
        reports = self.behavioral_engine.analyze(events)
        org_reports = self.store.ml_outliers.setdefault(principal.organization_id, [])
        org_reports[:] = [
            r for r in org_reports if r.category != OutlierCategory.BEHAVIORAL_AUTH_OUTLIER
        ] + reports
        return reports

    def list_ml_outliers(
        self,
        principal: AuthPrincipal,
        *,
        category: OutlierCategory | None = None,
    ) -> list[MlOutlierReportContract]:
        """Return statistical/ML outlier reports (strictly separate from deterministic findings)."""
        authorize(principal, PermissionCode.FINDINGS_READ)
        reports = list(self.store.ml_outliers.get(principal.organization_id, []))
        if category is not None:
            reports = [r for r in reports if r.category == category]
        return reports

    def get_compliance_report(self, principal: AuthPrincipal) -> list[FrameworkComplianceReport]:
        """Compute NIST 800-53, CIS Controls v8, and DISA STIG compliance coverage."""
        authorize(principal, PermissionCode.FINDINGS_READ)
        findings = self.list_findings(principal)
        return self.compliance_engine.evaluate_frameworks(findings)

    def generate_remediation_plan(
        self,
        principal: AuthPrincipal,
        *,
        server_id: UUID,
        artifact_format: RemediationFormat = RemediationFormat.ANSIBLE_PLAYBOOK,
    ) -> RemediationPlanContract:
        """Generate a read-only Remediation-as-Code hardening plan for a tenant-owned server."""
        authorize(principal, PermissionCode.FINDINGS_TRIAGE)
        server = self.get_server(principal, server_id)
        server_findings = [
            f for f in self.list_findings(principal) if f.affected_device_id == server.id
        ]
        plan = self.remediation_generator.generate_plan(
            server_id=server.id,
            management_address=server.management_address,
            vendor=VendorType(server.vendor),
            findings=server_findings,
            artifact_format=artifact_format,
        )
        self.store.remediation_plans.setdefault(principal.organization_id, []).append(plan)
        self.store.append_audit(
            organization_id=principal.organization_id,
            actor_user_id=principal.user_id,
            actor_type="user",
            action="remediation.generate",
            resource_type="remediation_plan",
            resource_id=str(plan.plan_id),
            details={
                "server_id": str(server.id),
                "artifact_format": artifact_format.value,
                "finding_count": len(server_findings),
            },
        )
        return plan

    def list_remediation_plans(self, principal: AuthPrincipal) -> list[RemediationPlanContract]:
        authorize(principal, PermissionCode.FINDINGS_READ)
        return list(self.store.remediation_plans.get(principal.organization_id, []))

    def get_executive_overview(self, principal: AuthPrincipal) -> dict[str, Any]:
        """Compute tenant-scoped executive security posture KPIs."""
        authorize(principal, PermissionCode.SERVERS_READ)
        servers = self.list_servers(principal)
        findings = self.list_findings(principal)
        risk_values = [s.latest_risk_score for s in servers if s.latest_risk_score is not None]
        avg_risk = round(sum(risk_values) / len(risk_values), 2) if risk_values else 0.0
        posture_score = round(max(0.0, 100.0 - avg_risk), 2)

        vendor_dist: dict[str, int] = {}
        for s in servers:
            vendor_dist[s.vendor] = vendor_dist.get(s.vendor, 0) + 1

        return {
            "total_servers": len(servers),
            "high_risk_devices": sum(1 for r in risk_values if r >= 50.0),
            "critical_findings": sum(1 for f in findings if f.severity == Severity.CRITICAL),
            "high_findings": sum(1 for f in findings if f.severity == Severity.HIGH),
            "kev_findings": sum(1 for f in findings if f.in_cisa_kev),
            "average_risk_score": avg_risk,
            "security_posture_score": posture_score,
            "vendor_distribution": vendor_dist,
            "audit_chain_valid": self.store.verify_audit_chain(principal.organization_id),
        }
