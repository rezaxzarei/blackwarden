"""FastAPI Control Plane REST application factory with strict security controls."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from uuid import UUID

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from blackwarden_control.api.schemas import (
    AdvisorySyncRequest,
    AuditEventResponse,
    AuthTelemetryIngestRequest,
    BaselineCreateRequest,
    BaselineResponse,
    BootstrapRequest,
    BootstrapResponse,
    CollectorRegisterRequest,
    CollectorResponse,
    CurrentUserResponse,
    IngestionSummaryResponse,
    LoginRequest,
    RegistryProfileResponse,
    RemediationGenerateRequest,
    ServerSummaryResponse,
    SyslogIngestRequest,
    TokenResponse,
    UserCreateRequest,
    UserResponse,
    UserUpdateRequest,
)
from blackwarden_control.config import ControlPlaneSettings
from blackwarden_control.security import (
    AuthenticationError,
    AuthorizationError,
    AuthPrincipal,
    RateLimitExceededError,
    SlidingWindowRateLimiter,
)
from blackwarden_control.service import BundleVerificationError, ControlPlaneService
from blackwarden_core.enums import AssetDomain, OutlierCategory, Severity
from blackwarden_core.findings import SignedSnapshotBundle
from blackwarden_core.registry import CompatibilityRegistry


def create_app(
    *,
    service: ControlPlaneService | None = None,
    settings: ControlPlaneSettings | None = None,
) -> FastAPI:
    """Create a hardened FastAPI Control Plane application."""
    cfg = settings or ControlPlaneSettings.from_env()
    svc = service or ControlPlaneService(settings=cfg)
    limiter = SlidingWindowRateLimiter(
        max_requests=cfg.rate_limit_requests_per_minute,
        window_seconds=60.0,
    )

    app = FastAPI(
        title="Blackwarden — Control Plane API",
        version="0.3.0",
        docs_url="/api/docs" if cfg.environment != "production" else None,
        redoc_url=None,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.cors_allowed_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
    )

    @app.middleware("http")
    async def security_headers_and_rate_limit(request: Request, call_next: Any) -> Any:
        client_ip = request.client.host if request.client else "unknown"
        try:
            limiter.check_and_record(f"ip:{client_ip}")
        except RateLimitExceededError:
            return JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content={"detail": "Rate limit exceeded"},
            )
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(AuthenticationError)
    async def _auth_exc_handler(_req: Request, exc: AuthenticationError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_401_UNAUTHORIZED, content={"detail": str(exc)})

    @app.exception_handler(AuthorizationError)
    async def _authz_exc_handler(_req: Request, exc: AuthorizationError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_403_FORBIDDEN, content={"detail": str(exc)})

    @app.exception_handler(BundleVerificationError)
    async def _bundle_exc_handler(_req: Request, exc: BundleVerificationError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_401_UNAUTHORIZED, content={"detail": str(exc)})

    @app.exception_handler(Exception)
    async def _fallback_exc_handler(_req: Request, _exc: Exception) -> JSONResponse:
        # Centralized error boundary: never leak internal stack traces to callers.
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error"},
        )

    def get_current_principal(
        authorization: str | None = Header(default=None),
    ) -> AuthPrincipal:
        if not authorization or not authorization.startswith("Bearer "):
            raise AuthenticationError("Missing Bearer access token")
        token = authorization.removeprefix("Bearer ").strip()
        return svc.token_service.verify_access_token(token)

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "blackwarden-control-plane"}

    @app.post(
        "/api/v1/auth/bootstrap",
        response_model=BootstrapResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def bootstrap_first_org(payload: BootstrapRequest) -> BootstrapResponse:
        if svc.store.organizations:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Control Plane is already initialized; sign in as an administrator",
            )
        try:
            org, admin = svc.bootstrap_organization(
                name=payload.organization_name,
                slug=payload.organization_slug,
                admin_email=payload.admin_email,
                admin_full_name=payload.admin_full_name,
                admin_password=payload.admin_password,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        token = svc.login(
            organization_id=org.id,
            email=payload.admin_email,
            password=payload.admin_password,
        )
        return BootstrapResponse(
            organization_id=org.id,
            admin_user_id=admin.id,
            access_token=token,
        )

    @app.post("/api/v1/auth/login", response_model=TokenResponse)
    async def login(payload: LoginRequest) -> TokenResponse:
        token = svc.login(
            organization_id=payload.organization_id,
            email=payload.email,
            password=payload.password,
        )
        return TokenResponse(access_token=token)

    @app.post("/api/v1/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
    async def logout(
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> None:
        svc.logout(principal)

    @app.get("/api/v1/auth/me", response_model=CurrentUserResponse)
    async def current_user(
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> CurrentUserResponse:
        u = svc.get_current_user(principal)
        return CurrentUserResponse(
            id=u.id,
            organization_id=u.organization_id,
            email=u.email,
            full_name=u.full_name,
            role=u.role,
            is_active=u.is_active,
            created_at=u.created_at,
            permissions=sorted(p.value for p in principal.permissions),
        )

    @app.get("/api/v1/users", response_model=list[UserResponse])
    async def list_users(
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> list[UserResponse]:
        return [
            UserResponse(
                id=u.id,
                organization_id=u.organization_id,
                email=u.email,
                full_name=u.full_name,
                role=u.role,
                is_active=u.is_active,
                created_at=u.created_at,
            )
            for u in svc.list_users(principal)
        ]

    @app.post(
        "/api/v1/users",
        response_model=UserResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_user(
        payload: UserCreateRequest,
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> UserResponse:
        try:
            u = svc.create_user(
                principal,
                email=payload.email,
                full_name=payload.full_name,
                role=payload.role,
                password=payload.password,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return UserResponse(
            id=u.id,
            organization_id=u.organization_id,
            email=u.email,
            full_name=u.full_name,
            role=u.role,
            is_active=u.is_active,
            created_at=u.created_at,
        )

    @app.patch("/api/v1/users/{user_id}", response_model=UserResponse)
    async def update_user(
        user_id: UUID,
        payload: UserUpdateRequest,
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> UserResponse:
        try:
            u = svc.update_user(
                principal,
                user_id=user_id,
                role=payload.role,
                is_active=payload.is_active,
                full_name=payload.full_name,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="User not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return UserResponse(
            id=u.id,
            organization_id=u.organization_id,
            email=u.email,
            full_name=u.full_name,
            role=u.role,
            is_active=u.is_active,
            created_at=u.created_at,
        )

    @app.delete("/api/v1/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
    async def delete_user(
        user_id: UUID,
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> None:
        try:
            svc.delete_user(principal, user_id=user_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="User not found") from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/v1/collectors", response_model=list[CollectorResponse])
    async def list_collectors(
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> list[CollectorResponse]:
        return [
            CollectorResponse(
                id=c.id,
                organization_id=c.organization_id,
                name=c.name,
                enclave_name=c.enclave_name,
                is_active=c.is_active,
                last_heartbeat_at=c.last_heartbeat_at,
            )
            for c in svc.list_collectors(principal)
        ]

    @app.post(
        "/api/v1/collectors",
        response_model=CollectorResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def register_collector(
        payload: CollectorRegisterRequest,
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> CollectorResponse:
        rec = svc.register_collector(
            principal,
            name=payload.name,
            enclave_name=payload.enclave_name,
            signing_secret=payload.signing_secret,
            collector_id=payload.collector_id,
        )
        return CollectorResponse(
            id=rec.id,
            organization_id=rec.organization_id,
            name=rec.name,
            enclave_name=rec.enclave_name,
            is_active=rec.is_active,
            last_heartbeat_at=rec.last_heartbeat_at,
        )

    @app.post(
        "/api/v1/ingest/bundle",
        response_model=IngestionSummaryResponse,
        status_code=status.HTTP_202_ACCEPTED,
    )
    async def ingest_signed_bundle(
        bundle: SignedSnapshotBundle,
    ) -> IngestionSummaryResponse:
        summary = svc.ingest_signed_bundle(bundle)
        return IngestionSummaryResponse(
            bundle_id=summary.bundle_id,
            organization_id=summary.organization_id,
            collector_id=summary.collector_id,
            devices_processed=summary.devices_processed,
            total_findings=summary.total_findings,
            critical_findings=summary.critical_findings,
            drift_events_detected=summary.drift_events_detected,
            server_risk_scores=summary.server_risk_scores,
        )

    @app.get("/api/v1/overview")
    async def executive_overview(
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> dict[str, Any]:
        return svc.get_executive_overview(principal)

    @app.get("/api/v1/servers", response_model=list[ServerSummaryResponse])
    async def list_servers(
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> list[ServerSummaryResponse]:
        return [
            ServerSummaryResponse(
                id=s.id,
                management_address=s.management_address,
                hostname=s.hostname,
                enclave_name=s.enclave_name,
                vendor=s.vendor,
                asset_domain=s.asset_domain,
                device_role=s.device_role,
                hardware_generation=s.hardware_generation,
                server_model=s.server_model,
                firmware_version=s.firmware_version,
                compatibility_tier=s.compatibility_tier,
                latest_risk_score=s.latest_risk_score,
                is_synthetic_demo=s.is_synthetic_demo,
                last_assessed_at=s.last_assessed_at,
            )
            for s in svc.list_servers(principal)
        ]

    @app.get("/api/v1/servers/{server_id}", response_model=ServerSummaryResponse)
    async def get_server(
        server_id: UUID,
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> ServerSummaryResponse:
        try:
            s = svc.get_server(principal, server_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail="Server not found") from exc
        return ServerSummaryResponse(
            id=s.id,
            management_address=s.management_address,
            hostname=s.hostname,
            enclave_name=s.enclave_name,
            vendor=s.vendor,
            asset_domain=s.asset_domain,
            device_role=s.device_role,
            hardware_generation=s.hardware_generation,
            server_model=s.server_model,
            firmware_version=s.firmware_version,
            compatibility_tier=s.compatibility_tier,
            latest_risk_score=s.latest_risk_score,
            is_synthetic_demo=s.is_synthetic_demo,
            last_assessed_at=s.last_assessed_at,
        )

    @app.get("/api/v1/findings")
    async def list_findings(
        severity: Severity | None = None,
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return [f.model_dump(mode="json") for f in svc.list_findings(principal, severity=severity)]

    @app.post(
        "/api/v1/baselines",
        response_model=BaselineResponse,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_baseline(
        payload: BaselineCreateRequest,
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> BaselineResponse:
        b = svc.create_baseline(
            principal,
            name=payload.name,
            version=payload.version,
            expected_controls=payload.expected_controls,
            vendor_scope=payload.vendor_scope,
        )
        return BaselineResponse(
            id=b.id,
            name=b.name,
            version=b.version,
            vendor_scope=b.vendor_scope,
            expected_controls=b.expected_controls,
            is_active=b.is_active,
        )

    @app.get("/api/v1/drift")
    async def list_drift(
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return [d.model_dump(mode="json") for d in svc.list_drift_events(principal)]

    @app.post("/api/v1/advisories/sync")
    async def sync_advisories(
        payload: AdvisorySyncRequest,
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> dict[str, int]:
        count = svc.sync_advisories(principal, payload.advisories)
        return {"records_synced": count}

    @app.get("/api/v1/audit-logs", response_model=list[AuditEventResponse])
    async def list_audit_logs(
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> list[AuditEventResponse]:
        return [
            AuditEventResponse(
                id=ev.id,
                actor_type=ev.actor_type,
                action=ev.action,
                resource_type=ev.resource_type,
                resource_id=ev.resource_id,
                details=ev.details,
                prev_hash=ev.prev_hash,
                event_hash=ev.event_hash,
                created_at=ev.created_at,
            )
            for ev in svc.list_audit_logs(principal)
        ]

    # --- Phase 4: Explainable Fleet ML, Behavioral Telemetry, Compliance & Hardening ---

    @app.post("/api/v1/analytics/peer-outliers")
    async def run_peer_outliers(
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return [r.model_dump(mode="json") for r in svc.run_peer_group_outlier_analysis(principal)]

    @app.post("/api/v1/telemetry/auth", status_code=status.HTTP_202_ACCEPTED)
    async def ingest_auth_telemetry(
        payload: AuthTelemetryIngestRequest,
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> dict[str, int]:
        count = svc.ingest_auth_telemetry(principal, payload.events)
        return {"events_ingested": count}

    @app.post("/api/v1/telemetry/syslog", status_code=status.HTTP_202_ACCEPTED)
    async def ingest_syslog(
        payload: SyslogIngestRequest,
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> dict[str, int]:
        count = svc.ingest_syslog_lines(principal, server_id=payload.server_id, lines=payload.lines)
        return {"events_ingested": count}

    @app.post("/api/v1/analytics/behavioral")
    async def run_behavioral_analysis(
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return [r.model_dump(mode="json") for r in svc.run_behavioral_auth_analysis(principal)]

    @app.get("/api/v1/analytics/outliers")
    async def list_outliers(
        category: OutlierCategory | None = None,
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return [
            r.model_dump(mode="json") for r in svc.list_ml_outliers(principal, category=category)
        ]

    @app.get("/api/v1/compliance")
    async def compliance_report(
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return [r.model_dump(mode="json") for r in svc.get_compliance_report(principal)]

    @app.post("/api/v1/remediation/generate", status_code=status.HTTP_201_CREATED)
    async def generate_remediation(
        payload: RemediationGenerateRequest,
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> dict[str, Any]:
        plan = svc.generate_remediation_plan(
            principal,
            server_id=payload.server_id,
            artifact_format=payload.artifact_format,
        )
        return plan.model_dump(mode="json")

    @app.get("/api/v1/remediation/plans")
    async def list_remediation_plans(
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> list[dict[str, Any]]:
        return [p.model_dump(mode="json") for p in svc.list_remediation_plans(principal)]

    @app.get("/api/v1/registry", response_model=list[RegistryProfileResponse])
    async def list_hardware_registry(
        domain: AssetDomain | None = None,
        principal: AuthPrincipal = Depends(get_current_principal),  # noqa: B008
    ) -> list[RegistryProfileResponse]:
        _ = principal
        registry_dir = Path(__file__).resolve().parents[4] / "registry" / "vendors"
        if not registry_dir.is_dir():
            return []
        registry = CompatibilityRegistry.from_directory(registry_dir)
        profiles = registry.list_by_domain(domain) if domain is not None else registry.profiles
        items: list[RegistryProfileResponse] = []
        for prof in profiles:
            primary = prof.firmware_branches[0]
            protocols = sorted(
                {proto.value for br in prof.firmware_branches for proto in br.supported_protocols}
            )
            features = sorted(
                {feat for br in prof.firmware_branches for feat in br.available_security_features}
            )
            items.append(
                RegistryProfileResponse(
                    profile_id=prof.profile_id,
                    manufacturer=prof.manufacturer,
                    vendor=prof.vendor.value,
                    asset_domain=prof.asset_domain.value,
                    product_family=prof.product_family,
                    hardware_generation=prof.hardware_generation,
                    default_compatibility_tier=prof.default_compatibility_tier.value,
                    verification_status=primary.verification_status.value,
                    end_of_life=all(br.end_of_life for br in prof.firmware_branches),
                    supported_protocols=protocols,
                    available_security_features=features,
                    advisory_sources=[a.model_dump(mode="json") for a in prof.advisory_sources],
                )
            )
        return items

    return app
