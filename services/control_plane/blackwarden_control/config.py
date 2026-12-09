"""Control Plane runtime configuration loaded strictly from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class ControlPlaneSettings:
    """Security-hardened settings for the Blackwarden Control Plane."""

    environment: str = "development"
    database_url: str = "postgresql+asyncpg://blackwarden:CHANGE_ME@localhost:5432/blackwarden"
    jwt_signing_secret: str = ""
    jwt_issuer: str = "blackwarden-control-plane"
    access_token_ttl_seconds: int = 900
    bundle_replay_window_seconds: int = 300
    cors_allowed_origins: tuple[str, ...] = field(
        default_factory=lambda: ("http://localhost:3000",)
    )
    rate_limit_requests_per_minute: int = 120
    demo_mode: bool = False

    @classmethod
    def from_env(cls) -> ControlPlaneSettings:
        """Load configuration from environment variables with safe defaults."""
        raw_origins = os.environ.get("BLACKWARDEN_CORS_ORIGINS", "http://localhost:3000")
        origins = tuple(o.strip() for o in raw_origins.split(",") if o.strip())
        jwt_secret = os.environ.get("BLACKWARDEN_JWT_SECRET", "")
        env = os.environ.get("BLACKWARDEN_ENV", "development").strip().lower()
        if env == "production" and len(jwt_secret) < 32:
            raise ValueError(
                "BLACKWARDEN_JWT_SECRET must be set to at least 32 characters in production"
            )
        return cls(
            environment=env,
            database_url=os.environ.get(
                "DATABASE_URL",
                "postgresql+asyncpg://blackwarden:CHANGE_ME@localhost:5432/blackwarden",
            ),
            jwt_signing_secret=jwt_secret,
            access_token_ttl_seconds=int(
                os.environ.get("BLACKWARDEN_ACCESS_TOKEN_TTL_SECONDS", "900")
            ),
            bundle_replay_window_seconds=int(
                os.environ.get("BLACKWARDEN_BUNDLE_REPLAY_WINDOW_SECONDS", "300")
            ),
            cors_allowed_origins=origins,
            rate_limit_requests_per_minute=int(os.environ.get("BLACKWARDEN_RATE_LIMIT_RPM", "120")),
            demo_mode=os.environ.get("BLACKWARDEN_DEMO_MODE", "false").lower() == "true",
        )
