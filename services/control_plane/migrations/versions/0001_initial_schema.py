"""Initial Blackwarden PostgreSQL schema (21 core tables).

Revision ID: 0001_initial_schema
Revises: None
Create Date: 2026-12-08
"""

from __future__ import annotations

from alembic import op

from blackwarden_core.db import Base

revision: str = "0001_initial_schema"
down_revision: str | None = None
branch_labels: tuple[str, ...] | None = None
depends_on: tuple[str, ...] | None = None


def upgrade() -> None:
    """Create all 21 initial Blackwarden tables from canonical SQLAlchemy metadata."""
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)


def downgrade() -> None:
    """Drop all 21 Blackwarden tables."""
    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)
