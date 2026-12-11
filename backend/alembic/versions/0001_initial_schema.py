"""Initial ThreatLens schema with append-only audit and timeline guards.

Revision ID: 0001_initial
Revises:
Create Date: 2026-07-01
"""

from alembic import op
from sqlalchemy import text

from app.db.base import Base
from app.db import models  # noqa: F401

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)

    if bind.dialect.name == "postgresql":
        op.execute(
            text(
                """
                CREATE OR REPLACE FUNCTION threatlens_prevent_mutation()
                RETURNS TRIGGER AS $$
                BEGIN
                    RAISE EXCEPTION 'Table % is append-only and cannot be modified or deleted', TG_TABLE_NAME;
                END;
                $$ LANGUAGE plpgsql;

                DROP TRIGGER IF EXISTS trg_audit_log_append_only ON audit_log;
                CREATE TRIGGER trg_audit_log_append_only
                    BEFORE UPDATE OR DELETE ON audit_log
                    FOR EACH ROW EXECUTE FUNCTION threatlens_prevent_mutation();

                DROP TRIGGER IF EXISTS trg_incident_timeline_append_only ON incident_timeline;
                CREATE TRIGGER trg_incident_timeline_append_only
                    BEFORE UPDATE OR DELETE ON incident_timeline
                    FOR EACH ROW EXECUTE FUNCTION threatlens_prevent_mutation();
                """
            )
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute(
            text(
                """
                DROP TRIGGER IF EXISTS trg_audit_log_append_only ON audit_log;
                DROP TRIGGER IF EXISTS trg_incident_timeline_append_only ON incident_timeline;
                DROP FUNCTION IF EXISTS threatlens_prevent_mutation();
                """
            )
        )
    Base.metadata.drop_all(bind=bind)
