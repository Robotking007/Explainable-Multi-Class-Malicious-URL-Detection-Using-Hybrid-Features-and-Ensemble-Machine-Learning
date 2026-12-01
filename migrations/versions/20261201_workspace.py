"""Initialize account, investigation, and reporting storage."""

from alembic import op
import sqlalchemy as sa

revision = "20261201_workspace"
down_revision = None
branch_labels = None
depends_on = None


def primary(name="id", size=32):
    return sa.Column(name, sa.String(size), primary_key=True)


def fk(name, table, *, size=32, nullable=False, primary_key=False, ondelete="CASCADE"):
    return sa.Column(name, sa.String(size), sa.ForeignKey(f"{table}.id", ondelete=ondelete),
                     nullable=nullable, primary_key=primary_key)


def text(name, size, nullable=False):
    return sa.Column(name, sa.String(size), nullable=nullable)


def time(name, nullable=False):
    return sa.Column(name, sa.DateTime(), nullable=nullable)


def upgrade():
    users = "workspace_users"
    scans = "workspace_scans"
    op.create_table(users, primary(), text("full_name", 120), text("email", 254), text("password_hash", 255),
                    text("role", 16), text("status", 16), time("verified_at", True), time("created_at"),
                    time("updated_at"), time("last_login", True), sa.UniqueConstraint("email"))
    op.create_table("workspace_preferences", fk("user_id", users, primary_key=True), text("theme", 16),
                    text("default_model", 16), sa.Column("retention_days", sa.Integer()), text("dashboard_range", 16))
    op.create_table("workspace_sessions", primary(), fk("user_id", users), text("digest", 64),
                    time("created_at"), time("expires_at"), time("revoked_at", True), sa.UniqueConstraint("digest"))
    op.create_table("workspace_email_tokens", primary("digest", 64), fk("user_id", users), text("purpose", 16),
                    time("expires_at"), time("used_at", True))
    op.create_table("workspace_rate_buckets", primary("key", 64), sa.Column("count", sa.Integer(), nullable=False),
                    time("expires_at"))
    op.create_table(scans, primary(size=64), fk("user_id", users),
                    fk("parent_id", scans, size=64, nullable=True, ondelete="SET NULL"),
                    text("kind", 24), text("target", 2048, True), text("classification", 120, True),
                    sa.Column("confidence", sa.Float()), sa.Column("risk_score", sa.Float()),
                    text("model", 120, True), text("model_version", 120, True), text("status", 20),
                    sa.Column("duration_ms", sa.Integer()), time("created_at"), time("completed_at", True))
    op.create_table("workspace_results", fk("scan_id", scans, size=64, primary_key=True),
                    sa.Column("evidence", sa.JSON(), nullable=False))
    op.create_table("workspace_malware", fk("scan_id", scans, size=64, primary_key=True),
                    text("filename", 255, True), sa.Column("size", sa.Integer()), text("sha256", 64, True),
                    text("module", 80, True), text("analysis_type", 24))
    op.create_table("workspace_activity", primary(), fk("user_id", users), text("action", 64),
                    text("resource_id", 64, True), text("status", 20), time("created_at"))
    op.create_table("workspace_reports", primary(), fk("user_id", users), fk("scan_id", scans, size=64, nullable=True),
                    text("kind", 24), text("format", 8), text("status", 20),
                    sa.Column("payload", sa.JSON(), nullable=False), time("created_at"))
    for table, fields in {
        "workspace_sessions": ("user_id", "expires_at"),
        "workspace_email_tokens": ("user_id", "expires_at"),
        "workspace_rate_buckets": ("expires_at",),
        scans: ("parent_id",),
    }.items():
        for field in fields:
            op.create_index(f"ix_{table}_{field}", table, [field])
    op.create_index("ix_workspace_scans_owner_date", scans, ["user_id", "created_at", "id"])
    op.create_index("ix_workspace_activity_owner_date", "workspace_activity", ["user_id", "created_at"])
    op.create_index("ix_workspace_reports_owner_date", "workspace_reports", ["user_id", "created_at"])


def downgrade():
    for table in (
        "workspace_reports", "workspace_activity", "workspace_malware", "workspace_results", "workspace_scans",
        "workspace_rate_buckets", "workspace_email_tokens", "workspace_sessions", "workspace_preferences", "workspace_users",
    ):
        op.drop_table(table)
