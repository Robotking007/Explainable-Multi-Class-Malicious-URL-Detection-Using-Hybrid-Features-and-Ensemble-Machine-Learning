"""Relational storage for authenticated workspaces. All stored times are UTC."""
from datetime import datetime, timezone
from os import getenv
from pathlib import Path
from uuid import uuid4

from dotenv import load_dotenv
from sqlalchemy import JSON, DateTime, Float, ForeignKey, Index, Integer, String, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

ROOT = Path(__file__).resolve().parents[2]
load_dotenv(ROOT / ".env")


def utcnow():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def new_id():
    return uuid4().hex


def iso(value):
    return value.replace(tzinfo=timezone.utc).isoformat() if value else None


DATABASE_URL = getenv("CYBERXAI_DATABASE_URL")
if not DATABASE_URL:
    storage = ROOT / "reports"
    storage.mkdir(exist_ok=True)
    DATABASE_URL = f"sqlite:///{(storage / 'workspace.sqlite3').as_posix()}"
engine = create_engine(DATABASE_URL, pool_pre_ping=True)
Session = sessionmaker(engine, expire_on_commit=False)


if engine.dialect.name == "sqlite":
    @event.listens_for(engine, "connect")
    def configure_sqlite(connection, _):
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=5000")


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "workspace_users"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    full_name: Mapped[str] = mapped_column(String(120))
    email: Mapped[str] = mapped_column(String(254), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(16), default="user")
    status: Mapped[str] = mapped_column(String(16), default="active")
    verified_at: Mapped[datetime | None] = mapped_column(DateTime())
    created_at: Mapped[datetime] = mapped_column(DateTime(), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(), default=utcnow, onupdate=utcnow)
    last_login: Mapped[datetime | None] = mapped_column(DateTime())


class Preferences(Base):
    __tablename__ = "workspace_preferences"

    user_id: Mapped[str] = mapped_column(ForeignKey(User.id, ondelete="CASCADE"), primary_key=True)
    theme: Mapped[str] = mapped_column(String(16), default="dark")
    default_model: Mapped[str] = mapped_column(String(16), default="auto")
    retention_days: Mapped[int | None] = mapped_column(Integer())
    dashboard_range: Mapped[str] = mapped_column(String(16), default="7")


class BrowserSession(Base):
    __tablename__ = "workspace_sessions"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey(User.id, ondelete="CASCADE"), index=True)
    digest: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime())


class EmailToken(Base):
    __tablename__ = "workspace_email_tokens"

    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(ForeignKey(User.id, ondelete="CASCADE"), index=True)
    purpose: Mapped[str] = mapped_column(String(16))
    expires_at: Mapped[datetime] = mapped_column(DateTime(), index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime())


class RateBucket(Base):
    __tablename__ = "workspace_rate_buckets"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    count: Mapped[int] = mapped_column(Integer())
    expires_at: Mapped[datetime] = mapped_column(DateTime(), index=True)


class Scan(Base):
    __tablename__ = "workspace_scans"
    __table_args__ = (Index("ix_workspace_scans_owner_date", "user_id", "created_at", "id"),)

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey(User.id, ondelete="CASCADE"))
    parent_id: Mapped[str | None] = mapped_column(ForeignKey("workspace_scans.id", ondelete="SET NULL"), index=True)
    kind: Mapped[str] = mapped_column(String(24))
    target: Mapped[str | None] = mapped_column(String(2048))
    classification: Mapped[str | None] = mapped_column(String(120))
    confidence: Mapped[float | None] = mapped_column(Float())
    risk_score: Mapped[float | None] = mapped_column(Float())
    model: Mapped[str | None] = mapped_column(String(120))
    model_version: Mapped[str | None] = mapped_column(String(120))
    status: Mapped[str] = mapped_column(String(20))
    duration_ms: Mapped[int | None] = mapped_column(Integer())
    created_at: Mapped[datetime] = mapped_column(DateTime(), default=utcnow)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime())


class AnalysisResult(Base):
    __tablename__ = "workspace_results"

    scan_id: Mapped[str] = mapped_column(ForeignKey(Scan.id, ondelete="CASCADE"), primary_key=True)
    evidence: Mapped[dict] = mapped_column(JSON())


class MalwareInvestigation(Base):
    __tablename__ = "workspace_malware"

    scan_id: Mapped[str] = mapped_column(ForeignKey(Scan.id, ondelete="CASCADE"), primary_key=True)
    filename: Mapped[str | None] = mapped_column(String(255))
    size: Mapped[int | None] = mapped_column(Integer())
    sha256: Mapped[str | None] = mapped_column(String(64))
    module: Mapped[str | None] = mapped_column(String(80))
    analysis_type: Mapped[str] = mapped_column(String(24))


class Activity(Base):
    __tablename__ = "workspace_activity"
    __table_args__ = (Index("ix_workspace_activity_owner_date", "user_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey(User.id, ondelete="CASCADE"))
    action: Mapped[str] = mapped_column(String(64))
    resource_id: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(20))
    created_at: Mapped[datetime] = mapped_column(DateTime(), default=utcnow)


class Report(Base):
    __tablename__ = "workspace_reports"
    __table_args__ = (Index("ix_workspace_reports_owner_date", "user_id", "created_at"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey(User.id, ondelete="CASCADE"))
    scan_id: Mapped[str | None] = mapped_column(ForeignKey(Scan.id, ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(24))
    format: Mapped[str] = mapped_column(String(8), default="pdf")
    status: Mapped[str] = mapped_column(String(20), default="ready")
    payload: Mapped[dict] = mapped_column(JSON())
    created_at: Mapped[datetime] = mapped_column(DateTime(), default=utcnow)


def record_activity(db, user_id, action, resource_id=None, status="completed"):
    db.add(Activity(user_id=user_id, action=action, resource_id=resource_id, status=status))
