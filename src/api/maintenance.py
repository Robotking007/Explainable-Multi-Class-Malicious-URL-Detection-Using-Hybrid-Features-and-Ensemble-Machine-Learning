"""Scheduled retention housekeeping for workspace records and expired credentials."""
from datetime import timedelta

from sqlalchemy import delete, or_, select

from .store import Activity, BrowserSession, EmailToken, Preferences, RateBucket, Report, Scan, Session, utcnow


def prune():
    now = utcnow()
    with Session.begin() as db:
        for model in (EmailToken, RateBucket):
            db.execute(delete(model).where(model.expires_at <= now))
        db.execute(delete(BrowserSession).where(or_(BrowserSession.expires_at <= now,
                                                   BrowserSession.revoked_at <= now - timedelta(days=7))))
        for user_id, days in db.execute(select(Preferences.user_id, Preferences.retention_days)
                                       .where(Preferences.retention_days.is_not(None))):
            cutoff = now - timedelta(days=days)
            for model in (Scan, Activity, Report):
                db.execute(delete(model).where(model.user_id == user_id, model.created_at < cutoff))


if __name__ == "__main__":
    prune()
