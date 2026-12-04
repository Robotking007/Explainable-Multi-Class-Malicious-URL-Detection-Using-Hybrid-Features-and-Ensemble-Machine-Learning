"""Account lifecycle and browser session authorization."""
from dataclasses import dataclass
from datetime import timedelta
from email.message import EmailMessage
from hashlib import sha256
from os import getenv
from secrets import token_urlsafe
from urllib.parse import urlsplit
import logging
import smtplib
import ssl

from argon2 import PasswordHasher, exceptions
from fastapi import APIRouter, BackgroundTasks, HTTPException, Request, Response
from pydantic import BaseModel, EmailStr, Field, field_validator, model_validator
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from .store import (
    BrowserSession, EmailToken, Preferences, RateBucket, Session, User,
    engine, iso, record_activity, utcnow,
)

router = APIRouter(prefix="/api/account", tags=["Account"])
logger = logging.getLogger(__name__)
PASSWORDS = PasswordHasher()
DUMMY_HASH = PASSWORDS.hash(token_urlsafe())
SESSION_COOKIE = "cyberxai_session"
CSRF_HEADER = "X-CyberXAI-CSRF"
LOCAL_WORKSPACE_ID = "00000000000000000000000000000000"
DEMO_WORKSPACE_ID = "00000000000000000000000000000001"
LOOPBACK_CLIENTS = {"127.0.0.1", "::1"}
LOCAL_ACCOUNT_ROUTES = {("GET", "/api/account/me"), ("PATCH", "/api/account/profile"),
                        ("PATCH", "/api/account/preferences")}


def flag(name, default=False):
    return getenv(name, "true" if default else "false").strip().lower() in {"1", "true", "yes"}


def frontend_origin():
    return getenv("CYBERXAI_FRONTEND_ORIGIN", "http://localhost:5173").rstrip("/")


def allowed_origins():
    primary = frontend_origin()
    defaults = primary + ",http://127.0.0.1:5173" if primary == "http://localhost:5173" else primary
    return {origin.strip().rstrip("/") for origin in getenv(
        "CYBERXAI_ALLOWED_ORIGINS", defaults
    ).split(",") if origin.strip() and origin.strip() != "*"} | {primary}


def request_guard(request):
    origin = request.headers.get("origin")
    if origin and origin not in allowed_origins():
        raise HTTPException(403, "This workspace origin is unauthorized")
    if request.headers.get("sec-fetch-site") == "cross-site" and not origin:
        raise HTTPException(403, "Cross-site requests are unauthorized")
    if request.method not in {"GET", "HEAD", "OPTIONS"} and request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(403, "Workspace request header required")


def digest(value):
    return sha256(value.encode()).hexdigest()


def normalize_email(value):
    return str(value).strip().casefold()


@dataclass(frozen=True)
class Identity:
    id: str
    role: str
    session_id: str


def workspace_identity(request, path):
    forwarded_host = request.headers.get("x-forwarded-host")
    is_loopback_host = request.url.hostname in LOOPBACK_CLIENTS | {"localhost"}
    demo_origin = getenv("CYBERXAI_DEMO_ORIGIN", "").strip().rstrip("/")
    if demo_origin.startswith("https://") and demo_origin in allowed_origins():
        demo_host = urlsplit(demo_origin).netloc
        # Dev Tunnels rewrites Host to localhost. Forwarded host only selects the guest workspace.
        if demo_host and (request.url.netloc == demo_host or (is_loopback_host and forwarded_host == demo_host)):
            if path.startswith("/api/account/") and (request.method, path) != ("GET", "/api/account/me"):
                raise HTTPException(403, "Account settings are read-only in the open demo")
            return shared_workspace(DEMO_WORKSPACE_ID, "Team Demo", "demo@cyberxai.invalid", "user")

    if (
        flag("CYBERXAI_LOCAL_WORKSPACE")
        and request.client and request.client.host in LOOPBACK_CLIENTS
        and is_loopback_host and not forwarded_host
        and (not path.startswith("/api/account/") or (request.method, path) in LOCAL_ACCOUNT_ROUTES)
    ):
        return shared_workspace(LOCAL_WORKSPACE_ID, "Local Workspace", "workspace@cyberxai.invalid", "admin")

    return authenticate(request)


def shared_workspace(workspace_id, name, email, role):
    with Session.begin() as db:
        if db.get(User, workspace_id) is None:
            insert = sqlite_insert if engine.dialect.name == "sqlite" else pg_insert
            db.execute(insert(User).values(
                id=workspace_id, full_name=name, email=email,
                password_hash=DUMMY_HASH, role=role, verified_at=utcnow(),
            ).on_conflict_do_nothing(index_elements=[User.id]))
            db.execute(insert(Preferences).values(user_id=workspace_id)
                       .on_conflict_do_nothing(index_elements=[Preferences.user_id]))
    return Identity(workspace_id, role, "")


def authenticate(request):
    token = request.cookies.get(SESSION_COOKIE, "")
    if not token or len(token) > 128:
        raise HTTPException(401, "Sign in to access your workspace")
    with Session() as db:
        query = (
            select(User.id, User.role, BrowserSession.id)
            .join(BrowserSession, BrowserSession.user_id == User.id)
            .where(
                BrowserSession.digest == digest(token), BrowserSession.revoked_at.is_(None),
                BrowserSession.expires_at > utcnow(), User.status == "active",
            )
        )
        if flag("CYBERXAI_REQUIRE_VERIFIED", True):
            query = query.where(User.verified_at.is_not(None))
        identity = db.execute(query).one_or_none()
    if identity is None:
        raise HTTPException(401, "Your session has expired. Sign in again.")
    return Identity(*identity)


def rate_limit(request, action, email=None):
    """Database-backed fixed windows shared by all API workers."""
    address = request.client.host if request.client else "unknown"
    now = utcnow()
    window = now.replace(minute=(now.minute // 15) * 15, second=0, microsecond=0)
    expiration = window + timedelta(minutes=15)
    rules = [(f"{action}:ip:{address}", 30)]
    if email:
        rules.append((f"{action}:email:{email}", 8))
    insert = sqlite_insert if engine.dialect.name == "sqlite" else pg_insert
    with Session.begin() as db:
        exceeded = False
        for identity, limit in rules:
            key = digest(f"{window.isoformat()}:{identity}")
            stmt = insert(RateBucket).values(key=key, count=1, expires_at=expiration)
            count = db.scalar(stmt.on_conflict_do_update(
                index_elements=[RateBucket.key], set_={"count": RateBucket.count + 1}
            ).returning(RateBucket.count))
            exceeded = exceeded or count > limit
    if exceeded:
        raise HTTPException(429, "Too many attempts. Try again later.", headers={"Retry-After": "900"})


class Credentials(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class PasswordPair(BaseModel):
    password: str = Field(min_length=12, max_length=128)
    confirm_password: str = Field(min_length=12, max_length=128)

    @model_validator(mode="after")
    def matching(self):
        if self.password != self.confirm_password:
            raise ValueError("Passwords must match")
        if not self.password.strip() or self.password.isalpha() or self.password.isdigit():
            raise ValueError("Use a passphrase or a mix of characters")
        return self


class ProfileName(BaseModel):
    full_name: str = Field(min_length=2, max_length=120)

    @field_validator("full_name", mode="before")
    @classmethod
    def clean_name(cls, value):
        return " ".join(value.split()) if isinstance(value, str) else value


class Registration(PasswordPair, ProfileName):
    email: EmailStr
    accepted_terms: bool


class Login(Credentials):
    remember: bool = False


class Address(BaseModel):
    email: EmailStr


class TokenInput(BaseModel):
    token: str = Field(min_length=32, max_length=128)


class PasswordReset(PasswordPair, TokenInput):
    pass


class PasswordChange(PasswordPair):
    current_password: str = Field(min_length=1, max_length=128)


class ConfirmPassword(BaseModel):
    password: str = Field(min_length=1, max_length=128)


class PreferenceUpdate(BaseModel):
    theme: str = Field(pattern="^(dark|contrast)$")
    default_model: str = Field(pattern="^(auto|dl|gnn|ensemble)$")
    retention_days: int | None = Field(default=None, ge=1, le=3650)
    dashboard_range: str = Field(default="7", pattern="^(today|7|30|90)$")


def mail_configured():
    return bool(getenv("CYBERXAI_SMTP_HOST") and getenv("CYBERXAI_SMTP_FROM"))


def send_email(email, token, purpose):
    if not mail_configured():
        return False
    route = "verify-email" if purpose == "verify" else "reset-password"
    message = EmailMessage()
    message["From"] = getenv("CYBERXAI_SMTP_FROM")
    message["To"] = email
    message["Subject"] = "Verify your CyberXAI account" if purpose == "verify" else "Reset your CyberXAI password"
    message.set_content(f"Open this single-use link:\n\n{frontend_origin()}/{route}#token={token}\n\n"
                        "If you did not request this, you can ignore this message.")
    host = getenv("CYBERXAI_SMTP_HOST")
    implicit_tls = flag("CYBERXAI_SMTP_IMPLICIT_TLS")
    port = int(getenv("CYBERXAI_SMTP_PORT", "465" if implicit_tls else "587"))
    context = ssl.create_default_context()
    client = smtplib.SMTP_SSL(host, port, timeout=8, context=context) if implicit_tls else smtplib.SMTP(host, port, timeout=8)
    with client:
        if not implicit_tls:
            client.starttls(context=context)
        if username := getenv("CYBERXAI_SMTP_USERNAME"):
            client.login(username, getenv("CYBERXAI_SMTP_PASSWORD", ""))
        client.send_message(message)
    return True


def issue_email(db, user_id, purpose):
    raw = token_urlsafe(32)
    db.add(EmailToken(
        user_id=user_id, digest=digest(raw), purpose=purpose,
        expires_at=utcnow() + timedelta(hours=24 if purpose == "verify" else 1),
    ))
    return raw


def deliver_email(email, raw, purpose):
    if raw:
        try:
            send_email(email, raw, purpose)
        except (OSError, smtplib.SMTPException):
            logger.warning("Workspace %s email delivery failed", purpose)


def public_user(user, prefs=None):
    return {
        "id": user.id, "name": user.full_name, "email": user.email, "role": user.role,
        "verified": user.verified_at is not None, "created_at": iso(user.created_at),
        "last_login": iso(user.last_login),
        "preferences": {key: getattr(prefs, key) for key in (
            "theme", "default_model", "retention_days", "dashboard_range"
        )} if prefs else {},
    }


def valid_password(value, stored_hash):
    try:
        return PASSWORDS.verify(stored_hash, value)
    except (exceptions.VerificationError, exceptions.InvalidHashError):
        return False


def set_cookie(response, token, remember):
    response.set_cookie(
        SESSION_COOKIE, token, httponly=True, secure=flag("CYBERXAI_SECURE_COOKIES", True),
        samesite="lax", path="/", max_age=30 * 86400 if remember else None,
    )


def clear_cookie(response):
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True,
                           secure=flag("CYBERXAI_SECURE_COOKIES", True), samesite="lax")


@router.get("/configuration")
def configuration():
    return {"email_configured": mail_configured(), "verification_required": flag("CYBERXAI_REQUIRE_VERIFIED", True)}


@router.post("/register", status_code=202)
def register(payload: Registration, request: Request, tasks: BackgroundTasks):
    email = normalize_email(payload.email)
    rate_limit(request, "register", email)
    if not payload.accepted_terms:
        raise HTTPException(422, "Accept the workspace terms and privacy policy to continue")
    password_hash = PASSWORDS.hash(payload.password)
    raw = None
    try:
        with Session.begin() as db:
            user = User(email=email, full_name=payload.full_name, password_hash=password_hash)
            db.add(user)
            db.flush()
            db.add(Preferences(user_id=user.id))
            record_activity(db, user.id, "account_registered")
            if mail_configured():
                raw = issue_email(db, user.id, "verify")
    except IntegrityError:
        raw = None
    tasks.add_task(deliver_email, email, raw, "verify")
    return {"accepted": True, **configuration()}


@router.post("/login")
def login(payload: Login, request: Request, response: Response):
    email = normalize_email(payload.email)
    rate_limit(request, "login", email)
    with Session.begin() as db:
        user = db.scalar(select(User).where(User.email == email).with_for_update())
        if not valid_password(payload.password, user.password_hash if user else DUMMY_HASH) or not user or user.status != "active":
            raise HTTPException(401, "Email or password is incorrect")
        if user.verified_at is None and flag("CYBERXAI_REQUIRE_VERIFIED", True):
            raise HTTPException(403, "Verify your email before signing in")
        if PASSWORDS.check_needs_rehash(user.password_hash):
            user.password_hash = PASSWORDS.hash(payload.password)
        prior = request.cookies.get(SESSION_COOKIE)
        if prior:
            db.execute(update(BrowserSession).where(BrowserSession.digest == digest(prior)).values(revoked_at=utcnow()))
        token = token_urlsafe(32)
        db.add(BrowserSession(
            user_id=user.id, digest=digest(token),
            expires_at=utcnow() + (timedelta(days=30) if payload.remember else timedelta(hours=12)),
        ))
        user.last_login = utcnow()
        record_activity(db, user.id, "signed_in")
        result = public_user(user, db.get(Preferences, user.id))
    set_cookie(response, token, payload.remember)
    return result


def request_email(payload, request, tasks, purpose):
    email = normalize_email(payload.email)
    rate_limit(request, purpose, email)
    if not mail_configured():
        raise HTTPException(503, "Email delivery is unavailable. Contact the workspace operator.")
    raw = None
    with Session.begin() as db:
        user = db.scalar(select(User).where(User.email == email, User.status == "active"))
        if user and (purpose == "reset" or user.verified_at is None):
            raw = issue_email(db, user.id, purpose)
    tasks.add_task(deliver_email, email, raw, purpose)
    return {"accepted": True}


@router.post("/forgot-password", status_code=202)
def forgot(payload: Address, request: Request, tasks: BackgroundTasks):
    return request_email(payload, request, tasks, "reset")


@router.post("/resend-verification", status_code=202)
def resend(payload: Address, request: Request, tasks: BackgroundTasks):
    return request_email(payload, request, tasks, "verify")


def consume_token(db, raw, purpose):
    now = utcnow()
    token_digest = digest(raw)
    owner = db.scalar(select(EmailToken.user_id).where(EmailToken.digest == token_digest, EmailToken.purpose == purpose))
    user = db.scalar(select(User).where(User.id == owner, User.status == "active").with_for_update()) if owner else None
    if not user:
        raise HTTPException(400, "This link is invalid or expired")
    used = db.scalar(update(EmailToken).where(
        EmailToken.digest == token_digest, EmailToken.purpose == purpose,
        EmailToken.used_at.is_(None), EmailToken.expires_at > now,
    ).values(used_at=now).returning(EmailToken.user_id))
    if not used:
        raise HTTPException(400, "This link is invalid or expired")
    return user


@router.post("/verify-email")
def verify(payload: TokenInput, request: Request):
    rate_limit(request, "verify_token")
    with Session.begin() as db:
        user = consume_token(db, payload.token, "verify")
        user.verified_at = user.verified_at or utcnow()
        record_activity(db, user.id, "email_verified")
    return {"verified": True}


def revoke_all(db, user_id):
    db.execute(update(BrowserSession).where(
        BrowserSession.user_id == user_id, BrowserSession.revoked_at.is_(None)
    ).values(revoked_at=utcnow()))


@router.post("/reset-password")
def reset(payload: PasswordReset, request: Request):
    rate_limit(request, "reset_token")
    with Session.begin() as db:
        user = consume_token(db, payload.token, "reset")
        user.password_hash = PASSWORDS.hash(payload.password)
        db.execute(update(EmailToken).where(
            EmailToken.user_id == user.id, EmailToken.purpose == "reset", EmailToken.used_at.is_(None)
        ).values(used_at=utcnow()))
        revoke_all(db, user.id)
        record_activity(db, user.id, "password_reset")
    return {"updated": True}


@router.get("/me")
def me(request: Request):
    with Session() as db:
        actor = request.state.identity
        return public_user(db.get(User, actor.id), db.get(Preferences, actor.id))


@router.patch("/profile")
def profile(payload: ProfileName, request: Request):
    with Session.begin() as db:
        user = db.get(User, request.state.identity.id)
        user.full_name = payload.full_name
        record_activity(db, user.id, "profile_updated")
        return public_user(user, db.get(Preferences, user.id))


@router.patch("/preferences")
def preferences(payload: PreferenceUpdate, request: Request):
    with Session.begin() as db:
        actor = request.state.identity
        prefs = db.get(Preferences, actor.id)
        for key, value in payload.model_dump().items():
            setattr(prefs, key, value)
        record_activity(db, actor.id, "preferences_updated")
        return public_user(db.get(User, actor.id), prefs)


@router.get("/sessions")
def sessions(request: Request):
    actor = request.state.identity
    with Session() as db:
        rows = db.scalars(select(BrowserSession).where(
            BrowserSession.user_id == actor.id, BrowserSession.revoked_at.is_(None), BrowserSession.expires_at > utcnow()
        ).order_by(BrowserSession.created_at.desc())).all()
        return [{"id": row.id, "current": row.id == actor.session_id,
                 "created_at": iso(row.created_at), "expires_at": iso(row.expires_at)} for row in rows]


@router.delete("/sessions/{session_id}")
def revoke(session_id: str, request: Request, response: Response):
    actor = request.state.identity
    with Session.begin() as db:
        found = db.scalar(update(BrowserSession).where(
            BrowserSession.id == session_id, BrowserSession.user_id == actor.id
        ).values(revoked_at=utcnow()).returning(BrowserSession.id))
        if not found:
            raise HTTPException(404, "Session unavailable")
        record_activity(db, actor.id, "session_revoked", session_id)
    if session_id == actor.session_id:
        clear_cookie(response)
    return {"revoked": True}


@router.post("/logout")
def logout(request: Request, response: Response):
    actor = request.state.identity
    with Session.begin() as db:
        db.get(BrowserSession, actor.session_id).revoked_at = utcnow()
        record_activity(db, actor.id, "signed_out")
    clear_cookie(response)
    return {"signed_out": True}


@router.post("/logout-all")
def logout_all(request: Request, response: Response):
    actor = request.state.identity
    with Session.begin() as db:
        db.scalar(select(User).where(User.id == actor.id).with_for_update())
        revoke_all(db, actor.id)
        record_activity(db, actor.id, "all_sessions_revoked")
    clear_cookie(response)
    return {"signed_out": True}


@router.post("/change-password")
def change_password(payload: PasswordChange, request: Request, response: Response):
    rate_limit(request, "change_password", request.state.identity.id)
    with Session.begin() as db:
        user = db.scalar(select(User).where(User.id == request.state.identity.id).with_for_update())
        if not valid_password(payload.current_password, user.password_hash):
            raise HTTPException(403, "Current password is incorrect")
        user.password_hash = PASSWORDS.hash(payload.password)
        revoke_all(db, user.id)
        record_activity(db, user.id, "password_changed")
    clear_cookie(response)
    return {"updated": True}


@router.delete("/me")
def delete_account(payload: ConfirmPassword, request: Request, response: Response):
    actor = request.state.identity
    rate_limit(request, "delete_account", actor.id)
    with Session.begin() as db:
        user = db.scalar(select(User).where(User.id == actor.id).with_for_update())
        if not valid_password(payload.password, user.password_hash):
            raise HTTPException(403, "Current password is incorrect")
        db.execute(delete(User).where(User.id == actor.id))
    clear_cookie(response)
    return {"deleted": True}
