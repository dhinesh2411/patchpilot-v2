import hashlib
import hmac
import re
import secrets
import time
from uuid import uuid4

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import HTTPException

from .db import transaction

ROLES = (
    "super_admin",
    "tenant_admin",
    "soc_manager",
    "soc_analyst",
    "threat_hunter",
    "intelligence_analyst",
    "security_engineer",
    "viewer",
)
HASHER = PasswordHasher()
DUMMY_HASH = HASHER.hash(secrets.token_urlsafe(32))
COOKIE = "soc_session"
TTL = 8 * 3600
IDLE = 30 * 60


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def csrf(value):
    return hmac.new(
        value.encode(), b"soc-console-csrf-v1", hashlib.sha256
    ).hexdigest()


def create_user(db, tenant, email, password, role):
    email = email.strip().lower()
    if (
        not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", tenant)
        or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email)
        or len(email) > 254
    ):
        raise ValueError("Invalid tenant or email.")
    if role not in ROLES or not 14 <= len(password) <= 256:
        raise ValueError("Choose a valid role and a password of 14–256 characters.")
    encoded = HASHER.hash(password)
    uid = str(uuid4())
    with transaction(db):
        db.execute(
            "INSERT INTO tenants VALUES (?,?) ON CONFLICT(id) DO NOTHING",
            (tenant, tenant),
        )
        db.execute(
            "INSERT INTO users (id,tenant_id,email,role,password_hash) VALUES (?,?,?,?,?)",
            (uid, tenant, email, role, encoded),
        )
        db.execute(
            "INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
            (tenant, uid, "account_provisioned", int(time.time())),
        )


def authenticate(db, email, password, peer):
    email = email.strip().lower()
    now = int(time.time())
    with transaction(db):
        db.execute("DELETE FROM login_budget WHERE since<=?", (now - 900,))
        db.execute(
            "DELETE FROM sessions WHERE expires_at<=? OR last_seen<=?",
            (now, now - IDLE),
        )
        for bucket, limit in (
            (digest("address:" + peer), 80),
            (digest("email:" + email), 10),
        ):
            row = db.execute(
                "SELECT attempts FROM login_budget WHERE bucket=?", (bucket,)
            ).fetchone()
            if row and row[0] >= limit:
                raise HTTPException(
                    429, "Sign-in limit reached.", headers={"Retry-After": "900"}
                )
            db.execute(
                "INSERT INTO login_budget VALUES (?,?,1) ON CONFLICT(bucket) DO UPDATE SET attempts=attempts+1",
                (bucket, now),
            )
    row = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    try:
        success = HASHER.verify(row["password_hash"] if row else DUMMY_HASH, password)
    except VerifyMismatchError:
        success = False
    if not row or not success or not row["active"]:
        if row:
            db.execute(
                "INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
                (row["tenant_id"], row["id"], "login_rejected", now),
            )
        raise HTTPException(401, "Email or password is incorrect.")
    token = secrets.token_urlsafe(48)
    with transaction(db):
        inserted = db.execute(
            "INSERT INTO sessions SELECT ?,id,?,?,? FROM users WHERE id=? AND active=1 AND password_hash=?",
            (digest(token), now, now, now + TTL, row["id"], row["password_hash"]),
        )
        if not inserted.rowcount:
            raise HTTPException(401, "Sign in again.")
        db.execute(
            "DELETE FROM login_budget WHERE bucket=?", (digest("email:" + email),)
        )
        db.execute(
            "UPDATE login_budget SET attempts=max(0,attempts-1) WHERE bucket=?",
            (digest("address:" + peer),),
        )
        db.execute(
            "INSERT INTO access_log(tenant_id,actor,action,at) VALUES (?,?,?,?)",
            (row["tenant_id"], row["id"], "login", now),
        )
    return token, row


def identity(db, token, touch=True):
    if not token or len(token) > 128:
        raise HTTPException(401, "Sign in to continue.")
    now = int(time.time())
    row = db.execute(
        """SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.digest=? AND s.expires_at>? AND s.last_seen>? AND u.active=1""",
        (digest(token), now, now - IDLE),
    ).fetchone()
    if not row:
        raise HTTPException(401, "Session expired. Sign in again.")
    if touch:
        db.execute(
            "UPDATE sessions SET last_seen=? WHERE digest=? AND last_seen<?",
            (now, digest(token), now - 30),
        )
    return row


def session_payload(user, token):
    return {
        "user": {
            "email": user["email"],
            "tenant": user["tenant_id"],
            "role": user["role"],
        },
        "csrfToken": csrf(token),
    }
